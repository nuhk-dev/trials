// Test helpers: spawn the app, a raw WebSocket client, tiny HTTP helpers.
// Everything uses node builtins only (no npm deps needed to test).
import net from 'node:net';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const appPath = path.join(here, '..', 'app.ts');
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export type Frame = { fin: boolean; opcode: number; payload: Buffer };

// Sentinel rejected by frame waiters when the socket is closed without frames left.
export const CLOSED: Error & { closed?: boolean } = Object.assign(new Error('socket closed'), { closed: true });

export function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export function openSocket(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => {
      s.setNoDelay(true);
      resolve(s);
    });
    s.on('error', reject);
  });
}

async function tryConnect(port: number): Promise<boolean> {
  try {
    const s = await openSocket(port);
    s.destroy();
    return true;
  } catch {
    return false;
  }
}

export type Server = { port: number; child: ChildProcess; log: string; kill(): void };

export async function startServer(): Promise<Server> {
  const port = await freePort();
  const child = spawn(process.execPath, [appPath], {
    env: { ...process.env, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stdout?.on('data', (d: Buffer) => (log += d.toString()));
  child.stderr?.on('data', (d: Buffer) => (log += d.toString()));
  const deadline = Date.now() + 9000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`server exited early: code=${child.exitCode} log=${log}`);
    if (await tryConnect(port)) break;
    if (Date.now() > deadline) {
      child.kill('SIGKILL');
      throw new Error(`server did not listen on ${port}; log=${log}`);
    }
    await delay(50);
  }
  return {
    port,
    child,
    get log() {
      return log;
    },
    kill() {
      try {
        child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
    },
  };
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const a = s.address();
      const port = typeof a === 'object' && a !== null ? a.port : 0;
      s.close(() => resolve(port));
    });
  });
}

export async function httpReq(
  port: number,
  method: string,
  pathStr: string,
  body?: unknown
): Promise<{ status: number; json: any; text: string }> {
  const init: RequestInit = { method, signal: AbortSignal.timeout(8000) };
  if (body !== undefined) {
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
    init.headers = { 'content-type': 'application/json' };
  }
  const r = await fetch(`http://127.0.0.1:${port}${pathStr}`, init);
  const text = await r.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not json */
  }
  return { status: r.status, json, text };
}

export async function rawRequest(port: number, req: string): Promise<string> {
  const sock = await openSocket(port);
  return new Promise((resolve) => {
    let buf = '';
    const finish = (): void => {
      sock.destroy();
      resolve(buf);
    };
    sock.setEncoding('latin1');
    sock.on('data', (d: string) => {
      buf += d;
      if (buf.includes('\r\n\r\n')) finish();
    });
    sock.on('close', finish);
    sock.on('error', finish);
    sock.write(req);
    setTimeout(finish, 4000).unref?.();
  });
}

export type FrameOpts = { mask?: boolean; fin?: boolean; rsv?: number; use127?: boolean };

export function clientFrame(opcode: number, payload: Buffer, opts: FrameOpts = {}): Buffer {
  const mask = opts.mask !== false;
  const fin = opts.fin !== false;
  const rsv = opts.rsv ?? 0;
  const b0 = (fin ? 0x80 : 0) | rsv | opcode;
  const len = payload.length;
  const parts: Buffer[] = [Buffer.from([b0])];
  if (opts.use127 || len > 0xffff) {
    const h = Buffer.alloc(9);
    h[0] = (mask ? 0x80 : 0) | 127;
    h.writeUInt32BE(0, 1);
    h.writeUInt32BE(len, 5);
    parts.push(h);
  } else if (len > 125) {
    const h = Buffer.alloc(3);
    h[0] = (mask ? 0x80 : 0) | 126;
    h.writeUInt16BE(len, 1);
    parts.push(h);
  } else {
    parts.push(Buffer.from([(mask ? 0x80 : 0) | len]));
  }
  if (mask) {
    const key = randomBytes(4);
    parts.push(key);
    const p = Buffer.from(payload);
    for (let i = 0; i < p.length; i++) p[i] ^= key[i & 3];
    parts.push(p);
  } else {
    parts.push(payload);
  }
  return Buffer.concat(parts);
}

function readHead(sock: net.Socket, ms = 4000): Promise<{ head: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      detach();
      reject(new Error('no response head'));
    }, ms);
    const onData = (d: Buffer): void => {
      buf = Buffer.concat([buf, d]);
      const i = buf.indexOf('\r\n\r\n');
      if (i >= 0) {
        clearTimeout(timer);
        detach();
        resolve({ head: buf.subarray(0, i + 4).toString('latin1'), rest: buf.subarray(i + 4) });
      }
    };
    const onClose = (): void => {
      clearTimeout(timer);
      detach();
      reject(new Error('socket closed before head'));
    };
    const detach = (): void => {
      sock.off('data', onData);
      sock.off('close', onClose);
    };
    sock.on('data', onData);
    sock.once('close', onClose);
  });
}

export class Ws {
  private buf: Buffer = Buffer.alloc(0);
  private frames: Frame[] = [];
  private waiters: { resolve: (f: Frame) => void; reject: (e: unknown) => void; timer: ReturnType<typeof setTimeout> }[] = [];
  private ended = false;
  public socket: net.Socket;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on('data', (d: Buffer) => this.onData(d));
    socket.on('close', () => this.onEnd());
    socket.on('error', () => this.onEnd());
  }

  static async connect(port: number, pathStr = '/ws'): Promise<Ws> {
    const sock = await openSocket(port);
    const key = randomBytes(16).toString('base64');
    sock.write(
      `GET ${pathStr} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\n` +
        `Connection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
    const { head, rest } = await readHead(sock);
    const first = head.split('\r\n')[0];
    if (!first.includes(' 101')) throw new Error('bad handshake: ' + first);
    const accept = /sec-websocket-accept: *([^\r\n]+)/i.exec(head)?.[1]?.trim();
    const want = createHash('sha1').update(key + WS_GUID).digest('base64');
    if (accept !== want) throw new Error('bad accept: ' + accept);
    const w = new Ws(sock);
    if (rest.length > 0) w.onData(rest);
    return w;
  }

  private onEnd(): void {
    if (this.ended) return;
    this.ended = true;
    for (const w of this.waiters) {
      clearTimeout(w.timer);
      w.reject(CLOSED);
    }
    this.waiters = [];
  }

  private onData(d: Buffer): void {
    this.buf = this.buf.length > 0 ? Buffer.concat([this.buf, d]) : d;
    for (;;) {
      if (this.buf.length < 2) return;
      const fin = (this.buf[0] & 0x80) !== 0;
      const opcode = this.buf[0] & 0x0f;
      const masked = (this.buf[1] & 0x80) !== 0;
      let len = this.buf[1] & 0x7f;
      let off = 2;
      if (masked) throw new Error('server masked a frame');
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = this.buf.readUInt32BE(6);
        off = 10;
      }
      if (this.buf.length < off + len) return;
      const payload = Buffer.from(this.buf.subarray(off, off + len));
      this.buf = this.buf.subarray(off + len);
      const waiter = this.waiters.shift();
      if (waiter) {
        clearTimeout(waiter.timer);
        waiter.resolve({ fin, opcode, payload });
      } else {
        this.frames.push({ fin, opcode, payload });
      }
    }
  }

  nextFrame(timeoutMs = 3000): Promise<Frame> {
    const f = this.frames.shift();
    if (f !== undefined) return Promise.resolve(f);
    if (this.ended) return Promise.reject(CLOSED);
    return new Promise<Frame>((resolve, reject) => {
      const timer = setTimeout(() => {
        const i = this.waiters.findIndex((w) => w.resolve === resolve);
        if (i >= 0) this.waiters.splice(i, 1);
        reject(new Error('frame timeout'));
      }, timeoutMs);
      this.waiters.push({ resolve, reject, timer });
    });
  }

  // JSON text frames; pings are answered with a pong, other control frames skipped.
  async nextJson(timeoutMs = 3000): Promise<any> {
    for (;;) {
      const f = await this.nextFrame(timeoutMs);
      if (f.opcode === 0x01) return JSON.parse(f.payload.toString('utf8'));
      if (f.opcode === 0x09) {
        this.sendFrame(0x0a, f.payload);
        continue;
      }
      if (f.opcode === 0x0a || f.opcode === 0x00) continue;
      if (f.opcode === 0x08) {
        const code = f.payload.length >= 2 ? f.payload.readUInt16BE(0) : 1005;
        throw Object.assign(new Error('closed by server'), { closed: true, code });
      }
    }
  }

  // Consume frames until a close frame or a bare socket end. Never sends anything.
  async expectClose(timeoutMs = 4000): Promise<number | null> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error('timeout waiting for close');
      try {
        const f = await this.nextFrame(Math.min(left, 3000));
        if (f.opcode === 0x08) return f.payload.length >= 2 ? f.payload.readUInt16BE(0) : 1005;
      } catch (e) {
        if (e === CLOSED) return null;
        throw e;
      }
    }
  }

  sendFrame(opcode: number, payload: Buffer | string, opts: FrameOpts = {}): void {
    const p = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
    this.socket.write(clientFrame(opcode, p, opts));
  }

  sendJson(obj: unknown): void {
    this.sendFrame(0x01, JSON.stringify(obj));
  }

  writeRaw(b: Buffer): void {
    this.socket.write(b);
  }

  destroy(): void {
    this.socket.destroy();
  }
}

// A WebSocket client that completes the handshake, subscribes to `topic`,
// then stops reading: its kernel receive buffer fills, so the server
// sees a slow client whose queue grows.
export async function slowConnect(port: number, topic = 'heavy'): Promise<net.Socket> {
  const sock = await openSocket(port);
  const key = randomBytes(16).toString('base64');
  sock.write(
    `GET /ws HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\n` +
      `Connection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
  );
  await readHead(sock);
  sock.write(clientFrame(0x01, Buffer.from(JSON.stringify({ sub: topic }), 'utf8')));
  sock.removeAllListeners('data'); // stop draining: become slow
  sock.on('error', () => {});
  return sock;
}

// Reads everything (kernel keeps draining) but never sends: a silent client.
export async function silentConnect(port: number): Promise<net.Socket> {
  const sock = await openSocket(port);
  const key = randomBytes(16).toString('base64');
  sock.write(
    `GET /ws HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\n` +
      `Connection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
  );
  const { rest } = await readHead(sock);
  void rest;
  sock.on('data', () => {}); // read all, never respond
  sock.on('error', () => {});
  return sock;
}

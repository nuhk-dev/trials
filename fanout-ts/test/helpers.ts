// Test helpers: a tiny raw RFC 6455 client (for protocol-level checks the
// high-level ws client cannot express) and small wrappers over the app.

import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { randomBytes, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawn, type ChildProcess } from 'node:child_process';
import { WebSocket, type RawData } from 'ws';
import { startServer, type AppHandle } from '../app.ts';

export const APP_PATH = fileURLToPath(new URL('../app.ts', import.meta.url));

export function sleep(ms: number): Promise<void> {
  return new Promise<void>((r) => setTimeout(r, ms));
}

export async function withServer(fn: (port: number) => Promise<void>): Promise<void> {
  const h: AppHandle = await startServer(0);
  try {
    await fn(h.port);
  } finally {
    await h.close();
  }
}

export interface PubResult {
  status: number;
  body: any;
}

export async function publish(port: number, topic: string, data: string): Promise<PubResult> {
  const res = await fetch(`http://127.0.0.1:${port}/publish`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ topic, data }),
  });
  const text = await res.text();
  let body: any = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, body };
}

export async function publishMany(port: number, topic: string, datas: string[], parallel = 32): Promise<PubResult[]> {
  const out: PubResult[] = [];
  for (let i = 0; i < datas.length; i += parallel) {
    const batch = datas.slice(i, i + parallel);
    out.push(...(await Promise.all(batch.map((d) => publish(port, topic, d)))));
  }
  return out;
}

// Pipelined publishes on one keep-alive socket: many messages land in the
// server in a fraction of a second, which is what the slow-client tests need.
export async function pipelinePublishes(port: number, topic: string, datas: string[]): Promise<net.Socket> {
  const sock = await connectSocket(port);
  const parts: string[] = [];
  for (const d of datas) {
    const body = JSON.stringify({ topic, data: d });
    parts.push(
      `POST /publish HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n` +
        `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`,
    );
  }
  const buf = Buffer.from(parts.join(''), 'utf8');
  await new Promise<void>((res, rej) => {
    let off = 0;
    const writeMore = (): void => {
      while (off < buf.length) {
        const chunk = buf.subarray(off, Math.min(off + 262144, buf.length));
        off += chunk.length;
        if (!sock.write(chunk)) {
          sock.once('drain', writeMore);
          return;
        }
      }
      res();
    };
    sock.once('error', rej);
    writeMore();
  });
  return sock;
}

export async function rawHTTP(port: number, text: string, timeout = 5000): Promise<string> {
  const sock = await connectSocket(port);
  return new Promise<string>((res, rej) => {
    let acc = '';
    const timer = setTimeout(() => {
      sock.destroy();
      rej(new Error('rawHTTP timeout'));
    }, timeout);
    sock.on('data', (d: Buffer) => {
      acc += d.toString('latin1');
      const i = acc.indexOf('\r\n\r\n');
      if (i >= 0) {
        clearTimeout(timer);
        sock.destroy();
        res(acc.slice(0, i));
      }
    });
    sock.on('error', (e) => {
      clearTimeout(timer);
      rej(e);
    });
    sock.write(text);
  });
}

function connectSocket(port: number): Promise<net.Socket> {
  return new Promise((res, rej) => {
    const sock = net.createConnection({ port, host: '127.0.0.1' }, () => {
      sock.removeListener('error', rej);
      res(sock);
    });
    sock.once('error', rej);
  });
}

export interface Frame {
  fin: boolean;
  rsv1: boolean;
  opcode: number;
  payload: Buffer;
}

export interface FrameOpts {
  fin?: boolean;
  mask?: boolean;
  rsv1?: boolean;
  rsv2?: boolean;
  rsv3?: boolean;
}

const OP_CONT = 0x0;
const OP_TEXT = 0x1;
const OP_BIN = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xa;

export function encodeFrame(opcode: number, payload: Buffer, opts: FrameOpts = {}): Buffer {
  const fin = opts.fin ?? true;
  const mask = opts.mask ?? true;
  const rsv1 = opts.rsv1 ?? false;
  const rsv2 = opts.rsv2 ?? false;
  const rsv3 = opts.rsv3 ?? false;
  let b0 = opcode & 0x0f;
  if (fin) b0 |= 0x80;
  if (rsv1) b0 |= 0x40;
  if (rsv2) b0 |= 0x20;
  if (rsv3) b0 |= 0x10;
  const parts: Buffer[] = [Buffer.from([b0])];
  const n = payload.length;
  if (n < 126) {
    parts.push(Buffer.from([(mask ? 0x80 : 0) | n]));
  } else if (n <= 0xffff) {
    const h = Buffer.alloc(3);
    h[0] = (mask ? 0x80 : 0) | 126;
    h.writeUInt16BE(n, 1);
    parts.push(h);
  } else {
    const h = Buffer.alloc(9);
    h[0] = (mask ? 0x80 : 0) | 127;
    h.writeBigUInt64BE(BigInt(n), 1);
    parts.push(h);
  }
  if (mask) {
    const key = randomBytes(4);
    const masked = Buffer.alloc(n);
    for (let i = 0; i < n; i += 1) masked[i] = payload[i] ^ key[i % 4];
    parts.push(key, masked);
  } else {
    parts.push(payload);
  }
  return Buffer.concat(parts);
}

export function closePayload(code: number, reason = ''): Buffer {
  const r = Buffer.from(reason, 'utf8');
  const p = Buffer.alloc(2 + r.length);
  p.writeUInt16BE(code, 0);
  r.copy(p, 2);
  return p;
}

export function frameCloseCode(f: Frame): number {
  return f.payload.length >= 2 ? f.payload.readUInt16BE(0) : 1005;
}

export class RawWS {
  readonly socket: net.Socket;
  private buf = Buffer.alloc(0);
  private q: Frame[] = [];
  private waiters: { res: (f: Frame) => void; timer: NodeJS.Timeout }[] = [];
  private dead = false;

  private constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on('data', (d: Buffer) => {
      this.buf = Buffer.concat([this.buf, d]);
      this.drain();
    });
    socket.on('close', () => {
      this.dead = true;
    });
    socket.on('error', () => {
      /* protocol tests break sockets on purpose */
    });
  }

  static async connect(port: number, opts: { path?: string; headers?: string[] } = {}): Promise<RawWS> {
    const sock = await connectSocket(port);
    const key = randomBytes(16).toString('base64');
    const path = opts.path ?? '/ws';
    let req =
      `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n` +
      `Connection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n`;
    for (const h of opts.headers ?? []) req += `${h}\r\n`;
    req += '\r\n';
    return new Promise<RawWS>((res, rej) => {
      let acc = Buffer.alloc(0);
      const onData = (d: Buffer): void => {
        acc = Buffer.concat([acc, d]);
        const i = acc.indexOf('\r\n\r\n');
        if (i < 0) {
          if (acc.length > 65536) {
            sock.destroy();
            rej(new Error('handshake overflow'));
          }
          return;
        }
        sock.removeListener('data', onData);
        const head = acc.subarray(0, i).toString('latin1');
        if (!head.startsWith('HTTP/1.1 101') && !head.startsWith('HTTP/1.0 101')) {
          sock.destroy();
          rej(new Error(`handshake failed: ${head.split('\r\n')[0]}`));
          return;
        }
        // A standard client verifies Sec-WebSocket-Accept (RFC 6455 1.3).
        const want = createHash('sha1')
          .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', 'utf8')
          .digest('base64');
        const got = /sec-websocket-accept:\s*(\S*)/i.exec(head);
        if (got === null || got[1] !== want) {
          sock.destroy();
          rej(new Error(`wrong accept key: got ${got?.[1] ?? 'none'}, want ${want}`));
          return;
        }
        const ws = new RawWS(sock);
        ws.buf = acc.subarray(i + 4);
        ws.drain();
        res(ws);
      };
      sock.on('data', onData);
      sock.once('error', rej);
      sock.write(req);
    });
  }

  private drain(): void {
    for (;;) {
      const b = this.buf;
      if (b.length < 2) break;
      const b0 = b[0];
      const b1 = b[1];
      const len0 = b1 & 0x7f;
      let len = len0;
      let off = 2;
      if (len0 === 126) {
        if (b.length < 4) break;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len0 === 127) {
        if (b.length < 10) break;
        len = Number(b.readBigUInt64BE(2));
        off = 10;
      }
      const masked = (b1 & 0x80) !== 0;
      let key: Buffer | null = null;
      if (masked) {
        if (b.length < off + 4) break;
        key = b.subarray(off, off + 4);
        off += 4;
      }
      if (b.length < off + len) break;
      let payload = b.subarray(off, off + len);
      if (key !== null) {
        const out = Buffer.alloc(len);
        for (let i = 0; i < len; i += 1) out[i] = payload[i] ^ key[i % 4];
        payload = out;
      }
      this.buf = b.subarray(off + len);
      const f: Frame = {
        fin: (b0 & 0x80) !== 0,
        rsv1: (b0 & 0x40) !== 0,
        opcode: b0 & 0x0f,
        payload,
      };
      const w = this.waiters.shift();
      if (w !== undefined) {
        clearTimeout(w.timer);
        w.res(f);
      } else {
        this.q.push(f);
      }
    }
  }

  next(timeout = 3000): Promise<Frame> {
    const buffered = this.q.shift();
    if (buffered !== undefined) return Promise.resolve(buffered);
    if (this.dead) return Promise.reject(new Error('socket closed'));
    return new Promise<Frame>((res, rej) => {
      const timer = setTimeout(() => {
        const i = this.waiters.findIndex((w) => w.timer === timer);
        if (i >= 0) this.waiters.splice(i, 1);
        rej(new Error('timeout waiting for a frame'));
      }, timeout);
      this.waiters.push({ res, timer });
    });
  }

  async expectClose(timeout = 5000): Promise<number> {
    for (;;) {
      const f = await this.next(timeout);
      if (f.opcode === OP_CLOSE) return frameCloseCode(f);
    }
  }

  send(opcode: number, payload: Buffer, opts: FrameOpts = {}): void {
    this.socket.write(encodeFrame(opcode, payload, opts));
  }

  text(s: string, opts: FrameOpts = {}): void {
    this.send(OP_TEXT, Buffer.from(s, 'utf8'), opts);
  }

  bin(payload: Buffer, opts: FrameOpts = {}): void {
    this.send(OP_BIN, payload, opts);
  }

  ping(payload: string | Buffer = ''): void {
    this.send(OP_PING, Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8'));
  }

  pong(payload: string | Buffer = ''): void {
    this.send(OP_PONG, Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8'));
  }

  close(code = 1000, reason = ''): void {
    this.send(OP_CLOSE, closePayload(code, reason));
  }

  stopReading(): void {
    this.socket.pause();
  }

  resumeReading(): void {
    this.socket.resume();
  }

  destroy(): void {
    this.socket.destroy();
  }
}

// High-level client with an inbox, so tests can wait for one JSON message
// while other messages flow past.
export class Client {
  readonly ws: WebSocket;
  readonly all: any[] = []; // every message this client has received
  private inbox: any[] = [];
  private waiters: { res: (v: any) => void; timer: NodeJS.Timeout }[] = [];
  closed: { code: number; reason: string } | null = null;
  private closeResolvers: ((v: { code: number; reason: string }) => void)[] = [];

  constructor(ws: WebSocket) {
    this.ws = ws;
    ws.on('message', (d: RawData) => {
      const obj = JSON.parse(Buffer.isBuffer(d) ? d.toString('utf8') : String(d));
      this.all.push(obj);
      const w = this.waiters.shift();
      if (w !== undefined) {
        clearTimeout(w.timer);
        w.res(obj);
      } else {
        this.inbox.push(obj);
      }
    });
    ws.on('close', (code: number, reason: Buffer) => {
      this.closed = { code, reason: reason.toString('utf8') };
      for (const r of this.closeResolvers) r(this.closed);
      this.closeResolvers = [];
    });
    ws.on('error', () => {
      /* many tests close the socket abruptly */
    });
  }

  push(m: any): void {
    this.all.push(m);
    this.inbox.push(m);
  }

  waitClose(timeout = 5000): Promise<{ code: number; reason: string }> {
    if (this.closed !== null) return Promise.resolve(this.closed);
    return new Promise((res, rej) => {
      const timer = setTimeout(() => rej(new Error('no close frame received')), timeout);
      this.closeResolvers.push((v) => {
        clearTimeout(timer);
        res(v);
      });
    });
  }

  async waitFor(pred: (m: any) => boolean, timeout = 5000, why = 'condition'): Promise<void> {
    const start = Date.now();
    for (;;) {
      if (this.all.some(pred)) return;
      if (Date.now() - start > timeout) throw new Error(`timed out waiting for ${why}`);
      await sleep(10);
    }
  }

  expect(match: (m: any) => boolean, timeout = 3000): Promise<any> {
    const i = this.inbox.findIndex(match);
    if (i >= 0) return Promise.resolve(this.inbox.splice(i, 1)[0]);
    return new Promise((res, rej) => {
      const timer = setTimeout(() => {
        const j = this.waiters.findIndex((w) => w.timer === timer);
        if (j >= 0) this.waiters.splice(j, 1);
        rej(new Error(`no message matched; inbox=${JSON.stringify(this.inbox).slice(0, 300)}`));
      }, timeout);
      this.waiters.push({ res, timer });
    });
  }

  send(obj: unknown): void {
    this.ws.send(JSON.stringify(obj));
  }

  drain(): any[] {
    const all = this.inbox;
    this.inbox = [];
    return all;
  }
}

// The server's hello can land in the same tick as 'open', so messages must be
// captured from the moment the socket exists.
export async function connectClient(port: number, path = '/ws'): Promise<Client> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}${path}`, { maxPayload: 64 * 1024 * 1024 });
  const early: any[] = [];
  const capture = (d: RawData): void => {
    early.push(JSON.parse(Buffer.isBuffer(d) ? d.toString('utf8') : String(d)));
  };
  ws.on('message', capture);
  ws.on('error', () => {
    /* tests close sockets abruptly */
  });
  await new Promise<void>((res, rej) => {
    ws.once('open', () => {
      ws.removeListener('error', rej);
      res();
    });
    ws.once('error', rej);
  });
  ws.removeListener('message', capture);
  const c = new Client(ws);
  for (const m of early) c.push(m);
  return c;
}

export function wsConnect(url: string): Promise<WebSocket> {
  return new Promise((res, rej) => {
    const ws = new WebSocket(url, { maxPayload: 64 * 1024 * 1024 });
    ws.once('open', () => {
      ws.removeListener('error', rej);
      res(ws);
    });
    ws.once('error', rej);
  });
}

export async function spawnApp(port: number): Promise<ChildProcess> {
  const child = spawn(process.execPath, [APP_PATH], {
    env: { ...process.env, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  await new Promise<void>((res, rej) => {
    let acc = '';
    const timer = setTimeout(() => rej(new Error(`server did not start: ${acc}`)), 10000);
    child.stdout?.on('data', (d: Buffer) => {
      acc += d.toString();
      if (acc.includes('listening on')) {
        clearTimeout(timer);
        res();
      }
    });
    child.stderr?.on('data', (d: Buffer) => {
      acc += d.toString();
    });
    child.once('exit', (code) => rej(new Error(`server exited early: ${code} ${acc}`)));
  });
  return child;
}

export const OP = { CONT: OP_CONT, TEXT: OP_TEXT, BIN: OP_BIN, CLOSE: OP_CLOSE, PING: OP_PING, PONG: OP_PONG };

export async function freePort(): Promise<number> {
  const srv = net.createServer();
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return port;
}

// A child that already exited never fires 'exit' again, and a lost process
// event must not hang the whole suite.
export function finished(child: ChildProcess): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  return new Promise((res) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      res({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    const done = (code: number | null, signal: NodeJS.Signals | null): void => {
      clearTimeout(fallback);
      res({ code, signal });
    };
    const fallback = setTimeout(() => done(child.exitCode, child.signalCode), 10000);
    child.once('exit', (code, signal) => done(code, signal));
    child.once('close', () => done(child.exitCode, child.signalCode));
  });
}

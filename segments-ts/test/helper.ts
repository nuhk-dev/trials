import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { startServer } from '../app.ts';

export const EPOCH = 1_700_000_000_000;

// A syntactically valid SPS/PPS pair (profile 0x64, level 0x1f).
export const SPS = Buffer.from([0x67, 0x64, 0x00, 0x1f, 0xac, 0xd9, 0x40]);
export const PPS = Buffer.from([0x68, 0xeb, 0xe3, 0xcb, 0x22, 0xc0]);

export function msg(t: string, body: Buffer): Buffer {
  const b = Buffer.alloc(5 + body.length);
  b[0] = t.charCodeAt(0);
  b.writeUInt32BE(body.length, 1);
  body.copy(b, 5);
  return b;
}

export function H(camera: string, epoch = EPOCH, width = 640, height = 480): Buffer {
  return msg('H', Buffer.from(JSON.stringify({ camera, epoch, width, height })));
}

export function C(sps: Buffer = SPS, pps: Buffer = PPS): Buffer {
  const b = Buffer.alloc(2 + sps.length + 2 + pps.length);
  b.writeUInt16BE(sps.length, 0);
  sps.copy(b, 2);
  b.writeUInt16BE(pps.length, 2 + sps.length);
  pps.copy(b, 4 + sps.length);
  return msg('C', b);
}

export function F(pts: number, key: boolean, nalus: Buffer[] = [Buffer.from([0x65, 1, 2, 3, 4])]): Buffer {
  const parts: Buffer[] = [Buffer.from([key ? 1 : 0])];
  const p = Buffer.alloc(8);
  p.writeBigUInt64BE(BigInt(pts));
  parts.push(p);
  for (const n of nalus) {
    const l = Buffer.alloc(4);
    l.writeUInt32BE(n.length);
    parts.push(l, n);
  }
  return msg('F', Buffer.concat(parts));
}

export function rawMsg(type: number, body: Buffer): Buffer {
  const b = Buffer.alloc(5 + body.length);
  b[0] = type;
  b.writeUInt32BE(body.length, 1);
  body.copy(b, 5);
  return b;
}

export function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'segs-'));
}

export interface TestServer { server: net.Server; port: number; dir: string; close(): Promise<void> }

function closeConns(s: net.Server): void {
  const f = (s as unknown as { closeAllConnections?: () => void }).closeAllConnections;
  if (f) f.call(s);
}

const openServers: net.Server[] = [];

export async function serve(): Promise<TestServer> {
  const dir = tmpDir();
  const server = await startServer(0, dir);
  const port = (server.address() as net.AddressInfo).port;
  openServers.push(server);
  return {
    server,
    port,
    dir,
    close: () => new Promise<void>((res) => {
      const i = openServers.indexOf(server);
      if (i >= 0) openServers.splice(i, 1);
      closeConns(server);
      server.close(() => res());
    }),
  };
}

// Call from node:test's after() so a failed assertion can never leave a
// listening server (and its connections) keeping the process alive.
export async function closeAllServers(): Promise<void> {
  for (const s of openServers) {
    try { closeConns(s); } catch { /* ignore */ }
  }
  await Promise.all(openServers.map((s) => new Promise<void>((res) => s.close(() => res()))));
  openServers.length = 0;
}

export function connect(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => resolve(s));
    s.once('error', reject);
  });
}

export function send(sock: net.Socket, ...msgs: Buffer[]): Promise<void> {
  return new Promise((resolve, reject) => {
    sock.write(Buffer.concat(msgs), (e) => (e ? reject(e) : resolve()));
  });
}

export function socketClosed(sock: net.Socket): Promise<void> {
  return new Promise((resolve) => {
    if (sock.destroyed) return resolve();
    sock.once('close', () => resolve());
  });
}

export function listSegments(dir: string, camera: string): string[] {
  try {
    return fs.readdirSync(path.join(dir, camera))
      .filter((n) => n.endsWith('.mp4') && !n.startsWith('.'))
      .sort();
  } catch {
    return [];
  }
}

export function listAll(dir: string, camera: string): string[] {
  try {
    return fs.readdirSync(path.join(dir, camera)).sort();
  } catch {
    return [];
  }
}

export async function waitFor<T>(fn: () => T, ok: (v: T) => boolean, timeoutMs = 3000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const v = fn();
    if (ok(v)) return v;
    if (Date.now() - start > timeoutMs) throw new Error('timeout waiting');
    await new Promise((r) => setTimeout(r, 25));
  }
}

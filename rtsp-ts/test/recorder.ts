// Mock recorder: a TCP server that decodes H/C/F messages per connection.

import net from 'node:net';

export interface RecMsg {
  type: string;
  body: Buffer;
}

export interface RecConn {
  id: number;
  msgs: RecMsg[];
  closed: boolean;
}

export interface Recorder {
  port: number;
  conns: RecConn[];
  close(): Promise<void>;
}

export function startRecorder(): Promise<Recorder> {
  const conns: RecConn[] = [];
  let nextId = 0;
  const server = net.createServer((sock) => {
    const conn: RecConn = { id: nextId++, msgs: [], closed: false };
    conns.push(conn);
    sock.on('error', () => {});
    sock.on('close', () => {
      conn.closed = true;
    });
    let buf: Buffer = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        if (buf.length < 5) break;
        const type = String.fromCharCode(buf[0]);
        const len = buf.readUInt32BE(1);
        if (buf.length < 5 + len) break;
        conn.msgs.push({ type, body: buf.subarray(5, 5 + len) });
        buf = buf.subarray(5 + len);
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      resolve({
        port,
        conns,
        close: () =>
          new Promise<void>((res) => {
            (server as net.Server & { closeAllConnections?: () => void }).closeAllConnections?.();
            server.close(() => res());
          }),
      });
    });
  });
}

export interface DecodedH {
  type: 'H';
  camera: string;
  epoch: number;
  width: number;
  height: number;
}
export interface DecodedC {
  type: 'C';
  sps: Buffer;
  pps: Buffer;
}
export interface DecodedF {
  type: 'F';
  key: boolean;
  pts: number;
  nals: Buffer[];
}
export type Decoded = DecodedH | DecodedC | DecodedF;

export function decode(m: RecMsg): Decoded {
  if (m.type === 'H') {
    const j = JSON.parse(m.body.toString('utf8')) as { camera: string; epoch: number; width: number; height: number };
    return { type: 'H', ...j };
  }
  if (m.type === 'C') {
    const sl = m.body.readUInt16BE(0);
    const sps = m.body.subarray(2, 2 + sl);
    const pl = m.body.readUInt16BE(2 + sl);
    const pps = m.body.subarray(4 + sl, 4 + sl + pl);
    return { type: 'C', sps, pps };
  }
  const key = (m.body[0] & 1) !== 0;
  const pts = Number(m.body.readBigUInt64BE(1));
  const nals: Buffer[] = [];
  let off = 9;
  while (off + 4 <= m.body.length) {
    const l = m.body.readUInt32BE(off);
    off += 4;
    nals.push(Buffer.from(m.body.subarray(off, off + l)));
    off += l;
  }
  return { type: 'F', key, pts, nals };
}

export async function waitFor(cond: () => boolean, ms: number, what: string): Promise<void> {
  const start = Date.now();
  for (;;) {
    if (cond()) return;
    if (Date.now() - start > ms) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

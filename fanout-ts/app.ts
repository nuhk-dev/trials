// Fan-out: publish over HTTP, deliver over WebSocket (RFC 6455, hand-written).
// Single-threaded: every publish and every subscribe runs to completion
// synchronously, so numbering, "last" values and queue order cannot race.

import * as http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import { isUtf8 } from 'node:buffer';

const PORT = Number(process.env.PORT ?? 8080);
const HOST = '127.0.0.1';
const EPOCH = randomUUID() + '-' + Date.now().toString(36);

const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA_CHARS = 16384;
const MAX_BODY = 1 << 20;
const MAX_IN_MSG = 4096;
const MAX_TOPICS = 200;
const MAX_WAIT_MSGS = 1000;
const MAX_WAIT_BYTES = 1 << 20;
const BATCH_BYTES = 64 * 1024;
const IDLE_LIMIT_MS = 10000;
const CLOSE_GRACE_MS = 1000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const EMPTY = Buffer.alloc(0);

// ---------------------------------------------------------------- frames

function encodeFrame(op: number, payload: Buffer): Buffer {
  const len = payload.length;
  let hdrLen: number;
  if (len < 126) hdrLen = 2;
  else if (len < 65536) hdrLen = 4;
  else hdrLen = 10;
  const out = Buffer.allocUnsafe(hdrLen + len);
  out[0] = 0x80 | op;
  if (hdrLen === 2) {
    out[1] = len;
  } else if (hdrLen === 4) {
    out[1] = 126;
    out.writeUInt16BE(len, 2);
  } else {
    out[1] = 127;
    out.writeUInt32BE(0, 2);
    out.writeUInt32BE(len, 6);
  }
  payload.copy(out, hdrLen);
  return out;
}

function textFrame(s: string): Buffer {
  return encodeFrame(1, Buffer.from(s, 'utf8'));
}

const PING_FRAME = encodeFrame(9, EMPTY);

function validCloseCode(c: number): boolean {
  return (c >= 1000 && c <= 1003) || (c >= 1007 && c <= 1014) || (c >= 3000 && c <= 4999);
}

// ---------------------------------------------------------------- state

// Highest number per topic (must live for the whole process: no gaps, no reuse).
const counters = new Map<string, number>();
// Subscribers per topic; an entry exists only while it has at least one subscriber.
const subsOf = new Map<string, Set<Client>>();
const conns = new Set<Client>(); // every WebSocket not yet fully closed
let openCount = 0; // WebSockets in the open state
let dropped = 0; // closed for being slow
let shuttingDown = false;

function addSub(name: string, c: Client): void {
  let s = subsOf.get(name);
  if (s === undefined) {
    s = new Set<Client>();
    subsOf.set(name, s);
  }
  s.add(c);
}

function removeSub(name: string, c: Client): void {
  const s = subsOf.get(name);
  if (s === undefined) return;
  s.delete(c);
  if (s.size === 0) subsOf.delete(name);
}

const ST_OPEN = 0;
const ST_CLOSING = 1;
const ST_DEAD = 2;

class Client {
  sock: Socket;
  state: number;
  lastRecv: number;
  inBuf: Buffer;
  frags: Buffer[] | null;
  fragLen: number;
  topics: Set<string>;
  // Outgoing queue (not yet handed to the socket).
  q: Buffer[];
  qc: number[];
  qHead: number;
  qCost: number;
  // Batch handed to the socket, waiting for the kernel to take it.
  inflight: boolean;
  inflightCount: number;
  inflightCost: number;
  killTimer: ReturnType<typeof setTimeout> | null;

  constructor(sock: Socket) {
    this.sock = sock;
    this.state = ST_OPEN;
    this.lastRecv = Date.now();
    this.inBuf = EMPTY;
    this.frags = null;
    this.fragLen = 0;
    this.topics = new Set<string>();
    this.q = [];
    this.qc = [];
    this.qHead = 0;
    this.qCost = 0;
    this.inflight = false;
    this.inflightCount = 0;
    this.inflightCost = 0;
    this.killTimer = null;

    sock.on('data', (d: Buffer) => this.onData(d));
    sock.on('end', () => {
      // Peer stopped sending. Without a close handshake in progress there is
      // nothing left to say: free everything now.
      if (this.state === ST_OPEN) {
        this.sock.destroy();
        this.onClosed();
      } else {
        this.sock.end();
      }
    });
    sock.on('close', () => this.onClosed());
    sock.on('error', () => {
      this.sock.destroy();
      this.onClosed();
    });
  }

  // ---- outgoing

  send(frame: Buffer, cost: number): void {
    if (this.state !== ST_OPEN) return;
    this.q.push(frame);
    this.qc.push(cost);
    this.qCost += cost;
    const waitMsgs = this.q.length - this.qHead + this.inflightCount;
    const waitBytes = this.qCost + this.inflightCost;
    if (waitMsgs > MAX_WAIT_MSGS || waitBytes > MAX_WAIT_BYTES) {
      dropped++;
      this.closeWith(1013);
      return;
    }
    this.flush();
  }

  flush(): void {
    if (this.inflight || this.state !== ST_OPEN) return;
    if (this.qHead >= this.q.length) return;
    const batch: Buffer[] = [];
    let bytes = 0;
    let cost = 0;
    while (this.qHead < this.q.length && bytes < BATCH_BYTES) {
      const f = this.q[this.qHead];
      cost += this.qc[this.qHead];
      bytes += f.length;
      batch.push(f);
      this.qHead++;
    }
    this.qCost -= cost;
    if (this.qHead >= this.q.length) {
      this.q = [];
      this.qc = [];
      this.qHead = 0;
    } else if (this.qHead > 1024) {
      this.q = this.q.slice(this.qHead);
      this.qc = this.qc.slice(this.qHead);
      this.qHead = 0;
    }
    this.inflight = true;
    this.inflightCount = batch.length;
    this.inflightCost = cost;
    const s = this.sock;
    s.cork();
    const last = batch.length - 1;
    for (let i = 0; i < last; i++) s.write(batch[i]);
    s.write(batch[last], this.onFlushed);
    s.uncork();
  }

  onFlushed = (err?: Error | null): void => {
    this.inflight = false;
    this.inflightCount = 0;
    this.inflightCost = 0;
    if (err || this.state !== ST_OPEN) return;
    this.flush();
  };

  sendText(s: string): void {
    this.send(textFrame(s), 0);
  }

  ctrl(frame: Buffer): void {
    if (this.state !== ST_OPEN || this.sock.destroyed) return;
    // Pongs/pings bypass the queue; a peer that never reads must not make
    // them pile up without bound.
    if (this.sock.writableLength > MAX_WAIT_BYTES) {
      dropped++;
      this.closeWith(1013);
      return;
    }
    this.sock.write(frame);
  }

  // ---- closing

  enterClosing(): void {
    if (this.state !== ST_OPEN) return;
    this.state = ST_CLOSING;
    openCount--;
    this.detach();
    this.q = [];
    this.qc = [];
    this.qHead = 0;
    this.qCost = 0;
    this.frags = null;
    this.inBuf = EMPTY;
    this.killTimer = setTimeout(() => this.sock.destroy(), CLOSE_GRACE_MS);
  }

  closeRaw(payload: Buffer): void {
    if (this.state !== ST_OPEN) return;
    this.enterClosing();
    if (!this.sock.destroyed) {
      this.sock.write(encodeFrame(8, payload));
      this.sock.end();
    }
  }

  closeWith(code: number): void {
    const p = Buffer.allocUnsafe(2);
    p.writeUInt16BE(code, 0);
    this.closeRaw(p);
  }

  detach(): void {
    for (const name of this.topics) removeSub(name, this);
    this.topics.clear();
  }

  onClosed(): void {
    if (this.state === ST_DEAD) return;
    if (this.state === ST_OPEN) {
      openCount--;
      this.detach();
    }
    this.state = ST_DEAD;
    if (this.killTimer !== null) clearTimeout(this.killTimer);
    this.killTimer = null;
    this.q = [];
    this.qc = [];
    this.qHead = 0;
    this.qCost = 0;
    this.inBuf = EMPTY;
    this.frags = null;
    conns.delete(this);
  }

  // ---- incoming

  onData(chunk: Buffer): void {
    this.lastRecv = Date.now();
    if (this.state !== ST_OPEN) return;
    const buf = this.inBuf.length === 0 ? chunk : Buffer.concat([this.inBuf, chunk]);
    let pos = 0;
    while (this.state === ST_OPEN) {
      const avail = buf.length - pos;
      if (avail < 2) break;
      const b0 = buf[pos];
      const b1 = buf[pos + 1];
      const fin = (b0 & 0x80) !== 0;
      const op = b0 & 0x0f;
      if ((b0 & 0x70) !== 0) { this.closeWith(1002); return; }
      if (!(op === 0 || op === 1 || op === 2 || op === 8 || op === 9 || op === 10)) {
        this.closeWith(1002);
        return;
      }
      if ((b1 & 0x80) === 0) { this.closeWith(1002); return; }
      const control = op >= 8;
      let len = b1 & 0x7f;
      if (control && (!fin || len > 125)) { this.closeWith(1002); return; }
      let hdr = 2;
      if (len === 126) {
        if (avail < 4) break;
        len = buf.readUInt16BE(pos + 2);
        hdr = 4;
      } else if (len === 127) {
        if (avail < 10) break;
        const hi = buf.readUInt32BE(pos + 2);
        const lo = buf.readUInt32BE(pos + 6);
        len = hi !== 0 ? Number.MAX_SAFE_INTEGER : lo;
        hdr = 10;
      }
      if (!control) {
        if (op === 0) {
          if (this.frags === null) { this.closeWith(1002); return; }
        } else {
          if (this.frags !== null) { this.closeWith(1002); return; }
          if (op === 2) { this.closeWith(1003); return; }
        }
        const base = op === 0 ? this.fragLen : 0;
        if (base + len > MAX_IN_MSG) { this.closeWith(1009); return; }
      }
      const maskAt = pos + hdr;
      const dataAt = maskAt + 4;
      if (buf.length < dataAt + len) break;
      const payload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) payload[i] = buf[dataAt + i] ^ buf[maskAt + (i & 3)];
      pos = dataAt + len;
      this.onFrame(fin, op, payload);
    }
    if (this.state !== ST_OPEN) { this.inBuf = EMPTY; return; }
    if (pos === 0) this.inBuf = buf;
    else if (pos >= buf.length) this.inBuf = EMPTY;
    else this.inBuf = Buffer.from(buf.subarray(pos));
  }

  onFrame(fin: boolean, op: number, payload: Buffer): void {
    switch (op) {
      case 1:
        if (fin) this.onText(payload);
        else {
          this.frags = [payload];
          this.fragLen = payload.length;
        }
        break;
      case 0: {
        const frags = this.frags as Buffer[];
        frags.push(payload);
        this.fragLen += payload.length;
        if (fin) {
          const msg = Buffer.concat(frags);
          this.frags = null;
          this.fragLen = 0;
          this.onText(msg);
        }
        break;
      }
      case 8:
        this.onCloseFrame(payload);
        break;
      case 9:
        this.ctrl(encodeFrame(10, payload));
        break;
      default:
        break; // pong
    }
  }

  onCloseFrame(p: Buffer): void {
    if (p.length === 0) { this.closeRaw(EMPTY); return; }
    if (p.length === 1) { this.closeWith(1002); return; }
    const code = p.readUInt16BE(0);
    if (!validCloseCode(code)) { this.closeWith(1002); return; }
    if (!isUtf8(p.subarray(2))) { this.closeWith(1007); return; }
    this.closeWith(code);
  }

  onText(payload: Buffer): void {
    if (!isUtf8(payload)) { this.closeWith(1007); return; }
    let o: unknown;
    try {
      o = JSON.parse(payload.toString('utf8'));
    } catch {
      this.closeWith(1008);
      return;
    }
    if (o === null || typeof o !== 'object' || Array.isArray(o)) { this.closeWith(1008); return; }
    const keys = Object.keys(o);
    if (keys.length !== 1) { this.closeWith(1008); return; }
    const key = keys[0];
    const name = (o as Record<string, unknown>)[key];
    if (typeof name !== 'string' || !TOPIC_RE.test(name)) { this.closeWith(1008); return; }
    if (key === 'sub') {
      if (!this.topics.has(name)) {
        if (this.topics.size >= MAX_TOPICS) { this.closeWith(1008); return; }
        addSub(name, this);
        this.topics.add(name);
      }
      this.sendText(JSON.stringify({ sub: name, last: counters.get(name) ?? 0 }));
    } else if (key === 'unsub') {
      if (this.topics.has(name)) {
        this.topics.delete(name);
        removeSub(name, this);
      }
      this.sendText(JSON.stringify({ unsub: name }));
    } else {
      this.closeWith(1008);
    }
  }
}

// ---------------------------------------------------------------- publish

function publish(name: string, data: string): number {
  const n = (counters.get(name) ?? 0) + 1;
  counters.set(name, n);
  const subs = subsOf.get(name);
  if (subs !== undefined && subs.size > 0) {
    const frame = textFrame(JSON.stringify({ topic: name, n, data }));
    const cost = Buffer.byteLength(data, 'utf8');
    // A send may close a slow client, which removes it from this Set while we
    // iterate; JS Set iteration tolerates deletion. Copy-free on purpose.
    for (const c of subs) c.send(frame, cost);
  }
  return n;
}

function codePointLength(s: string, limit: number): number {
  if (s.length <= limit) return s.length;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++;
    }
    n++;
  }
  return n;
}

// ---------------------------------------------------------------- HTTP

function reply(res: ServerResponse, code: number, obj: unknown, close?: boolean): void {
  if (res.headersSent) return;
  const body = JSON.stringify(obj);
  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  };
  if (close) headers['Connection'] = 'close';
  res.writeHead(code, headers);
  res.end(body);
}

function errorBody(code: number): unknown {
  return { error: http.STATUS_CODES[code] ?? 'error' };
}

function pathOf(url: string | undefined): string {
  const u = url ?? '/';
  const q = u.indexOf('?');
  return q >= 0 ? u.slice(0, q) : u;
}

function handlePublish(body: Buffer, res: ServerResponse): void {
  let o: unknown;
  try {
    o = JSON.parse(body.toString('utf8'));
  } catch {
    reply(res, 400, errorBody(400));
    return;
  }
  if (o === null || typeof o !== 'object' || Array.isArray(o)) {
    reply(res, 400, errorBody(400));
    return;
  }
  const rec = o as Record<string, unknown>;
  for (const k of Object.keys(rec)) {
    if (k !== 'topic' && k !== 'data') {
      reply(res, 400, errorBody(400));
      return;
    }
  }
  const topic = rec.topic;
  const data = rec.data;
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic) || typeof data !== 'string') {
    reply(res, 400, errorBody(400));
    return;
  }
  if (codePointLength(data, MAX_DATA_CHARS) > MAX_DATA_CHARS) {
    reply(res, 413, errorBody(413));
    return;
  }
  const n = publish(topic, data);
  reply(res, 200, { n });
}

function onRequest(req: IncomingMessage, res: ServerResponse): void {
  req.on('error', () => {});
  res.on('error', () => {});
  const path = pathOf(req.url);
  if (path === '/publish') {
    if (req.method !== 'POST') { reply(res, 405, errorBody(405)); return; }
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      reply(res, 413, errorBody(413), true);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > MAX_BODY) {
        over = true;
        chunks.length = 0;
        reply(res, 413, errorBody(413), true);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (over) return;
      handlePublish(chunks.length === 1 ? chunks[0] : Buffer.concat(chunks), res);
    });
    return;
  }
  if (path === '/stats') {
    if (req.method !== 'GET') { reply(res, 405, errorBody(405)); return; }
    reply(res, 200, { clients: openCount, dropped });
    return;
  }
  if (path === '/ws') {
    if (req.method !== 'GET') { reply(res, 405, errorBody(405)); return; }
    reply(res, 400, errorBody(400));
    return;
  }
  reply(res, 404, errorBody(404));
}

function rawReject(sock: Socket, code: number): void {
  const body = JSON.stringify(errorBody(code));
  const text = http.STATUS_CODES[code] ?? 'Error';
  try {
    sock.end(
      `HTTP/1.1 ${code} ${text}\r\nContent-Type: application/json\r\n` +
        `Content-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
    );
  } catch {
    sock.destroy();
    return;
  }
  setTimeout(() => sock.destroy(), CLOSE_GRACE_MS).unref();
}

function headerTokens(v: string | string[] | undefined): string[] {
  if (v === undefined) return [];
  const s = Array.isArray(v) ? v.join(',') : v;
  return s.split(',').map((x) => x.trim().toLowerCase());
}

function onUpgrade(req: IncomingMessage, sock: Socket, head: Buffer): void {
  sock.on('error', () => {});
  if (shuttingDown || sock.destroyed || !sock.writable) { sock.destroy(); return; }
  const path = pathOf(req.url);
  if (path !== '/ws') {
    rawReject(sock, path === '/publish' || path === '/stats' ? 400 : 404);
    return;
  }
  if (req.method !== 'GET') { rawReject(sock, 405); return; }
  const key = req.headers['sec-websocket-key'];
  const ok =
    req.httpVersion === '1.1' &&
    headerTokens(req.headers.upgrade).includes('websocket') &&
    headerTokens(req.headers.connection).includes('upgrade') &&
    req.headers['sec-websocket-version'] === '13' &&
    typeof key === 'string' &&
    /^[A-Za-z0-9+/]{22}==$/.test(key.trim());
  if (!ok) { rawReject(sock, 400); return; }
  const accept = createHash('sha1')
    .update((key as string).trim() + WS_GUID)
    .digest('base64');
  sock.setTimeout(0);
  sock.setNoDelay(true);
  sock.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  const c = new Client(sock);
  conns.add(c);
  openCount++;
  c.sendText(JSON.stringify({ hello: EPOCH }));
  if (head && head.length > 0) c.onData(Buffer.from(head));
  sock.resume();
}

const server = http.createServer(
  {
    headersTimeout: 9000,
    requestTimeout: 9500,
    keepAliveTimeout: 5000,
    connectionsCheckingInterval: 250,
  },
  onRequest,
);
server.timeout = 9500; // idle sockets (incl. ones that never send a byte)
server.on('upgrade', (req: IncomingMessage, sock: Socket, head: Buffer) => onUpgrade(req, sock, head));
server.on('clientError', (err: Error, sock: Socket) => {
  const code = (err as { code?: string }).code ?? '';
  if (!sock.writable || code === 'ECONNRESET' || code.includes('TIMEOUT')) {
    sock.destroy();
    return;
  }
  rawReject(sock, 400);
});

// ---------------------------------------------------------------- liveness

let tick = 0;
setInterval(() => {
  tick++;
  const now = Date.now();
  for (const c of conns) {
    if (c.state !== ST_OPEN) continue;
    if (now - c.lastRecv > IDLE_LIMIT_MS) {
      c.closeWith(1001);
      continue;
    }
    if (tick % 2 === 0) c.ctrl(PING_FRAME);
  }
}, 1000);

// ---------------------------------------------------------------- shutdown

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  const exit = (): void => process.exit(0);
  setTimeout(exit, 2000);
  server.close();
  server.closeIdleConnections();
  for (const c of [...conns]) c.closeWith(1001);
  setInterval(() => {
    if (conns.size === 0) exit();
  }, 20);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('uncaughtException', (e) => {
  console.error('uncaught:', e);
});

server.listen(PORT, HOST);

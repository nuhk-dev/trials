// Fan-out: WebSocket message fan-out service. Node 24, run as `node app.ts`.
// No dependencies. Only erasable TypeScript syntax is used.

import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import v8 from 'node:v8';
import vm from 'node:vm';

const PORT = Number(process.env.PORT) || 8080;
const EPOCH = randomUUID() + '-' + Date.now().toString(36);
const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA = 16384;
const MAX_BODY = 512 * 1024;
const MAX_MSG = 4096;
const MAX_WAIT_BYTES = 1024 * 1024;
const MAX_WAIT_COUNT = 1000;
const MAX_TOPICS = 200;
const IDLE_MS = 10000;
const KILL_MS = 1000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const EMPTY = Buffer.alloc(0);

const OPEN = 0;
const CLOSING = 1;
const CLOSED = 2;

// Per topic: the highest number handed out (kept for the life of the process,
// so numbering never restarts), and the set of subscribers, which exists only
// while it is not empty.
const counters = new Map<string, number>();
const subsByTopic = new Map<string, Set<Client>>();
const clients = new Set<Client>();
let dropped = 0;
let shuttingDown = false;

function addSub(name: string, c: Client): void {
  let s = subsByTopic.get(name);
  if (s === undefined) {
    s = new Set<Client>();
    subsByTopic.set(name, s);
  }
  s.add(c);
}

function removeSub(name: string, c: Client): void {
  const s = subsByTopic.get(name);
  if (s === undefined) return;
  s.delete(c);
  if (s.size === 0) subsByTopic.delete(name);
}

// ---------- memory reclaim ----------
// When clients go away, ask V8 for a full collection soon after, so the
// buffers they held are actually released instead of waiting for pressure.
let gcFn: (() => void) | null = null;
try {
  v8.setFlagsFromString('--expose-gc');
  const f = vm.runInNewContext('gc');
  if (typeof f === 'function') gcFn = f as () => void;
} catch {
  gcFn = null;
}
let freedSinceGc = 0;

// ---------- frame encoding ----------

function encodeFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  const hdr = len < 126 ? 2 : len < 65536 ? 4 : 10;
  const buf = Buffer.allocUnsafe(hdr + len);
  buf[0] = 0x80 | opcode;
  if (len < 126) {
    buf[1] = len;
  } else if (len < 65536) {
    buf[1] = 126;
    buf.writeUInt16BE(len, 2);
  } else {
    buf[1] = 127;
    buf.writeUInt32BE(Math.floor(len / 4294967296), 2);
    buf.writeUInt32BE(len >>> 0, 6);
  }
  payload.copy(buf, hdr);
  return buf;
}

function textFrame(s: string): Buffer {
  return encodeFrame(1, Buffer.from(s, 'utf8'));
}

function closeFrame(code: number): Buffer {
  const p = Buffer.allocUnsafe(2);
  p.writeUInt16BE(code, 0);
  return encodeFrame(8, p);
}

const PING_FRAME = encodeFrame(9, EMPTY);

function validCloseCode(code: number): boolean {
  return (
    (code >= 1000 && code <= 1003) ||
    (code >= 1007 && code <= 1014) ||
    (code >= 3000 && code <= 4999)
  );
}

// ---------- client ----------

class Client {
  socket: Socket;
  state: number = OPEN;
  topics: Set<string> = new Set<string>();
  // Outgoing messages not yet handed to the socket.
  queue: Buffer[] = [];
  qHead: number = 0;
  qBytes: number = 0;
  // Messages handed to the socket whose write has not completed yet.
  inflightCount: number = 0;
  inflightBytes: number = 0;
  // Incoming parse state.
  rbuf: Buffer = EMPTY;
  fragActive: boolean = false;
  fragParts: Buffer[] = [];
  fragLen: number = 0;
  lastRecv: number = Date.now();
  killTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(socket: Socket) {
    this.socket = socket;
    socket.on('data', (d: Buffer) => this.onData(d));
    socket.on('drain', () => this.pump());
    socket.on('error', () => {});
    socket.on('end', () => socket.destroy());
    socket.on('close', () => this.cleanup());
  }

  waitingCount(): number {
    return this.queue.length - this.qHead + this.inflightCount;
  }

  waitingBytes(): number {
    return this.qBytes + this.inflightBytes;
  }

  // Queue a complete (unfragmented) frame for this client, in order.
  send(frame: Buffer): void {
    if (this.state !== OPEN) return;
    this.queue.push(frame);
    this.qBytes += frame.length;
    if (this.waitingCount() > MAX_WAIT_COUNT || this.waitingBytes() > MAX_WAIT_BYTES) {
      dropped++;
      this.close(1013);
      return;
    }
    this.pump();
  }

  pump(): void {
    const s = this.socket;
    while (this.state === OPEN && this.qHead < this.queue.length) {
      if (s.destroyed || !s.writable || s.writableNeedDrain) break;
      const f = this.queue[this.qHead];
      this.queue[this.qHead] = EMPTY;
      this.qHead++;
      this.qBytes -= f.length;
      const len = f.length;
      this.inflightCount++;
      this.inflightBytes += len;
      s.write(f, () => {
        this.inflightCount--;
        this.inflightBytes -= len;
      });
    }
    if (this.qHead >= this.queue.length) {
      this.queue = [];
      this.qHead = 0;
    } else if (this.qHead > 1024 && this.qHead * 2 > this.queue.length) {
      this.queue = this.queue.slice(this.qHead);
      this.qHead = 0;
    }
  }

  // Write a control frame straight to the socket (between whole messages).
  writeCtl(frame: Buffer): void {
    const s = this.socket;
    if (!s.destroyed && s.writable) s.write(frame);
  }

  // Forget subscriptions and pending output; no longer counted as open.
  detach(): void {
    clients.delete(this);
    for (const name of this.topics) removeSub(name, this);
    this.topics.clear();
    this.queue = [];
    this.qHead = 0;
    this.qBytes = 0;
    this.fragParts = [];
    this.fragLen = 0;
    this.fragActive = false;
    this.rbuf = EMPTY;
  }

  finish(frame: Buffer): void {
    if (this.state !== OPEN) return;
    this.state = CLOSING;
    this.detach();
    const s = this.socket;
    if (!s.destroyed && s.writable) {
      s.write(frame);
      s.end();
      if (this.killTimer === null) {
        this.killTimer = setTimeout(() => s.destroy(), KILL_MS);
      }
    } else {
      // Cannot be told any more: break the connection now.
      s.destroy();
    }
  }

  close(code: number): void {
    this.finish(closeFrame(code));
  }

  cleanup(): void {
    if (this.state === CLOSED) return;
    this.state = CLOSED;
    this.detach();
    if (this.killTimer !== null) {
      clearTimeout(this.killTimer);
      this.killTimer = null;
    }
    this.inflightCount = 0;
    this.inflightBytes = 0;
    freedSinceGc++;
  }

  onData(chunk: Buffer): void {
    this.lastRecv = Date.now();
    if (this.state !== OPEN) return;
    this.rbuf = this.rbuf.length === 0 ? chunk : Buffer.concat([this.rbuf, chunk]);
    this.parse();
    // Do not keep a whole socket chunk alive for a few leftover bytes.
    if (this.state === OPEN && this.rbuf.length > 0 && this.rbuf.buffer.byteLength > this.rbuf.length) {
      this.rbuf = Buffer.from(this.rbuf);
    }
  }

  parse(): void {
    while (this.state === OPEN) {
      const b = this.rbuf;
      if (b.length < 2) return;
      const b0 = b[0];
      const b1 = b[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      if (rsv !== 0) return this.close(1002);
      if (op !== 0 && op !== 1 && op !== 2 && op !== 8 && op !== 9 && op !== 10) return this.close(1002);
      if (!masked) return this.close(1002);
      const control = op >= 8;
      if (control && (!fin || len > 125)) return this.close(1002);
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        const hi = b.readUInt32BE(2);
        const lo = b.readUInt32BE(6);
        if ((hi & 0x80000000) !== 0) return this.close(1002);
        len = hi * 4294967296 + lo;
        off = 10;
      }
      if (!control) {
        if (op === 0) {
          if (!this.fragActive) return this.close(1002);
        } else if (this.fragActive) {
          return this.close(1002);
        }
        const total = (op === 0 ? this.fragLen : 0) + len;
        if (total > MAX_MSG) return this.close(1009);
        if (op === 2) return this.close(1003);
      }
      const end = off + 4 + len;
      if (b.length < end) return;
      const payload = Buffer.allocUnsafe(len);
      const p = off + 4;
      const m0 = b[off];
      const m1 = b[off + 1];
      const m2 = b[off + 2];
      const m3 = b[off + 3];
      for (let i = 0; i < len; i++) {
        const k = i & 3;
        payload[i] = b[p + i] ^ (k === 0 ? m0 : k === 1 ? m1 : k === 2 ? m2 : m3);
      }
      this.rbuf = b.length === end ? EMPTY : b.subarray(end);

      if (op === 9) {
        this.writeCtl(encodeFrame(10, payload));
      } else if (op === 10) {
        // pong: activity already recorded
      } else if (op === 8) {
        this.onClose(payload);
        return;
      } else if (op === 1) {
        if (fin) {
          this.onText(payload);
        } else {
          this.fragActive = true;
          this.fragParts = [payload];
          this.fragLen = len;
        }
      } else {
        this.fragParts.push(payload);
        this.fragLen += len;
        if (fin) {
          const msg = Buffer.concat(this.fragParts, this.fragLen);
          this.fragActive = false;
          this.fragParts = [];
          this.fragLen = 0;
          this.onText(msg);
        }
      }
    }
  }

  onClose(payload: Buffer): void {
    if (payload.length === 0) return this.finish(encodeFrame(8, EMPTY));
    if (payload.length === 1) return this.close(1002);
    const code = payload.readUInt16BE(0);
    if (!validCloseCode(code)) return this.close(1002);
    if (!isUtf8(payload.subarray(2))) return this.close(1007);
    this.finish(closeFrame(code));
  }

  onText(buf: Buffer): void {
    if (!isUtf8(buf)) return this.close(1007);
    let msg: any;
    try {
      msg = JSON.parse(buf.toString('utf8'));
    } catch {
      return this.close(1008);
    }
    if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) return this.close(1008);
    const keys = Object.keys(msg);
    if (keys.length !== 1) return this.close(1008);
    const key = keys[0];
    const name = msg[key];
    if (typeof name !== 'string' || !TOPIC_RE.test(name)) return this.close(1008);
    if (key === 'sub') this.subscribe(name);
    else if (key === 'unsub') this.unsubscribe(name);
    else this.close(1008);
  }

  subscribe(name: string): void {
    if (!this.topics.has(name) && this.topics.size >= MAX_TOPICS) return this.close(1008);
    const last = counters.get(name) ?? 0;
    // Reply and registration happen in the same synchronous step, so every
    // message numbered above `last` is queued after this reply, exactly once.
    this.send(textFrame(JSON.stringify({ sub: name, last })));
    if (this.state !== OPEN) return;
    addSub(name, this);
    this.topics.add(name);
  }

  unsubscribe(name: string): void {
    removeSub(name, this);
    this.topics.delete(name);
    this.send(textFrame(JSON.stringify({ unsub: name })));
  }
}

// ---------- HTTP ----------

function pathOf(url: string | undefined): string {
  const u = url || '/';
  const q = u.indexOf('?');
  return q === -1 ? u : u.slice(0, q);
}

function reply(res: ServerResponse, code: number, obj: unknown): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function err(res: ServerResponse, code: number): void {
  reply(res, code, { error: http.STATUS_CODES[code] || 'error' });
}

function codePoints(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xdc00 && c <= 0xdfff && i > 0) {
      const prev = s.charCodeAt(i - 1);
      if (prev >= 0xd800 && prev <= 0xdbff) continue;
    }
    n++;
  }
  return n;
}

function publish(text: string, res: ServerResponse): void {
  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    return err(res, 400);
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return err(res, 400);
  for (const k of Object.keys(body)) {
    if (k !== 'topic' && k !== 'data') return err(res, 400);
  }
  const topic = body.topic;
  const data = body.data;
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) return err(res, 400);
  if (typeof data !== 'string') return err(res, 400);
  if (data.length > MAX_DATA && codePoints(data) > MAX_DATA) return err(res, 413);
  // Numbering and hand-off to every current subscriber happen synchronously,
  // before the 200 is written.
  const n = (counters.get(topic) ?? 0) + 1;
  counters.set(topic, n);
  const subs = subsByTopic.get(topic);
  if (subs !== undefined && subs.size > 0) {
    const frame = textFrame(JSON.stringify({ topic, n, data }));
    // Copy first: a send may close a slow client, which removes it from the set.
    for (const c of Array.from(subs)) c.send(frame);
  }
  reply(res, 200, { n });
}

function handle(req: IncomingMessage, res: ServerResponse): void {
  const path = pathOf(req.url);
  if (path === '/publish') {
    if (req.method !== 'POST') return err(res, 405);
    const chunks: Buffer[] = [];
    let size = 0;
    let tooBig = false;
    req.on('data', (c: Buffer) => {
      if (tooBig) return;
      size += c.length;
      if (size > MAX_BODY) {
        tooBig = true;
        chunks.length = 0;
      } else {
        chunks.push(c);
      }
    });
    req.on('end', () => {
      if (tooBig) return err(res, 413);
      publish(Buffer.concat(chunks).toString('utf8'), res);
    });
    req.on('error', () => {});
    return;
  }
  if (path === '/stats') {
    if (req.method !== 'GET') return err(res, 405);
    return reply(res, 200, { clients: clients.size, dropped });
  }
  if (path === '/ws') {
    if (req.method !== 'GET') return err(res, 405);
    return err(res, 400);
  }
  err(res, 404);
}

function rawReply(socket: Socket, code: number): void {
  const body = JSON.stringify({ error: http.STATUS_CODES[code] || 'error' });
  if (!socket.destroyed && socket.writable) {
    socket.write(
      'HTTP/1.1 ' + code + ' ' + (http.STATUS_CODES[code] || 'Error') + '\r\n' +
        'Content-Type: application/json\r\n' +
        'Content-Length: ' + Buffer.byteLength(body) + '\r\n' +
        'Connection: close\r\n\r\n' + body,
    );
    socket.end();
  }
  setTimeout(() => socket.destroy(), KILL_MS);
}

function headerStr(v: string | string[] | undefined): string {
  if (v === undefined) return '';
  return Array.isArray(v) ? v.join(',') : v;
}

function hasToken(v: string, token: string): boolean {
  return v
    .split(',')
    .map((x) => x.trim().toLowerCase())
    .includes(token);
}

function onUpgrade(req: IncomingMessage, socket: Socket, head: Buffer): void {
  socket.on('error', () => {});
  const path = pathOf(req.url);
  if (path !== '/ws') return rawReply(socket, path === '/stats' || path === '/publish' ? 400 : 404);
  if (req.method !== 'GET') return rawReply(socket, 405);
  if (shuttingDown) return rawReply(socket, 503);
  const key = headerStr(req.headers['sec-websocket-key']).trim();
  const ok =
    req.httpVersionMajor === 1 &&
    req.httpVersionMinor >= 1 &&
    hasToken(headerStr(req.headers.upgrade), 'websocket') &&
    hasToken(headerStr(req.headers.connection), 'upgrade') &&
    headerStr(req.headers['sec-websocket-version']).trim() === '13' &&
    /^[A-Za-z0-9+/]{22}==$/.test(key) &&
    Buffer.from(key, 'base64').length === 16;
  if (!ok) return rawReply(socket, 400);
  // The peer already went away: nothing to set up.
  if (socket.destroyed || !socket.writable || socket.readableEnded) {
    socket.destroy();
    return;
  }
  const accept = createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.setTimeout(0);
  socket.setNoDelay(true);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n',
  );
  const c = new Client(socket);
  clients.add(c);
  c.send(textFrame(JSON.stringify({ hello: EPOCH })));
  if (head !== undefined && head.length > 0) c.onData(head);
  socket.resume();
}

const server = http.createServer(
  {
    headersTimeout: 9000,
    requestTimeout: 9000,
    connectionsCheckingInterval: 500,
  },
  handle,
);
server.timeout = 9000;
server.keepAliveTimeout = 5000;
server.on('upgrade', onUpgrade);
server.on('error', (e) => {
  console.error('server error:', e);
  process.exit(1);
});

// ---------- keepalive / idle ----------

let tick = 0;
setInterval(() => {
  tick++;
  const now = Date.now();
  for (const c of Array.from(clients)) {
    if (now - c.lastRecv > IDLE_MS) {
      c.close(1001);
      continue;
    }
    if (tick % 2 === 0) c.writeCtl(PING_FRAME);
  }
  if (gcFn !== null && freedSinceGc > 0 && tick % 2 === 1) {
    freedSinceGc = 0;
    try {
      gcFn();
    } catch {
      gcFn = null;
    }
  }
}, 1000);

// ---------- shutdown ----------

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const c of Array.from(clients)) c.close(1001);
  server.close();
  server.closeAllConnections();
  setTimeout(() => process.exit(0), 800);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('uncaughtException', (e) => {
  console.error('uncaught:', e);
});

server.listen(PORT, '127.0.0.1');

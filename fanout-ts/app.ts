// Fan-out: publish over HTTP, deliver over WebSocket (RFC 6455, implemented here).
// Plain TypeScript with erasable types only, run as `node app.ts` on Node 24.

import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';

const PORT = Number(process.env.PORT) || 8080;
const HOST = '127.0.0.1';
const EPOCH = randomUUID() + '-' + Date.now().toString(36);

const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA = 16384; // characters
const MAX_BODY = 1 << 20; // raw HTTP body bytes
const MAX_IN_MSG = 4096; // incoming WebSocket message bytes
const MAX_TOPICS = 200;
const SLOW_MSGS = 1000;
const SLOW_BYTES = 1 << 20;
const MAX_QUEUE_RAW = 8 << 20; // hard cap on our own unsent bytes per client
const PING_EVERY_MSGS = 100;
const PING_EVERY_BYTES = 128 * 1024;
const MAX_OUTSTANDING_PINGS = 64;
const KEEPALIVE_PING_MS = 2000;
const IDLE_MS = 10000;
const KILL_MS = 1000;
const CONN_TIMEOUT_MS = 10000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const OP_CONT = 0x0;
const OP_TEXT = 0x1;
const OP_BIN = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xa;

const EMPTY = Buffer.alloc(0);

// ---------------------------------------------------------------- frames

function frame(op: number, payload: Buffer): Buffer {
  const len = payload.length;
  let hl: number;
  if (len < 126) hl = 2;
  else if (len < 65536) hl = 4;
  else hl = 10;
  const out = Buffer.allocUnsafe(hl + len);
  out[0] = 0x80 | op;
  if (hl === 2) {
    out[1] = len;
  } else if (hl === 4) {
    out[1] = 126;
    out.writeUInt16BE(len, 2);
  } else {
    out[1] = 127;
    out.writeUInt32BE(Math.floor(len / 0x100000000), 2);
    out.writeUInt32BE(len >>> 0, 6);
  }
  payload.copy(out, hl);
  return out;
}

function closeFrame(code: number): Buffer {
  const p = Buffer.allocUnsafe(2);
  p.writeUInt16BE(code, 0);
  return frame(OP_CLOSE, p);
}

function validCloseCode(code: number): boolean {
  if (code >= 1000 && code <= 1003) return true;
  if (code >= 1007 && code <= 1014) return true;
  if (code >= 3000 && code <= 4999) return true;
  return false;
}

function isUtf8(b: Buffer): boolean {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(b);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- state

type Topic = { seq: number; subs: Set<Client> };
type PingMark = { id: number; msgs: number; bytes: number };

const topics = new Map<string, Topic>();
const clients = new Set<Client>(); // open WebSockets (not closing)
const liveSockets = new Set<Socket>(); // upgraded sockets not yet fully closed
let dropped = 0;
let shuttingDown = false;

function getTopic(name: string): Topic {
  let t = topics.get(name);
  if (!t) {
    t = { seq: 0, subs: new Set<Client>() };
    topics.set(name, t);
  }
  return t;
}

function maybeDropTopic(name: string, t: Topic): void {
  if (t.seq === 0 && t.subs.size === 0) topics.delete(name);
}

// Batched flushing: everything outbound goes through a per-client queue,
// written to the socket once per event-loop turn (corked, frame aligned).
const dirty = new Set<Client>();
let flushScheduled = false;

function markDirty(c: Client): void {
  dirty.add(c);
  if (!flushScheduled) {
    flushScheduled = true;
    setImmediate(flushAll);
  }
}

function flushAll(): void {
  flushScheduled = false;
  const list = Array.from(dirty);
  dirty.clear();
  for (const c of list) c.flush();
}

// ---------------------------------------------------------------- client

class Client {
  sock: Socket;
  closing = false;
  detached = false;
  topics = new Set<string>();

  // outbound queue (frames not yet handed to the socket)
  q: (Buffer | undefined)[] = [];
  qHead = 0;
  qBytes = 0;

  // delivery accounting; a pong for ping N proves the client read up to N
  sentMsgs = 0;
  sentBytes = 0;
  ackMsgs = 0;
  ackBytes = 0;
  pingMsgs = 0;
  pingBytes = 0;
  pingSeq = 0;
  pings: PingMark[] = [];
  lastPingAt: number;
  lastRecv: number;

  // inbound parser
  rbuf: Buffer = EMPTY;
  fragOp = 0;
  fragLen = 0;
  dec: TextDecoder | null = null;
  text = '';

  killTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(sock: Socket) {
    this.sock = sock;
    const now = Date.now();
    this.lastPingAt = now;
    this.lastRecv = now;
  }

  // ---- outbound

  enqueue(buf: Buffer): void {
    if (this.closing) return;
    this.q.push(buf);
    this.qBytes += buf.length;
    if (this.qBytes > MAX_QUEUE_RAW) {
      this.slow();
      return;
    }
    markDirty(this);
  }

  sendJson(obj: unknown): void {
    this.enqueue(frame(OP_TEXT, Buffer.from(JSON.stringify(obj), 'utf8')));
  }

  sendMsg(fr: Buffer, size: number): void {
    if (this.closing) return;
    this.sentMsgs++;
    this.sentBytes += size;
    if (this.sentMsgs - this.ackMsgs > SLOW_MSGS || this.sentBytes - this.ackBytes > SLOW_BYTES) {
      this.slow();
      return;
    }
    this.enqueue(fr);
    if (
      this.sentMsgs - this.pingMsgs >= PING_EVERY_MSGS ||
      this.sentBytes - this.pingBytes >= PING_EVERY_BYTES
    ) {
      this.ping();
    }
  }

  ping(): void {
    if (this.closing) return;
    const id = ++this.pingSeq;
    this.pings.push({ id, msgs: this.sentMsgs, bytes: this.sentBytes });
    if (this.pings.length > MAX_OUTSTANDING_PINGS) this.pings.shift();
    this.pingMsgs = this.sentMsgs;
    this.pingBytes = this.sentBytes;
    this.lastPingAt = Date.now();
    this.enqueue(frame(OP_PING, Buffer.from(String(id), 'latin1')));
  }

  onPong(payload: Buffer): void {
    if (payload.length === 0 || payload.length > 16) return;
    const id = Number(payload.toString('latin1'));
    if (!Number.isInteger(id) || id <= 0) return;
    let i = -1;
    for (let k = 0; k < this.pings.length; k++) {
      if (this.pings[k].id === id) {
        i = k;
        break;
      }
    }
    if (i < 0) return;
    const p = this.pings[i];
    this.ackMsgs = p.msgs;
    this.ackBytes = p.bytes;
    this.pings.splice(0, i + 1);
  }

  flush(): void {
    if (this.closing) return;
    const s = this.sock;
    if (s.destroyed || !s.writable) return;
    if (this.qHead >= this.q.length) return;
    if (s.writableNeedDrain) return; // 'drain' will call us again
    s.cork();
    while (this.qHead < this.q.length && !s.writableNeedDrain) {
      const b = this.q[this.qHead] as Buffer;
      this.q[this.qHead] = undefined;
      this.qHead++;
      this.qBytes -= b.length;
      s.write(b);
    }
    s.uncork();
    if (this.qHead >= this.q.length) {
      this.q = [];
      this.qHead = 0;
    } else if (this.qHead > 1024 && this.qHead * 2 > this.q.length) {
      this.q = this.q.slice(this.qHead);
      this.qHead = 0;
    }
  }

  // ---- closing

  slow(): void {
    if (this.closing) return;
    dropped++;
    this.closeWith(1013);
  }

  // code === null sends a close frame without a status code
  closeWith(code: number | null): void {
    this.finish(code === null ? frame(OP_CLOSE, EMPTY) : closeFrame(code));
  }

  finish(fr: Buffer | null): void {
    if (this.closing) return;
    this.closing = true;
    this.detach();
    const s = this.sock;
    if (!s.destroyed) {
      try {
        if (s.writable) {
          if (fr) s.write(fr);
          s.end();
        }
      } catch {
        // ignore
      }
      this.killTimer = setTimeout(() => s.destroy(), KILL_MS);
    }
  }

  detach(): void {
    if (this.detached) return;
    this.detached = true;
    clients.delete(this);
    dirty.delete(this);
    for (const name of this.topics) {
      const t = topics.get(name);
      if (t) {
        t.subs.delete(this);
        maybeDropTopic(name, t);
      }
    }
    this.topics.clear();
    this.q = [];
    this.qHead = 0;
    this.qBytes = 0;
    this.pings = [];
    this.rbuf = EMPTY;
    this.dec = null;
    this.text = '';
  }

  onEnd(): void {
    // peer half-closed without (or after) a close frame
    this.finish(null);
  }

  onClose(): void {
    this.closing = true;
    this.detach();
    if (this.killTimer) {
      clearTimeout(this.killTimer);
      this.killTimer = null;
    }
    liveSockets.delete(this.sock);
  }

  // ---- inbound

  onData(chunk: Buffer): void {
    if (this.closing) return;
    this.lastRecv = Date.now();
    this.rbuf = this.rbuf.length === 0 ? chunk : Buffer.concat([this.rbuf, chunk]);
    while (!this.closing) {
      const b = this.rbuf;
      if (b.length < 2) return;
      const b0 = b[0];
      const b1 = b[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;

      if (rsv !== 0) return this.closeWith(1002);
      const isControl = op >= 0x8;
      if (isControl) {
        if (op !== OP_CLOSE && op !== OP_PING && op !== OP_PONG) return this.closeWith(1002);
        if (!fin) return this.closeWith(1002);
        if (len > 125) return this.closeWith(1002);
      } else {
        if (op !== OP_CONT && op !== OP_TEXT && op !== OP_BIN) return this.closeWith(1002);
        if (op === OP_CONT && this.fragOp === 0) return this.closeWith(1002);
        if (op !== OP_CONT && this.fragOp !== 0) return this.closeWith(1002);
      }
      if (!masked) return this.closeWith(1002);
      if (op === OP_BIN) return this.closeWith(1003);

      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        const hi = b.readUInt32BE(2);
        const lo = b.readUInt32BE(6);
        off = 10;
        len = hi !== 0 ? Number.MAX_SAFE_INTEGER : lo;
      }
      if (!isControl && this.fragLen + len > MAX_IN_MSG) return this.closeWith(1009);

      const start = off + 4;
      if (b.length < start + len) return;
      const payload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) payload[i] = b[start + i] ^ b[off + (i & 3)];
      this.rbuf = b.length === start + len ? EMPTY : b.subarray(start + len);

      if (isControl) {
        if (op === OP_PING) {
          this.enqueue(frame(OP_PONG, payload));
        } else if (op === OP_PONG) {
          this.onPong(payload);
        } else {
          // close
          if (len === 1) return this.closeWith(1002);
          if (len >= 2) {
            const code = payload.readUInt16BE(0);
            if (!validCloseCode(code)) return this.closeWith(1002);
            if (!isUtf8(payload.subarray(2))) return this.closeWith(1007);
            return this.closeWith(code);
          }
          return this.closeWith(null);
        }
        continue;
      }

      // text or continuation
      if (op === OP_TEXT) {
        this.fragOp = OP_TEXT;
        this.fragLen = 0;
        this.text = '';
        this.dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
      }
      this.fragLen += len;
      let piece: string;
      try {
        piece = (this.dec as TextDecoder).decode(payload, { stream: !fin });
      } catch {
        return this.closeWith(1007);
      }
      if (fin) {
        const full = this.text + piece;
        this.fragOp = 0;
        this.fragLen = 0;
        this.text = '';
        this.dec = null;
        this.handleText(full);
      } else {
        this.text += piece;
      }
    }
  }

  handleText(t: string): void {
    let m: unknown;
    try {
      m = JSON.parse(t);
    } catch {
      return this.closeWith(1008);
    }
    if (typeof m !== 'object' || m === null || Array.isArray(m)) return this.closeWith(1008);
    const keys = Object.keys(m);
    if (keys.length !== 1) return this.closeWith(1008);
    const k = keys[0];
    const v = (m as Record<string, unknown>)[k];
    if (k !== 'sub' && k !== 'unsub') return this.closeWith(1008);
    if (typeof v !== 'string' || !TOPIC_RE.test(v)) return this.closeWith(1008);
    if (k === 'sub') this.sub(v);
    else this.unsub(v);
  }

  sub(name: string): void {
    if (!this.topics.has(name)) {
      if (this.topics.size >= MAX_TOPICS) return this.closeWith(1008);
      this.topics.add(name);
    }
    const t = getTopic(name);
    t.subs.add(this);
    // Synchronous with publishing: every message <= last is already queued
    // ahead of this answer, every later one will be queued after it.
    this.sendJson({ sub: name, last: t.seq });
  }

  unsub(name: string): void {
    const t = topics.get(name);
    if (t) {
      t.subs.delete(this);
      maybeDropTopic(name, t);
    }
    this.topics.delete(name);
    this.sendJson({ unsub: name });
  }
}

// ---------------------------------------------------------------- publish

function publish(topic: string, data: string): number {
  const t = getTopic(topic);
  const n = ++t.seq;
  if (t.subs.size > 0) {
    const payload = Buffer.from(JSON.stringify({ topic, n, data }), 'utf8');
    const fr = frame(OP_TEXT, payload); // shared by all subscribers
    for (const c of t.subs) c.sendMsg(fr, payload.length);
  }
  return n;
}

function codePointLength(s: string): number {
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

function pathOf(url: string | undefined): string {
  const u = url ?? '/';
  const q = u.indexOf('?');
  return q >= 0 ? u.slice(0, q) : u;
}

function send(res: ServerResponse, status: number, body: unknown, extra?: Record<string, string>): void {
  const b = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(b),
  };
  if (extra) for (const k of Object.keys(extra)) headers[k] = extra[k];
  if (shuttingDown) headers['Connection'] = 'close';
  res.writeHead(status, headers);
  res.end(b);
}

const connTimers = new WeakMap<Socket, ReturnType<typeof setTimeout>>();

function clearConnTimer(s: Socket): void {
  const t = connTimers.get(s);
  if (t) {
    clearTimeout(t);
    connTimers.delete(s);
  }
}

function handleRequest(req: IncomingMessage, res: ServerResponse): void {
  const sock = req.socket;
  res.on('finish', () => clearConnTimer(sock));
  req.on('error', () => {});
  const path = pathOf(req.url);

  if (path === '/publish') {
    if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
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
      if (tooBig) return send(res, 413, { error: 'too large' });
      let body: unknown;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return send(res, 400, { error: 'malformed json' });
      }
      if (typeof body !== 'object' || body === null || Array.isArray(body)) {
        return send(res, 400, { error: 'expected object' });
      }
      const o = body as Record<string, unknown>;
      for (const k of Object.keys(o)) {
        if (k !== 'topic' && k !== 'data') return send(res, 400, { error: 'unknown key' });
      }
      const topic = o.topic;
      const data = o.data;
      if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) return send(res, 400, { error: 'bad topic' });
      if (typeof data !== 'string') return send(res, 400, { error: 'bad data' });
      if (data.length > MAX_DATA && codePointLength(data) > MAX_DATA) {
        return send(res, 413, { error: 'data too large' });
      }
      const n = publish(topic, data);
      send(res, 200, { n });
    });
    return;
  }

  if (path === '/stats') {
    if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
    return send(res, 200, { clients: clients.size, dropped });
  }

  if (path === '/ws') {
    if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
    return send(res, 400, { error: 'not a websocket upgrade' });
  }

  send(res, 404, { error: 'not found' });
}

function rawRespond(socket: Socket, status: number, reason: string, body: unknown): void {
  const b = JSON.stringify(body);
  try {
    socket.end(
      `HTTP/1.1 ${status} ${reason}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(b)}\r\nConnection: close\r\n\r\n${b}`,
    );
  } catch {
    // ignore
  }
  setTimeout(() => socket.destroy(), 1000).unref();
}

function headerTokens(v: string | string[] | undefined): string[] {
  if (v === undefined) return [];
  const s = Array.isArray(v) ? v.join(',') : v;
  return s.split(',').map((x) => x.trim().toLowerCase());
}

function upgradeKey(req: IncomingMessage): string | null {
  if (req.httpVersionMajor < 1 || (req.httpVersionMajor === 1 && req.httpVersionMinor < 1)) return null;
  if (!headerTokens(req.headers['upgrade']).includes('websocket')) return null;
  if (!headerTokens(req.headers['connection']).includes('upgrade')) return null;
  if ((req.headers['sec-websocket-version'] ?? '').toString().trim() !== '13') return null;
  const raw = req.headers['sec-websocket-key'];
  if (typeof raw !== 'string') return null;
  const key = raw.trim();
  if (!/^[A-Za-z0-9+/]{22}==$/.test(key)) return null;
  if (Buffer.from(key, 'base64').length !== 16) return null;
  return key;
}

function handleUpgrade(req: IncomingMessage, socket: Socket, head: Buffer): void {
  clearConnTimer(socket);
  socket.on('error', () => {});
  if (shuttingDown) {
    socket.destroy();
    return;
  }
  const path = pathOf(req.url);
  if (path !== '/ws') {
    if (path === '/publish' || path === '/stats') return rawRespond(socket, 400, 'Bad Request', { error: 'bad request' });
    return rawRespond(socket, 404, 'Not Found', { error: 'not found' });
  }
  if (req.method !== 'GET') return rawRespond(socket, 405, 'Method Not Allowed', { error: 'method not allowed' });
  const key = upgradeKey(req);
  if (key === null) return rawRespond(socket, 400, 'Bad Request', { error: 'not a websocket upgrade' });

  const accept = createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.setNoDelay(true);
  socket.setTimeout(0);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );

  const c = new Client(socket);
  clients.add(c);
  liveSockets.add(socket);
  socket.on('data', (d: Buffer) => c.onData(d));
  socket.on('drain', () => c.flush());
  socket.on('end', () => c.onEnd());
  socket.on('close', () => c.onClose());
  c.sendJson({ hello: EPOCH });
  if (head && head.length > 0) c.onData(Buffer.from(head));
  socket.resume();
}

const server = createServer(
  {
    requestTimeout: CONN_TIMEOUT_MS,
    headersTimeout: CONN_TIMEOUT_MS,
    connectionsCheckingInterval: 500,
  },
  handleRequest,
);

server.on('connection', (s: Socket) => {
  s.on('error', () => {});
  const t = setTimeout(() => s.destroy(), CONN_TIMEOUT_MS);
  connTimers.set(s, t);
  s.on('close', () => clearConnTimer(s));
});

server.on('upgrade', handleUpgrade);

server.on('clientError', (err: NodeJS.ErrnoException, socket: Socket) => {
  if (socket.writable && !socket.destroyed) {
    const status = err.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? '408 Request Timeout' : '400 Bad Request';
    try {
      socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    } catch {
      // ignore
    }
    setTimeout(() => socket.destroy(), 500).unref();
  } else {
    socket.destroy();
  }
});

server.on('error', (err: Error) => {
  console.error('server error:', err);
  process.exit(1);
});

// Keepalive and idle detection.
setInterval(() => {
  const now = Date.now();
  for (const c of clients) {
    if (now - c.lastRecv > IDLE_MS) {
      c.closeWith(1001);
      continue;
    }
    if (now - c.lastPingAt >= KEEPALIVE_PING_MS) c.ping();
  }
}, 500);

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  server.close();
  for (const c of Array.from(clients)) c.closeWith(1001);
  try {
    server.closeIdleConnections();
  } catch {
    // ignore
  }
  const done = (): void => {
    for (const s of liveSockets) s.destroy();
    process.exit(0);
  };
  const hard = setTimeout(done, 1500);
  const poll = setInterval(() => {
    if (liveSockets.size === 0) {
      clearTimeout(hard);
      clearInterval(poll);
      done();
    }
  }, 25);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('uncaughtException', (err: Error) => {
  console.error('uncaught:', err);
});

server.listen(PORT, HOST, () => {
  console.log(`fanout listening on ${HOST}:${PORT}`);
});

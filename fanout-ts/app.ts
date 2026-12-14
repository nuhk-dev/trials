// Fan-out over WebSocket: one publisher's message goes to every subscriber, in
// order, exactly once, and a slow listener is dropped instead of stalling others.
//
// Frame parsing/encoding (masking, fragmentation, UTF-8, control-frame checks,
// 1002/1007/1009 policy) comes from the `ws` package (MIT), used through its
// Receiver and Sender. The opening handshake is answered here directly,
// per RFC 6455 section 4.2.2, because standard clients send a multi-token
// "Connection: keep-alive, Upgrade" value that some libraries reject.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { EventEmitter } from 'node:events';
import type { Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import WsPkg from 'ws';

interface ReceiverLike extends EventEmitter {
  add(data: Buffer): void;
  end(): void;
}

const WS = WsPkg as unknown as {
  Receiver: new (o: Record<string, unknown>) => ReceiverLike;
  Sender: { frame(data: Buffer, opts: Record<string, unknown>): Buffer };
};

const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA = 16384; // characters of `data`
const MAX_BODY = 1 << 20; // hard cap on an HTTP request body
const MAX_TOPICS = 200; // per client
const SLOW_MSGS = 1000; // pending messages for one client
const SLOW_BYTES = 1 << 20; // pending bytes of `data` for one client
const SLOW_CLOSE_MS = 100; // act well inside the 2 s allowance
const PUMP_LIMIT = 64 * 1024; // stop pushing into a socket that already holds this
const PING_MS = 3000;
const IDLE_MS = 10000;
const REQ_TIMEOUT_MS = 10000;
const MAX_PAYLOAD = 4096;
const MAX_CLOSE_REASON = 123;
const FORCE_MS = 900; // break the connection if the close frame never lands
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'; // RFC 6455 section 1.3

const EMPTY = Buffer.alloc(0);
const OP_TEXT = 1;
const OP_CLOSE = 8;
const OP_PING = 9;
const OP_PONG = 10;

function wsFrame(payload: Buffer, opcode: number): Buffer {
  return WS.Sender.frame(payload, { fin: true, rsv1: false, opcode, mask: false });
}

// ------------------------------------------------------------------ websocket

// One server-side WebSocket connection: handshake is done, the socket is
// wired to a ws Receiver, and frames go out through ws's Sender.
class Conn {
  readonly socket: Socket;
  state: 'open' | 'closing' | 'closed' = 'open';
  buffered = 0; // bytes handed to the socket, not yet flushed
  private force: ReturnType<typeof setTimeout> | null = null;
  private readonly rx: ReceiverLike;
  onMsg: (data: Buffer, isBinary: boolean) => void = () => {};
  onActivity: () => void = () => {};
  onPeerClose: () => void = () => {};
  onClosed: () => void = () => {};

  constructor(socket: Socket) {
    this.socket = socket;
    socket.setNoDelay(true);
    const rx = new WS.Receiver({
      isServer: true,
      maxPayload: MAX_PAYLOAD,
      skipUTF8Validation: false,
      perMessageDeflate: false,
    });
    this.rx = rx;
    rx.on('message', (data: Buffer, isBinary: boolean) => {
      this.onActivity();
      this.onMsg(data, isBinary);
    });
    rx.on('ping', (data: Buffer) => {
      this.onActivity();
      this.sendFrame(wsFrame(data, OP_PONG)); // same payload, per RFC 6455
    });
    rx.on('pong', () => {
      this.onActivity();
    });
    rx.on('close', (code: number, reason: Buffer) => {
      this.onActivity();
      this.answerClose(code, reason);
    });
    rx.on('finish', () => {
      this.onClosed();
      this.socket.destroy();
    });
    rx.on('error', () => this.terminate());
    socket.on('data', (d: Buffer) => rx.add(d));
    socket.on('end', () => {
      rx.end(); // 'finish' (clean) follows, which cleans up
      this.socket.destroy();
    });
    socket.on('close', () => {
      this.state = 'closed';
      this.onClosed();
    });
    socket.on('error', () => {
      /* 'close' follows */
    });
  }

  // Process bytes that arrived with the upgrade request, once callbacks are wired.
  start(head: Buffer): void {
    if (head.length > 0) this.rx.add(head);
  }

  sendText(s: string, cb?: () => void): void {
    if (this.state !== 'open') {
      if (cb !== undefined) cb();
      return;
    }
    this.sendFrame(wsFrame(Buffer.from(s, 'utf8'), OP_TEXT), cb);
  }

  ping(): void {
    if (this.state === 'open') this.sendFrame(wsFrame(EMPTY, OP_PING));
  }

  // Close handshake: send a close frame, then FIN; break the connection if
  // the peer never finishes its side.
  close(code: number, reason: string): void {
    if (this.state === 'closed') {
      this.socket.destroy();
      return;
    }
    if (this.state === 'closing') return;
    this.state = 'closing';
    this.sendFrame(wsFrame(closePayload(code, Buffer.from(reason, 'utf8')), OP_CLOSE));
    this.socket.end();
    this.armForce();
  }

  terminate(): void {
    this.socket.destroy();
  }

  private answerClose(code: number, reason: Buffer): void {
    if (this.state === 'open') {
      // Peer-initiated (or protocol violation, with the code Receiver chose):
      // echo the close, end the connection. 1005/1006/1015 must not go on the
      // wire, so an empty close frame answers an empty close.
      this.state = 'closing';
      const echoable = code >= 1000 && code <= 4999 && code !== 1005 && code !== 1006 && code !== 1015;
      this.sendFrame(wsFrame(echoable ? closePayload(code, reason) : EMPTY, OP_CLOSE));
      this.socket.end();
      this.armForce();
    }
    this.onPeerClose();
  }

  private armForce(): void {
    if (this.force !== null) return;
    this.force = setTimeout(() => {
      this.force = null;
      this.socket.destroy();
    }, FORCE_MS);
    this.force.unref();
  }

  private sendFrame(f: Buffer, cb?: () => void): void {
    if (this.socket.destroyed) {
      if (cb !== undefined) cb();
      return;
    }
    this.buffered += f.length;
    this.socket.write(f, () => {
      this.buffered -= f.length;
      if (cb !== undefined) cb();
    });
  }
}

function closePayload(code: number, reason: Buffer): Buffer {
  const r = reason.subarray(0, MAX_CLOSE_REASON);
  const p = Buffer.allocUnsafe(2 + r.length);
  p.writeUInt16BE(code, 0);
  r.copy(p, 2);
  return p;
}

// ---------------------------------------------------------------- fan-out core

interface QItem {
  readonly s: string;
  readonly bytes: number;
}

interface Client {
  readonly conn: Conn;
  readonly subs: Set<string>;
  queue: QItem[];
  qmsgs: number; // messages enqueued and not yet flushed to the socket
  qbytes: number; // bytes of `data` in those messages
  lastSeen: number; // last time this client sent us anything (pong counts)
  slowTimer: ReturnType<typeof setTimeout> | null;
  closing: boolean;
  closed: boolean;
}

const EPOCH = randomUUID(); // one value per process, new on every start
const topicSeq = new Map<string, number>(); // topic -> highest number handed out
const subscribers = new Map<string, Set<Client>>(); // topic -> subscribers
const clients = new Set<Client>();

let dropped = 0; // closed for being slow
let shuttingDown = false;
let pingTimer: ReturnType<typeof setInterval> | null = null;
let serverRef: Server | null = null;

// Numbering and hand-off happen in one synchronous block, so a publish that is
// answered has already been handed to every subscriber of the moment, and two
// publishes can never interleave their numbers.
function publish(topic: string, data: string): number {
  const n = (topicSeq.get(topic) ?? 0) + 1;
  topicSeq.set(topic, n);
  const s = JSON.stringify({ topic, n, data });
  const bytes = Buffer.byteLength(data);
  const subs = subscribers.get(topic);
  if (subs !== undefined) {
    for (const c of subs) enqueue(c, s, bytes);
  }
  return n;
}

function enqueue(c: Client, s: string, bytes: number): void {
  if (c.closing || c.closed) return;
  c.queue.push({ s, bytes });
  c.qmsgs += 1;
  c.qbytes += bytes;
  pump(c);
  if (c.qmsgs > SLOW_MSGS || c.qbytes > SLOW_BYTES) markSlow(c);
}

// Move queued messages into the socket. The write callback fires once the
// bytes are out of our hands, which is exactly when they stop counting as
// "waiting".
function pump(c: Client): void {
  if (c.closing || c.closed) {
    c.queue.length = 0;
    return;
  }
  while (c.queue.length > 0) {
    const it = c.queue[0];
    c.queue.shift();
    c.conn.sendText(it.s, () => {
      c.qmsgs -= 1;
      c.qbytes -= it.bytes;
      if (c.queue.length > 0) pump(c);
    });
    if (c.conn.buffered > PUMP_LIMIT) break;
  }
}

function markSlow(c: Client): void {
  if (c.slowTimer !== null || c.closing) return;
  dropped += 1;
  c.slowTimer = setTimeout(() => {
    c.slowTimer = null;
    closeClient(c, 1013, 'slow consumer');
  }, SLOW_CLOSE_MS);
  c.slowTimer.unref();
}

function closeClient(c: Client, code: number, reason: string): void {
  if (c.closing) return;
  c.closing = true;
  c.queue.length = 0;
  c.conn.close(code, reason);
}

function cleanup(c: Client): void {
  if (c.closed) return;
  c.closed = true;
  clients.delete(c);
  for (const t of c.subs) {
    const set = subscribers.get(t);
    if (set !== undefined) {
      set.delete(c);
      if (set.size === 0) subscribers.delete(t);
    }
  }
  c.subs.clear();
  c.queue.length = 0;
  c.qmsgs = 0;
  c.qbytes = 0;
  if (c.slowTimer !== null) {
    clearTimeout(c.slowTimer);
    c.slowTimer = null;
  }
}

function onMessage(c: Client, data: Buffer, isBinary: boolean): void {
  if (c.closing) return;
  if (isBinary) {
    closeClient(c, 1003, 'binary messages are not accepted');
    return;
  }
  let obj: unknown;
  try {
    obj = JSON.parse(data.toString('utf8'));
  } catch {
    closeClient(c, 1008, 'malformed message');
    return;
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    closeClient(c, 1008, 'malformed message');
    return;
  }
  const o = obj as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== 1) {
    closeClient(c, 1008, 'malformed message');
    return;
  }
  const key = keys[0];
  if (key !== 'sub' && key !== 'unsub') {
    closeClient(c, 1008, 'unknown key');
    return;
  }
  const topic = o[key];
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) {
    closeClient(c, 1008, 'bad topic');
    return;
  }
  if (key === 'sub') {
    if (!c.subs.has(topic) && c.subs.size >= MAX_TOPICS) {
      closeClient(c, 1008, 'too many topics');
      return;
    }
    // Snapshot the sequence number, then subscribe: every message above it is
    // handed to this client, in order, once. Re-subscribing changes nothing.
    const last = topicSeq.get(topic) ?? 0;
    c.subs.add(topic);
    let set = subscribers.get(topic);
    if (set === undefined) {
      set = new Set();
      subscribers.set(topic, set);
    }
    set.add(c);
    c.conn.sendText(JSON.stringify({ sub: topic, last }));
    return;
  }
  c.subs.delete(topic);
  const set = subscribers.get(topic);
  if (set !== undefined) {
    set.delete(c);
    if (set.size === 0) subscribers.delete(topic);
  }
  c.conn.sendText(JSON.stringify({ unsub: topic }));
}

function onConnection(conn: Conn, head: Buffer): void {
  const c: Client = {
    conn,
    subs: new Set(),
    queue: [],
    qmsgs: 0,
    qbytes: 0,
    lastSeen: Date.now(),
    slowTimer: null,
    closing: false,
    closed: false,
  };
  clients.add(c);
  conn.onActivity = () => {
    c.lastSeen = Date.now();
  };
  conn.onMsg = (data: Buffer, isBinary: boolean) => onMessage(c, data, isBinary);
  conn.onPeerClose = () => cleanup(c);
  conn.onClosed = () => cleanup(c);
  conn.sendText(JSON.stringify({ hello: EPOCH }));
  conn.start(head);
}

// Ping everyone; drop anyone who has been silent for 10 s (within 3 s of it).
function tick(): void {
  const now = Date.now();
  for (const c of [...clients]) {
    if (c.closing) continue;
    if (now - c.lastSeen > IDLE_MS) {
      closeClient(c, 1000, 'idle');
      continue;
    }
    c.conn.ping();
  }
}

// ----------------------------------------------------------------------- http

function sendJSON(res: ServerResponse, code: number, obj: unknown, extra?: Record<string, string>): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    ...extra,
  });
  res.end(body);
}

const REASON_PHRASE: Record<number, string> = {
  400: 'Bad Request',
  404: 'Not Found',
  405: 'Method Not Allowed',
};

// Answer on a raw socket: the request was not a valid upgrade (or not GET),
// so there is no HTTP response object to answer with.
function rejectUpgrade(socket: Socket, code: number, msg: string, extra?: Record<string, string>): void {
  const body = JSON.stringify({ error: msg });
  const lines = [
    `HTTP/1.1 ${code} ${REASON_PHRASE[code] ?? 'Bad Request'}`,
    'content-type: application/json',
    `content-length: ${Buffer.byteLength(body)}`,
    'connection: close',
  ];
  if (extra !== undefined) {
    for (const [k, v] of Object.entries(extra)) lines.push(`${k}: ${v}`);
  }
  socket.write(`${lines.join('\r\n')}\r\n\r\n${body}`);
  socket.destroy();
}

function headerTokens(v: string | string[] | undefined): string[] {
  const s = Array.isArray(v) ? v.join(',') : (v ?? '');
  return s.split(',').map((t) => t.trim().toLowerCase());
}

function firstHeader(v: string | string[] | undefined): string {
  return Array.isArray(v) ? (v[0] ?? '') : (v ?? '');
}

function readBody(req: IncomingMessage, res: ServerResponse, cb: (buf: Buffer) => void): void {
  const chunks: Buffer[] = [];
  let size = 0;
  let done = false;
  req.on('data', (chunk: Buffer) => {
    if (done) return;
    size += chunk.length;
    if (size > MAX_BODY) {
      done = true;
      sendJSON(res, 413, { error: 'body too large' });
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (done) return;
    done = true;
    cb(Buffer.concat(chunks));
  });
  req.on('error', () => {
    if (done) return;
    done = true;
    sendJSON(res, 400, { error: 'bad request' });
  });
}

function parsePublish(buf: Buffer): { ok: true; topic: string; data: string } | { ok: false; code: number; msg: string } {
  let obj: unknown;
  try {
    obj = JSON.parse(buf.toString('utf8'));
  } catch {
    return { ok: false, code: 400, msg: 'malformed json' };
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    return { ok: false, code: 400, msg: 'malformed json' };
  }
  const o = obj as Record<string, unknown>;
  if (Object.keys(o).length !== 2 || typeof o.topic !== 'string' || typeof o.data !== 'string') {
    return { ok: false, code: 400, msg: 'need {topic, data}' };
  }
  if (!TOPIC_RE.test(o.topic)) {
    return { ok: false, code: 400, msg: 'bad topic' };
  }
  if (o.data.length > MAX_DATA) {
    return { ok: false, code: 413, msg: 'data too long' };
  }
  return { ok: true, topic: o.topic, data: o.data };
}

function requestPath(url: string | undefined): string | null {
  try {
    return new URL(url ?? '/', 'http://127.0.0.1').pathname;
  } catch {
    return null;
  }
}

function onRequest(req: IncomingMessage, res: ServerResponse): void {
  const path = requestPath(req.url);
  if (path === null) {
    sendJSON(res, 400, { error: 'bad url' });
    return;
  }
  if (path === '/publish') {
    if (req.method !== 'POST') {
      sendJSON(res, 405, { error: 'method not allowed' }, { allow: 'POST' });
      return;
    }
    readBody(req, res, (buf) => {
      const parsed = parsePublish(buf);
      if (!parsed.ok) {
        sendJSON(res, parsed.code, { error: parsed.msg });
        return;
      }
      sendJSON(res, 200, { n: publish(parsed.topic, parsed.data) });
    });
    return;
  }
  if (path === '/stats') {
    if (req.method !== 'GET') {
      sendJSON(res, 405, { error: 'method not allowed' }, { allow: 'GET' });
      return;
    }
    sendJSON(res, 200, { clients: clients.size, dropped });
    return;
  }
  if (path === '/ws') {
    if (req.method !== 'GET') {
      sendJSON(res, 405, { error: 'method not allowed' }, { allow: 'GET' });
      return;
    }
    // A GET without an upgrade is not a valid WebSocket handshake.
    sendJSON(res, 400, { error: 'not a websocket upgrade' });
    return;
  }
  sendJSON(res, 404, { error: 'not found' });
}

// Handshake, RFC 6455 section 4.2.2: GET, an Upgrade header that contains the
// "websocket" token, a Connection header that contains the "upgrade" token
// (so "keep-alive, Upgrade" from browsers and standard clients is fine), a
// non-empty Sec-WebSocket-Key, and version 13.
function onUpgrade(req: IncomingMessage, raw: Duplex, head: Buffer): void {
  const socket = raw as unknown as Socket;
  const path = requestPath(req.url);
  if (req.method !== 'GET') {
    rejectUpgrade(socket, 405, 'method not allowed', { allow: 'GET' });
    return;
  }
  if (path !== '/ws') {
    rejectUpgrade(socket, 404, 'not found');
    return;
  }
  const key = firstHeader(req.headers['sec-websocket-key']);
  const version = firstHeader(req.headers['sec-websocket-version']);
  if (
    !headerTokens(req.headers.upgrade).includes('websocket') ||
    !headerTokens(req.headers.connection).includes('upgrade') ||
    key === '' ||
    version !== '13'
  ) {
    rejectUpgrade(socket, 400, 'not a websocket upgrade');
    return;
  }
  const accept = createHash('sha1').update(`${key}${GUID}`, 'utf8').digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  // The per-socket inactivity timeout is for unfinished HTTP requests. On an
  // upgraded socket the keepalive ping and the idle rule govern instead.
  socket.setTimeout(0);
  onConnection(new Conn(socket), head);
}

// --------------------------------------------------------------------- server

export interface AppHandle {
  readonly server: Server;
  readonly port: number;
  close(): Promise<void>;
}

export function startServer(port: number): Promise<AppHandle> {
  const server = createServer(onRequest);
  serverRef = server;
  // A request (headers and body) that stalls for 10 s is dropped, and any
  // socket that sends no bytes for 10 s is dropped: a dead client cannot pin
  // resources. (requestTimeout alone does not fire for a silent socket.)
  server.requestTimeout = REQ_TIMEOUT_MS;
  server.headersTimeout = 15000;
  server.keepAliveTimeout = 5000;
  server.timeout = REQ_TIMEOUT_MS;
  server.on('timeout', (sock: Socket) => {
    sock.destroy();
  });
  server.on('upgrade', onUpgrade);

  return new Promise<AppHandle>((resolveListen) => {
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const realPort = typeof addr === 'object' && addr !== null ? addr.port : port;
      pingTimer = setInterval(tick, PING_MS);
      resolveListen({
        server,
        port: realPort,
        close: () =>
          new Promise<void>((done) => {
            if (pingTimer !== null) {
              clearInterval(pingTimer);
              pingTimer = null;
            }
            for (const c of [...clients]) closeClient(c, 1001, 'bye');
            server.close(() => done());
            setTimeout(() => {
              server.closeIdleConnections();
            }, 50);
            setTimeout(() => {
              server.closeAllConnections();
              done();
            }, 400);
          }),
      });
    });
  });
}

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  if (pingTimer !== null) {
    clearInterval(pingTimer);
    pingTimer = null;
  }
  if (serverRef !== null) {
    serverRef.close();
    serverRef.closeIdleConnections();
  }
  for (const c of [...clients]) closeClient(c, 1001, 'server shutting down');
  // Close frames need a moment to leave; never take longer than the allowance.
  setTimeout(() => process.exit(0), 1200).unref();
  const check = setInterval(() => {
    if (clients.size === 0) process.exit(0);
  }, 25);
  check.unref();
}

function isMain(): boolean {
  const arg = process.argv[1];
  if (arg === undefined) return false;
  try {
    return resolve(arg) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

function main(): void {
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  const raw = process.env.PORT;
  const port = raw === undefined || raw === '' ? 0 : Number(raw);
  void startServer(Number.isFinite(port) ? port : 0).then((h) => {
    process.stdout.write(`listening on 127.0.0.1:${h.port}\n`);
  });
}

if (isMain()) main();

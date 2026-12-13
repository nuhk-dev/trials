// Fan-out over WebSocket: one publisher's message goes to every subscriber, in
// order, exactly once, and a slow listener is dropped instead of stalling others.
//
// Framing, masking, fragmentation, UTF-8 checks, ping/pong and close handshakes
// come from the `ws` package (MIT). Everything below is the fan-out policy.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Socket } from 'node:net';
import wsPkg from 'ws';

const { WebSocketServer } = wsPkg;
type RawData = wsPkg.RawData;
type WSConn = wsPkg.WebSocket;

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

const READY_OPEN = 1;
const READY_CLOSED = 3;

interface QItem {
  readonly s: string;
  readonly bytes: number;
}

interface Client {
  readonly ws: WSConn;
  readonly subs: Set<string>;
  queue: QItem[];
  qmsgs: number; // messages enqueued and not yet flushed to the socket
  qbytes: number; // bytes of `data` in those messages
  lastSeen: number; // last time this client sent us anything (pong counts)
  slowTimer: ReturnType<typeof setTimeout> | null;
  forceTimer: ReturnType<typeof setTimeout> | null;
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

function sendJSON(res: ServerResponse, code: number, obj: unknown, extra?: Record<string, string>): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    ...extra,
  });
  res.end(body);
}

// ---------------------------------------------------------------- fan-out core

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

// Move queued messages into the socket. The send callback fires once the bytes
// are out of our hands, which is exactly when they stop counting as "waiting".
function pump(c: Client): void {
  if (c.closing || c.closed) {
    c.queue.length = 0;
    return;
  }
  while (c.queue.length > 0) {
    const it = c.queue[0];
    c.queue.shift();
    c.ws.send(it.s, () => {
      c.qmsgs -= 1;
      c.qbytes -= it.bytes;
      if (c.queue.length > 0) pump(c);
    });
    if (c.ws.bufferedAmount > PUMP_LIMIT) break;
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
  if (c.ws.readyState === READY_OPEN) {
    try {
      c.ws.close(code, reason);
    } catch {
      c.ws.terminate();
      return;
    }
    // If the peer never reads (so the close frame never lands), break the
    // connection instead of hanging around.
    c.forceTimer = setTimeout(() => {
      c.forceTimer = null;
      if (c.ws.readyState !== READY_CLOSED) c.ws.terminate();
    }, 900);
    c.forceTimer.unref();
  } else {
    c.ws.terminate();
  }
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
  if (c.forceTimer !== null) {
    clearTimeout(c.forceTimer);
    c.forceTimer = null;
  }
}

// ------------------------------------------------------------------ websocket

function toText(d: RawData): string {
  if (Buffer.isBuffer(d)) return d.toString('utf8');
  if (Array.isArray(d)) return Buffer.concat(d).toString('utf8');
  if (d instanceof ArrayBuffer) return Buffer.from(d).toString('utf8');
  const v = d as unknown as ArrayBufferView;
  return Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('utf8');
}

function fail(c: Client, code: number, reason: string): void {
  closeClient(c, code, reason);
}

function onMessage(c: Client, data: RawData, isBinary: boolean): void {
  c.lastSeen = Date.now();
  if (c.closing) return;
  if (isBinary) {
    fail(c, 1003, 'binary messages are not accepted');
    return;
  }
  let obj: unknown;
  try {
    obj = JSON.parse(toText(data));
  } catch {
    fail(c, 1008, 'malformed message');
    return;
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    fail(c, 1008, 'malformed message');
    return;
  }
  const o = obj as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== 1) {
    fail(c, 1008, 'malformed message');
    return;
  }
  const key = keys[0];
  if (key !== 'sub' && key !== 'unsub') {
    fail(c, 1008, 'unknown key');
    return;
  }
  const topic = o[key];
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) {
    fail(c, 1008, 'bad topic');
    return;
  }
  if (key === 'sub') {
    if (!c.subs.has(topic) && c.subs.size >= MAX_TOPICS) {
      fail(c, 1008, 'too many topics');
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
    c.ws.send(JSON.stringify({ sub: topic, last }));
    return;
  }
  c.subs.delete(topic);
  const set = subscribers.get(topic);
  if (set !== undefined) {
    set.delete(c);
    if (set.size === 0) subscribers.delete(topic);
  }
  c.ws.send(JSON.stringify({ unsub: topic }));
}

function onConnection(ws: WSConn): void {
  const c: Client = {
    ws,
    subs: new Set(),
    queue: [],
    qmsgs: 0,
    qbytes: 0,
    lastSeen: Date.now(),
    slowTimer: null,
    forceTimer: null,
    closing: false,
    closed: false,
  };
  clients.add(c);
  ws.send(JSON.stringify({ hello: EPOCH }));
  ws.on('message', (data: RawData, isBinary: boolean) => onMessage(c, data, isBinary));
  ws.on('pong', () => {
    c.lastSeen = Date.now();
  });
  ws.on('ping', () => {
    c.lastSeen = Date.now();
  });
  ws.on('close', () => cleanup(c));
  ws.on('error', () => {
    /* 'close' follows and frees everything */
  });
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
    try {
      c.ws.ping();
    } catch {
      /* socket is dying; 'close' will clean it up */
    }
  }
}

// ----------------------------------------------------------------------- http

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

function onRequest(req: IncomingMessage, res: ServerResponse): void {
  let path: string;
  try {
    path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
  } catch {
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
    // Reached only by requests without upgrade headers: not a valid upgrade.
    sendJSON(res, 400, { error: 'not a websocket upgrade' });
    return;
  }
  sendJSON(res, 404, { error: 'not found' });
}

// --------------------------------------------------------------------- server

export interface AppHandle {
  readonly server: Server;
  readonly port: number;
  close(): Promise<void>;
}

export function startServer(port: number): Promise<AppHandle> {
  const server = createServer(onRequest);
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_PAYLOAD, // over 4096 bytes -> 1009, checked as frames arrive
    perMessageDeflate: false,
    clientTracking: false,
    closeTimeout: 1500,
  });
  server.requestTimeout = REQ_TIMEOUT_MS;
  server.headersTimeout = 15000;
  server.keepAliveTimeout = 5000;
  serverRef = server;

  // ws validates method / Upgrade / Sec-WebSocket-Key / Sec-WebSocket-Version
  // and answers 400 (405 for a non-GET) when they are not right.
  server.on('upgrade', (req: IncomingMessage, socket: Socket, head: Buffer) => {
    let path: string;
    try {
      path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    } catch {
      socket.destroy();
      return;
    }
    if (path !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws: WSConn) => {
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws: WSConn) => onConnection(ws));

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

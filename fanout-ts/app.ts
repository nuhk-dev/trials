// Fan-out service: HTTP publish/stats + raw RFC 6455 WebSocket fan-out.
// No dependencies. Runs on Node 24 with type stripping: `node app.ts`.
import type { Socket } from 'node:net';
import { randomUUID, createHash } from 'node:crypto';
import { createServer } from 'node:http';
import * as v8 from 'node:v8';

// V8 frees per-connection garbage on major GCs, and only returns pages to the
// OS later. After connection churn the heap can sit tens of MB above baseline
// for seconds, which looks like a leak to an outside observer. Two defenses:
// ask V8 for a manual gc() (cheap to try), and periodically allocate a large
// untouched ArrayBuffer, whose external-memory pressure forces GCs promptly.
// Untouched ArrayBuffer pages cost no RSS but push V8 past its GC threshold.
try {
  v8.setFlagsFromString('--expose-gc');
} catch {
  /* ignore */
}
const GC_PEEK = () => (globalThis as { gc?: () => void }).gc;
let gcTick = 0;
function keepHeapTrimmed(): void {
  const g = GC_PEEK();
  if (typeof g === 'function') {
    if ((++gcTick & 511) === 0) g();
    return;
  }
  if ((++gcTick & 255) === 0) {
    const a = new ArrayBuffer(16 << 20); // 16 MB, never touched: RSS-free GC pressure
    void a;
  }
}

const PORT = Number(process.env.PORT || 3000);
const HOST = '127.0.0.1';
const HELLO = randomUUID(); // stable for process life, different each start

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_IN_MSG = 4096; // inbound WS message size limit
const MAX_TOPICS = 200; // per client
const MAX_QUEUE_BYTES = 1048576; // > 1 MiB of queued data closes the client
const MAX_QUEUE_MSGS = 1000; // > 1000 queued messages closes the client
const PING_MS = 3000; // ping every client at least this often
const IDLE_MS = 10000; // no frames from client for this long -> close soon
const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA = 16384; // chars
// Standard JSON writers (e.g. Python json.dumps with its default ensure_ascii)
// escape every non-ASCII char as 12 bytes, so a legal 16384-char body can be
// ~200 KB of JSON. 1 MiB is a generous OOM guard only.
const MAX_BODY = 1048576;
const REQ_TIMEOUT_MS = 10000; // rule 9: incomplete request/upgrade dies in 10 s
const EMPTY_BUF = Buffer.alloc(0);

type Entry = { buf: Buffer; bytes: number };
type Frag = { parts: Buffer[] };

type Client = {
  socket: Socket;
  buf: Buffer;
  frag: Frag | null;
  subs: Set<string>;
  queue: Entry[];
  qBytes: number; // queued data bytes (messages only)
  qCount: number; // queued messages
  pumping: boolean;
  lastSeen: number;
  closing: boolean; // close frame sent / closing now
  done: boolean; // cleaned up, gone
  wsDone: boolean; // handshake completed (counts as a client)
};

const clients = new Set<Client>();
const topics = new Map<string, { seq: number }>();
const subscribers = new Map<string, Set<Client>>();
let dropped = 0;
let nextId = 0;
let shuttingDown = false;
const DBG = process.env.FANOUT_DEBUG === '1';
let connSeq = 0;

// ---------- frame building (server frames are never masked) ----------

// One buffer per frame: a frame must be a single atomic write so control
// frames can interleave between frames but never inside one.
function frameChunks(opcode: number, payload: Buffer | null): Buffer {
  const len = payload === null ? 0 : payload.length;
  const finOpcode = 0x80 | opcode;
  if (len < 126) {
    const b = Buffer.allocUnsafe(2 + len);
    b[0] = finOpcode;
    b[1] = len;
    if (payload !== null) payload.copy(b, 2);
    return b;
  }
  const b = Buffer.allocUnsafe(4 + len);
  b[0] = finOpcode;
  b[1] = 126;
  b.writeUInt16BE(len, 2);
  if (payload !== null) payload.copy(b, 4);
  return b;
}

function tryWrite(c: Client, buf: Buffer): boolean {
  if (c.done) return false;
  try {
    c.socket.write(buf);
    return true;
  } catch {
    return false;
  }
}

// ---------- client lifecycle ----------

// hard=true: break the connection now. hard=false: flush what is queued
// (e.g. a close frame) via end(), then destroy after destroyMs anyway.
function cleanup(c: Client, hard: boolean, destroyMs: number): void {
  if (c.done) return;
  c.done = true;
  if (c.wsDone) clients.delete(c);
  for (const t of c.subs) {
    const s = subscribers.get(t);
    if (s) {
      s.delete(c);
      if (s.size === 0) subscribers.delete(t);
    }
  }
  c.subs.clear();
  c.queue.length = 0;
  c.qBytes = 0;
  c.qCount = 0;
  c.frag = null;
  c.buf = Buffer.alloc(0);
  if (hard) {
    try {
      c.socket.destroy();
    } catch {
      /* ignore */
    }
  } else {
    try {
      c.socket.end();
    } catch {
      /* ignore */
    }
    setTimeout(() => {
      try {
        c.socket.destroy();
      } catch {
        /* ignore */
      }
    }, destroyMs).unref();
  }
}

function closeFramePayload(code: number, reason: string): Buffer {
  const r = Buffer.from(reason, 'utf8').subarray(0, 120);
  const b = Buffer.allocUnsafe(2 + r.length);
  b.writeUInt16BE(code, 0);
  r.copy(b, 2);
  return b;
}

// Send a close frame if we can, then guarantee the socket is gone soon.
function closeClient(c: Client, code: number, destroyMs: number): void {
  if (c.done) return;
  if (!c.closing) {
    c.closing = true;
    if (c.wsDone) tryWrite(c, frameChunks(0x08, closeFramePayload(code, 'bye')));
  }
  // Removes from stats/subscriptions now; flush queued close via end(),
  // and break the connection after destroyMs no matter what.
  cleanup(c, false, destroyMs);
}

// Protocol violation: best-effort close with `code`, then gone.
function closeProto(c: Client, code: number): void {
  closeClient(c, code, 800);
}

function slowClose(c: Client): void {
  dropped++;
  // 1013 if the client can still be told (close frame flushes as it drains),
  // otherwise the timed destroy below breaks the connection (within 2 s).
  closeClient(c, 1013, 1900);
}

// ---------- per-client write pump (ordering + backpressure) ----------

function enqueue(c: Client, e: Entry): void {
  if (c.closing || c.done) return;
  c.queue.push(e);
  c.qBytes += e.bytes;
  c.qCount++;
  if (c.qBytes > MAX_QUEUE_BYTES || c.qCount > MAX_QUEUE_MSGS) {
    slowClose(c);
    return;
  }
  void pump(c);
}

async function pump(c: Client): Promise<void> {
  if (c.pumping) return;
  c.pumping = true;
  try {
    while (c.queue.length > 0 && !c.done) {
      const e = c.queue[0];
      let ok = true;
      try {
        ok = c.socket.write(e.buf);
      } catch {
        return;
      }
      c.queue.shift();
      c.qBytes -= e.bytes;
      c.qCount--;
      if (!ok && !c.done) {
        await new Promise<void>((resolve) => {
          const done = (): void => {
            c.socket.off('drain', onDrain);
            c.socket.off('close', onEnd);
            c.socket.off('error', onEnd);
            resolve();
          };
          const onDrain = (): void => done();
          const onEnd = (): void => done();
          c.socket.once('drain', onDrain);
          c.socket.once('close', onEnd);
          c.socket.once('error', onEnd);
        });
      }
    }
  } catch {
    /* socket gone */
  } finally {
    c.pumping = false;
  }
  if (!c.done && !c.closing && c.queue.length > 0) void pump(c);
}

function sendJson(c: Client, obj: unknown): void {
  const p = Buffer.from(JSON.stringify(obj), 'utf8');
  enqueue(c, { buf: frameChunks(0x01, p), bytes: 0 });
}

// ---------- publish ----------

function publishNow(topic: string, data: string): number {
  let t = topics.get(topic);
  if (t === undefined) {
    t = { seq: 0 };
    topics.set(topic, t);
  }
  const n = ++t.seq;
  if (DBG) console.log(`[pubdbg] ${topic} n=${n} subs=${subscribers.get(topic)?.size ?? 0}`);
  const subs = subscribers.get(topic);
  if (subs !== undefined && subs.size > 0) {
    const json = JSON.stringify({ topic, n, data });
    const payload = Buffer.from(json, 'utf8');
    const buf = frameChunks(0x01, payload); // one frame, shared across subscribers
    const bytes = Buffer.byteLength(data, 'utf8');
    for (const c of [...subs]) enqueue(c, { buf, bytes });
  }
  return n;
}

// ---------- inbound frame handling ----------

const fatalUtf8 = new TextDecoder('utf-8', { fatal: true });

function validUtf8(b: Buffer): boolean {
  try {
    fatalUtf8.decode(b);
    return true;
  } catch {
    return false;
  }
}

function validCloseCode(code: number): boolean {
  if (code >= 3000 && code <= 4999) return true;
  return [1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014].includes(code);
}

function onData(c: Client, chunk: Buffer): void {
  if (c.done) return;
  c.lastSeen = Date.now();
  c.buf = c.buf.length > 0 ? Buffer.concat([c.buf, chunk]) : chunk;
  for (;;) {
    if (c.done) return;
    const b = c.buf;
    if (b.length < 2) return;
    const fin = (b[0] & 0x80) !== 0;
    const rsv = b[0] & 0x70;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (rsv !== 0) return closeProto(c, 1002);
    if (!masked) return closeProto(c, 1002);
    if (len === 126) {
      if (b.length < 4) return;
      len = b.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (b.length < 10) return;
      if ((b[2] & 0x80) !== 0) return closeProto(c, 1002);
      if (b.readUInt32BE(2) !== 0) {
        // way over any limit: close now, do not wait for the body
        const control = opcode === 8 || opcode === 9 || opcode === 0x0a;
        return closeProto(c, control ? 1002 : 1009);
      }
      len = b.readUInt32BE(6);
      off = 10;
    }
    const control = opcode === 8 || opcode === 9 || opcode === 0x0a;
    if (opcode !== 0 && opcode !== 1 && opcode !== 2 && !control) return closeProto(c, 1002);
    if (control) {
      if (!fin) return closeProto(c, 1002); // fragmented control frame
      if (len > 125) return closeProto(c, 1002);
    }
    if (!control && len + (c.frag !== null ? c.frag.parts.reduce((a, p) => a + p.length, 0) : 0) > MAX_IN_MSG) {
      return closeProto(c, 1009); // over limit: close without waiting for the rest
    }
    if (b.length < off + 4 + len) return; // need the whole (small) frame
    const mask = b.subarray(off, off + 4);
    off += 4;
    const payload = Buffer.from(b.subarray(off, off + len));
    for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
    const rest = off + len;
    // Once the buffer is fully consumed, drop the reference to the read
    // chunk instead of keeping it alive through a zero-length subarray.
    c.buf = rest >= b.length ? EMPTY_BUF : b.subarray(rest);
    handleFrame(c, fin, opcode, payload);
  }
}

function deliverText(c: Client, payload: Buffer): void {
  if (!validUtf8(payload)) return closeProto(c, 1007);
  let msg: unknown;
  try {
    msg = JSON.parse(payload.toString('utf8'));
  } catch {
    if (DBG) console.log('[parsefail] ' + JSON.stringify(payload.subarray(0, 120).toString('latin1')));
    return closeProto(c, 1008);
  }
  handleCommand(c, msg);
}

function handleCommand(c: Client, msg: unknown): void {
  if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return closeProto(c, 1008);
  const o = msg as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== 1) return closeProto(c, 1008);
  const key = keys[0];
  const val = o[key];
  if (key === 'sub') {
    if (typeof val !== 'string' || !TOPIC_RE.test(val)) return closeProto(c, 1008);
    if (DBG) console.log('[subdbg] ' + val + ' new=' + !c.subs.has(val));
    if (!c.subs.has(val)) {
      if (c.subs.size >= MAX_TOPICS) return closeProto(c, 1008);
      c.subs.add(val);
      let s = subscribers.get(val);
      if (s === undefined) {
        s = new Set();
        subscribers.set(val, s);
      }
      s.add(c);
    }
    const last = topics.get(val)?.seq ?? 0;
    sendJson(c, { sub: val, last });
    return;
  }
  if (key === 'unsub') {
    if (typeof val !== 'string' || !TOPIC_RE.test(val)) return closeProto(c, 1008);
    c.subs.delete(val);
    const s = subscribers.get(val);
    if (s !== undefined) {
      s.delete(c);
      if (s.size === 0) subscribers.delete(val);
    }
    sendJson(c, { unsub: val });
    return;
  }
  return closeProto(c, 1008); // unknown key or malformed
}

function handleFrame(c: Client, fin: boolean, opcode: number, payload: Buffer): void {
  if (opcode === 0x09) {
    // ping: answer with the same payload
    if (!c.closing) tryWrite(c, frameChunks(0x0a, payload));
    return;
  }
  if (opcode === 0x0a) return; // pong: lastSeen already updated
  if (opcode === 0x08) {
    // close
    if (payload.length === 1) return closeClient(c, 1002, 800);
    if (payload.length >= 2) {
      const code = payload.readUInt16BE(0);
      if (!validCloseCode(code) || !validUtf8(payload.subarray(2))) return closeProto(c, 1002);
      return closeClient(c, code, 800); // answer with a close, then end
    }
    return closeClient(c, 1000, 800);
  }
  if (opcode === 0x02) {
    // binary message: not allowed here; close without waiting for the rest
    return closeProto(c, 1003);
  }
  if (opcode === 0x01) {
    if (c.frag !== null) return closeProto(c, 1002); // new data frame mid-fragment
    if (fin) return deliverText(c, payload);
    c.frag = { parts: [payload] };
    return;
  }
  // continuation
  if (c.frag === null) return closeProto(c, 1002);
  c.frag.parts.push(payload);
  if (!fin) return;
  const full = Buffer.concat(c.frag.parts);
  c.frag = null;
  return deliverText(c, full);
}

// ---------- WebSocket handshake / upgrade ----------

function badUpgrade(socket: Socket, status: number): void {
  try {
    socket.end(`HTTP/1.1 ${status} ${status === 404 ? 'Not Found' : 'Bad Request'}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } catch {
    /* ignore */
  }
  setTimeout(() => {
    try {
      socket.destroy();
    } catch {
      /* ignore */
    }
  }, 500).unref();
}

function onUpgrade(
  req: { method?: string; url?: string; headers: Record<string, string | string[] | undefined> },
  socket: Socket,
  head: Buffer
): void {
  socket.setNoDelay(true);
  const path = (req.url ?? '/').split('?')[0];
  if (path !== '/ws') {
    return badUpgrade(socket, path === '/publish' || path === '/stats' ? 405 : 404);
  }
  const key = req.headers['sec-websocket-key'];
  const version = req.headers['sec-websocket-version'];
  const upgrade = req.headers['upgrade'];
  if (
    req.method !== 'GET' ||
    typeof key !== 'string' ||
    key.length === 0 ||
    version !== '13' ||
    typeof upgrade !== 'string' ||
    upgrade.toLowerCase() !== 'websocket'
  ) {
    return badUpgrade(socket, 400);
  }
  const accept = createHash('sha1').update(key + WS_GUID).digest('base64');
  try {
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
  } catch {
    return;
  }
  clearReqTimer(socket as TaggedSocket); // request done; ws rules take over
  const c: Client = {
    socket,
    buf: Buffer.alloc(0),
    frag: null,
    subs: new Set(),
    queue: [],
    qBytes: 0,
    qCount: 0,
    pumping: false,
    lastSeen: Date.now(),
    closing: false,
    done: false,
    wsDone: true,
  };
  clients.add(c);
  keepHeapTrimmed();
  if (DBG && ++connSeq % 1000 === 0)
    console.log('[memdbg] ' + JSON.stringify({ n: connSeq, h: process._getActiveHandles().length, gct: typeof (globalThis as { gc?: unknown }).gc, ...process.memoryUsage() }));
  socket.on('data', (chunk: Buffer) => onData(c, chunk));
  // A peer that half-closes TCP is gone for our purposes: do not wait for
  // allowHalfOpen's auto-end chain or the next ping to notice it.
  socket.on('end', () => cleanup(c, true, 0));
  socket.on('close', () => cleanup(c, true, 0));
  socket.on('error', () => cleanup(c, true, 0));
  sendJson(c, { hello: HELLO });
  if (head.length > 0) onData(c, head);
}

// ---------- HTTP ----------

function sendJsonHttp(res: import('node:http').ServerResponse, code: number, obj: unknown): void {
  if (res.writableEnded || res.destroyed) return; // client vanished mid-request
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req: import('node:http').IncomingMessage, limit: number): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const parts: Buffer[] = [];
    let total = 0;
    req.on('data', (d: Buffer) => {
      total += d.length;
      if (total > limit) {
        resolve(null);
        return;
      }
      parts.push(d);
    });
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', () => resolve(null));
  });
}

const server = createServer(async (req, res) => {
  res.on('close', () => clearReqTimer(req.socket as TaggedSocket));
  const path = (req.url ?? '/').split('?')[0];
  if (path === '/publish') {
    if (req.method !== 'POST') return sendJsonHttp(res, 405, { error: 'method not allowed' });
    const body = await readBody(req, MAX_BODY);
    if (body === null) return sendJsonHttp(res, 413, { error: 'body too large' });
    let msg: unknown;
    try {
      msg = JSON.parse(body.toString('utf8'));
    } catch {
      return sendJsonHttp(res, 400, { error: 'bad json' });
    }
    if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return sendJsonHttp(res, 400, { error: 'bad json' });
    const o = msg as Record<string, unknown>;
    const keys = Object.keys(o);
    if (keys.length !== 2 || o['topic'] === undefined || o['data'] === undefined) {
      return sendJsonHttp(res, 400, { error: 'need topic and data' });
    }
    const topic = o['topic'];
    const data = o['data'];
    if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) return sendJsonHttp(res, 400, { error: 'bad topic' });
    if (typeof data !== 'string') return sendJsonHttp(res, 400, { error: 'bad data' });
    if (countChars(data) > MAX_DATA) return sendJsonHttp(res, 413, { error: 'data too long' });
    const n = publishNow(topic, data);
    return sendJsonHttp(res, 200, { n });
  }
  if (path === '/stats') {
    if (req.method !== 'GET') return sendJsonHttp(res, 405, { error: 'method not allowed' });
    return sendJsonHttp(res, 200, { clients: clients.size, dropped });
  }
  if (path === '/ws') {
    if (req.method !== 'GET') return sendJsonHttp(res, 405, { error: 'method not allowed' });
    return sendJsonHttp(res, 400, { error: 'not a websocket upgrade' });
  }
  return sendJsonHttp(res, 404, { error: 'not found' });
});

function countChars(s: string): number {
  // UTF-16 length is always an upper bound on code point count, so below the
  // limit no counting is needed; above it, count real code points.
  if (s.length <= MAX_DATA) return s.length;
  let n = 0;
  for (const _ of s) n++;
  return n;
}

server.on('upgrade', (req, socket, head) => onUpgrade(req, socket as Socket, head));
server.on('clientError', (_err, socket) => {
  try {
    socket.destroy();
  } catch {
    /* ignore */
  }
});
server.requestTimeout = REQ_TIMEOUT_MS;
server.headersTimeout = REQ_TIMEOUT_MS;
server.keepAliveTimeout = REQ_TIMEOUT_MS;

// Rule 9, enforced ourselves: server.requestTimeout/headersTimeout have not
// proven reliable for connections that stall before or mid-headers. Arm a
// 10 s timer on every accepted connection; clear it the moment the request
// completes (response closed) or the upgrade is accepted.
type TaggedSocket = Socket & { __reqTimer?: ReturnType<typeof setTimeout> };

function clearReqTimer(socket: TaggedSocket | undefined): void {
  if (!socket) return;
  const t = socket.__reqTimer;
  if (t !== undefined) {
    socket.__reqTimer = undefined;
    clearTimeout(t);
  }
}

server.on('connection', (socket) => {
  const s = socket as TaggedSocket;
  const t = setTimeout(() => {
    try {
      s.destroy();
    } catch {
      /* ignore */
    }
  }, REQ_TIMEOUT_MS);
  t.unref();
  s.__reqTimer = t;
  s.once('close', () => clearReqTimer(s));
});

server.listen(PORT, HOST, () => {
  console.log(`fanout listening on ${HOST}:${server.address()}`);
});

// ---------- heartbeats (rule 5) ----------

const PING_PAYLOAD = Buffer.from('ping');
setInterval(() => {
  for (const c of clients) {
    if (c.closing || c.done) continue;
    if (c.socket.destroyed) {
      cleanup(c, true, 0); // missed a close/error event: reap it now
      continue;
    }
    tryWrite(c, frameChunks(0x09, PING_PAYLOAD));
  }
}, PING_MS).unref();

// separate fast sweeper: close idle clients within 1s past the 10s deadline
setInterval(() => {
  const now = Date.now();
  for (const c of [...clients]) {
    if (c.done) continue;
    if (now - c.lastSeen > IDLE_MS) closeClient(c, 1001, 800);
  }
}, 1000).unref();

// ---------- graceful shutdown ----------

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    server.close();
  } catch {
    /* ignore */
  }
  for (const c of [...clients]) closeClient(c, 1001, 2500);
  setTimeout(() => process.exit(0), 400).unref();
  // hard stop in case anything is stuck
  setTimeout(() => process.exit(0), 2500);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

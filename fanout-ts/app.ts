// Fan-out service: broadcast JSON messages to WebSocket subscribers without
// letting one slow listener hurt the others. Nothing is stored on disk.
//
// Run: node app.ts   (Node 24; types are stripped at runtime)

import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 8080;
// Stable-for-process endpoint string, different after every start.
const E = crypto.randomBytes(24).toString('hex');
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// Limits.
const DATA_MAX = 16384; // max data characters on publish
const WS_FRAME_MAX = 4096; // max incoming client message bytes
const SLOW_BYTES = 1024 * 1024; // >1 MiB of data queued -> slow
const SLOW_MSGS = 1000; // >1000 messages queued -> slow
const BODY_CAP = 20000; // reject oversized request bodies

// ---- shared state ----
const topicCounter = new Map<string, number>();
const topicClients = new Map<string, Set<WsClient>>();
const dropped = { value: 0 };
const allClients: WsClient[] = [];
const openClients = new Set<WsClient>();
let nextId = 1;

interface OutItem {
  frame: Buffer;
  topic: string | null;
  counts: boolean;
  len: number;
}

interface WsClient {
  id: number;
  socket: net.Socket;
  subs: Set<string>;
  cursors: Map<string, number>;
  recv: Buffer;
  out: OutItem[];
  msgBytes: number;
  msgCount: number;
  done: boolean;
  cleaned: boolean;
  flushing: boolean;
  hbTimer: NodeJS.Timeout | null;
  closeTimer: NodeJS.Timeout | null;
  frag: null | { opcode: number; parts: Buffer[]; len: number };
  lastActivity: number;
  lastPing: number;
}

// ---- frame building ----
function buildFrame(opcode: number, payload: Buffer): Buffer {
  const n = payload.length;
  let head: Buffer;
  if (n < 126) head = Buffer.from([0x80 | opcode, n]);
  else if (n < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 126;
    head.writeUInt16BE(n, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 127;
    head.writeUInt32BE(Math.floor(n / 4294967296), 2);
    head.writeUInt32BE(n >>> 0, 6);
  }
  return Buffer.concat([head, payload]);
}

function closePayload(code: number): Buffer {
  if (code <= 0) return Buffer.alloc(0);
  const b = Buffer.alloc(2);
  b.writeUInt16BE(code, 0);
  return b;
}

function sendJson(res: http.ServerResponse, code: number, obj: unknown): void {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': String(body.length),
    connection: 'close',
  });
  res.end(body);
}

// ---- lifecycle ----
function cleanup(c: WsClient): void {
  if (c.cleaned) return;
  c.cleaned = true;
  if (c.hbTimer) {
    clearInterval(c.hbTimer);
    c.hbTimer = null;
  }
  if (c.closeTimer) {
    clearTimeout(c.closeTimer);
    c.closeTimer = null;
  }
  openClients.delete(c);
  for (const t of c.subs) {
    const s = topicClients.get(t);
    if (s) {
      s.delete(c);
      if (s.size === 0) topicClients.delete(t);
    }
  }
  const i = allClients.indexOf(c);
  if (i >= 0) allClients.splice(i, 1);
}

function fail(c: WsClient, code: number): void {
  if (c.done) return;
  c.done = true;
  if (!c.cleaned) cleanup(c);
  const sock = c.socket;
  if (sock && !sock.destroyed) {
    if (sock.writable && code > 0) {
      try {
        sock.write(buildFrame(0x8, closePayload(code)));
      } catch {
        /* ignore */
      }
    }
  }
  const wait = code === 1013 ? 2000 : 200;
  c.closeTimer = setTimeout(() => {
    try {
      sock.destroy();
    } catch {
      /* ignore */
    }
  }, wait);
  sock.once('close', () => {
    if (!c.cleaned) cleanup(c);
    if (c.closeTimer) {
      clearTimeout(c.closeTimer);
      c.closeTimer = null;
    }
  });
}

// ---- broadcast ----
function checkSlow(c: WsClient): void {
  if (c.done || c.cleaned) return;
  if (c.msgBytes > SLOW_BYTES || c.msgCount > SLOW_MSGS) {
    dropped.value += 1;
    fail(c, 1013);
  }
}

function publish(topic: string, data: string): number {
  const n = (topicCounter.get(topic) || 0) + 1;
  topicCounter.set(topic, n);
  const cs = topicClients.get(topic);
  if (cs) {
    const payload = Buffer.from(JSON.stringify({ topic, n, data }), 'utf8');
    for (const c of cs) {
      const cur = c.cursors.get(topic) || 0;
      if (n > cur) {
        c.out.push({ frame: buildFrame(0x1, payload), topic, counts: true, len: data.length });
        c.msgBytes += data.length;
        c.msgCount += 1;
        checkSlow(c);
        kick(c);
      }
    }
  }
  return n;
}

function sendText(c: WsClient, str: string): void {
  if (c.done) return;
  c.out.push({ frame: buildFrame(0x1, Buffer.from(str, 'utf8')), topic: null, counts: false, len: 0 });
  kick(c);
}

// ---- subscription handling ----
function validateMsg(msg: unknown): string | null {
  if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) return null;
  const obj = msg as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 1) return null;
  const k = keys[0];
  if (k !== 'sub' && k !== 'unsub') return null;
  const v = obj[k];
  if (typeof v !== 'string') return null;
  if (v.length < 1 || v.length > 60) return null;
  for (let i = 0; i < v.length; i++) {
    const code = v.charCodeAt(i);
    const lower = code >= 97 && code <= 122;
    const digit = code >= 48 && code <= 57;
    if (!lower && !digit && v[i] !== '.' && v[i] !== '-') return null;
  }
  return v;
}

function handleSub(c: WsClient, topic: string): void {
  if (!c.subs.has(topic)) {
    if (c.subs.size >= 200) {
      fail(c, 1008);
      return;
    }
    c.subs.add(topic);
    let s = topicClients.get(topic);
    if (!s) {
      s = new Set<WsClient>();
      topicClients.set(topic, s);
    }
    s.add(c);
    c.cursors.set(topic, topicCounter.get(topic) || 0);
  }
  const L = topicCounter.get(topic) || 0;
  sendText(c, JSON.stringify({ sub: topic, last: L }));
}

function handleUnsub(c: WsClient, topic: string): void {
  if (c.subs.has(topic)) {
    c.subs.delete(topic);
    const s = topicClients.get(topic);
    if (s) {
      s.delete(c);
      if (s.size === 0) topicClients.delete(topic);
    }
    c.cursors.delete(topic);
  }
  sendText(c, JSON.stringify({ unsub: topic }));
}

function finishFragment(c: WsClient): void {
  const frag = c.frag;
  c.frag = null;
  if (!frag) return;
  const buf = Buffer.concat(frag.parts);
  if (frag.opcode === 0x2) return fail(c, 1003); // binary not allowed
  if (!Buffer.isUtf8(buf)) return fail(c, 1007);
  let msg: unknown;
  try {
    msg = JSON.parse(buf.toString('utf8'));
  } catch {
    return fail(c, 1008);
  }
  const topic = validateMsg(msg);
  if (topic === null) return fail(c, 1008);
  if ((msg as Record<string, unknown>).sub !== undefined) handleSub(c, topic);
  else handleUnsub(c, topic);
}

// ---- socket framing ----
function onSocketData(c: WsClient, chunk: Buffer): void {
  c.recv = c.recv.length === 0 ? chunk : Buffer.concat([c.recv, chunk]);
  const b = c.recv;
  const N = b.length;
  let pos = 0;
  while (pos < N) {
    if (N - pos < 2) break;
    const b0 = b[pos];
    const b1 = b[pos + 1];
    const fin = b0 & 0x80;
    const rsv = (b0 & 0x70) >>> 4;
    const opcode = b0 & 0x0f;
    const masked = b1 & 0x80;
    let len = b1 & 0x7f;
    let off = pos + 2;
    if (len === 126) {
      if (N - off < 2) break;
      len = b.readUInt16BE(off);
      off += 2;
    } else if (len === 127) {
      if (N - off < 8) break;
      const hi = b.readUInt32BE(off);
      const lo = b.readUInt32BE(off + 4);
      len = hi * 4294967296 + lo;
      off += 8;
    }
    if (rsv !== 0) return fail(c, 1002);
    if (!masked) return fail(c, 1002);
    const ctrl = opcode === 0x8 || opcode === 0x9 || opcode === 0xA;
    if (ctrl && (fin === 0 || len > 125)) return fail(c, 1002);
    const known = opcode === 0x0 || opcode === 0x1 || opcode === 0x2 || ctrl;
    if (!known) return fail(c, 1002);
    if (len > WS_FRAME_MAX) return fail(c, 1009);
    if (N - off < len + 4) break;
    const mask = b.subarray(off, off + 4);
    off += 4;
    const start = off;
    const end = off + len;
    const payload = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) payload[i] = b[start + i] ^ mask[i & 3];
    off = end;
    if (opcode === 0x8) {
      const code = len >= 2 ? payload.readUInt16BE(0) : 1005;
      fail(c, code);
      return;
    }
    if (opcode === 0x9) {
      c.lastActivity = Date.now();
      const sock = c.socket;
      if (!sock.destroyed) {
        try {
          sock.write(buildFrame(0xA, payload));
        } catch {
          /* ignore */
        }
      }
      return;
    }
    if (opcode === 0xA) {
      c.lastActivity = Date.now();
      return;
    }
    if (opcode === 0x1 || opcode === 0x2) {
      if (c.frag) return fail(c, 1002);
      c.frag = { opcode, parts: [payload], len };
      if (!fin) return;
      finishFragment(c);
      return;
    }
    if (!c.frag) return fail(c, 1002);
    c.frag.parts.push(payload);
    c.frag.len += len;
    if (c.frag.len > WS_FRAME_MAX) return fail(c, 1009);
    if (!fin) return;
    finishFragment(c);
    return;
  }
  c.recv = b.slice(off);
}

// ---- output flushing ----
function flush(c: WsClient): void {
  const sock = c.socket;
  if (sock.destroyed) {
    if (!c.cleaned) cleanup(c);
    c.flushing = false;
    return;
  }
  while (c.out.length > 0) {
    const item = c.out[0];
    if (item.topic !== null && !c.subs.has(item.topic)) {
      c.out.shift();
      if (item.counts) {
        c.msgBytes -= item.len;
        c.msgCount -= 1;
      }
      continue;
    }
    let ok: boolean;
    try {
      ok = sock.write(item.frame);
    } catch {
      c.flushing = false;
      return;
    }
    if (ok) {
      c.out.shift();
      if (item.counts) {
        c.msgBytes -= item.len;
        c.msgCount -= 1;
        checkSlow(c);
      }
    } else {
      sock.once('drain', () => {
        c.flushing = false;
        if (!c.done && !c.cleaned) flush(c);
      });
      return;
    }
  }
  c.flushing = false;
}

function kick(c: WsClient): void {
  if (c.flushing) return;
  c.flushing = true;
  flush(c);
}

// ---- client setup ----
function initWs(sock: net.Socket, prepend: Buffer): void {
  const c: WsClient = {
    id: nextId++,
    socket: sock,
    subs: new Set(),
    cursors: new Map(),
    recv: prepend,
    out: [],
    msgBytes: 0,
    msgCount: 0,
    done: false,
    cleaned: false,
    flushing: false,
    hbTimer: null,
    closeTimer: null,
    frag: null,
    lastActivity: Date.now(),
    lastPing: Date.now(),
  };
  allClients.push(c);
  openClients.add(c);
  sock.on('data', (chunk: Buffer) => {
    if (c.done) return;
    c.lastActivity = Date.now();
    onSocketData(c, chunk);
  });
  sock.on('close', () => {
    if (!c.cleaned) cleanup(c);
  });
  sock.on('error', () => {
    /* handled by close */
  });
  sock.setNoDelay(true);
  sendText(c, JSON.stringify({ hello: E }));
}

// ---- heartbeat ----
const heartbeat = setInterval(() => {
  const now = Date.now();
  for (const c of allClients) {
    if (c.done) continue;
    if (now - c.lastPing > 2000) {
      const sock = c.socket;
      if (!sock.destroyed && sock.writable) {
        try {
          sock.write(buildFrame(0x9, Buffer.from('hb')));
        } catch {
          /* ignore */
        }
      }
      c.lastPing = now;
    }
    if (now - c.lastActivity > 10000) {
      fail(c, 1001);
    }
  }
}, 1000);
heartbeat.unref?.();

// ---- HTTP handler ----
function handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
  const path = (req.url || '/').split('?')[0];
  if (path === '/publish') {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'method not allowed' });
      return;
    }
    let size = 0;
    let over = false;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > BODY_CAP) {
        over = true;
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (over) {
        sendJson(res, 413, { error: 'payload too large' });
        return;
      }
      let msg: unknown;
      try {
        msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        sendJson(res, 400, { error: 'invalid json' });
        return;
      }
      if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) {
        sendJson(res, 400, { error: 'invalid body' });
        return;
      }
      const o = msg as Record<string, unknown>;
      const topic = o.topic;
      const data = o.data;
      if (typeof topic !== 'string') {
        sendJson(res, 400, { error: 'bad topic' });
        return;
      }
      if (!/^([a-z0-9.-]){1,60}$/.test(topic)) {
        sendJson(res, 400, { error: 'bad topic' });
        return;
      }
      if (typeof data !== 'string') {
        sendJson(res, 400, { error: 'bad data' });
        return;
      }
      if (data.length > 16384) {
        sendJson(res, 413, { error: 'data too large' });
        return;
      }
      sendJson(res, 200, { n: publish(topic, data) });
    });
    return;
  }
  if (path === '/stats') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: 'method not allowed' });
      return;
    }
    sendJson(res, 200, { clients: openClients.size, dropped: dropped.value });
    return;
  }
  if (path === '/ws') {
    if (req.method === 'GET') {
      sendJson(res, 400, { error: 'not a websocket upgrade' });
      return;
    }
    sendJson(res, 405, { error: 'method not allowed' });
    return;
  }
  sendJson(res, 404, { error: 'not found' });
}

// ---- upgrade handler ----
function handleUpgrade(req: http.IncomingMessage, sock: net.Socket, head: Buffer): void {
  const path = (req.url || '/').split('?')[0];
  const key = req.headers['sec-websocket-key'];
  const connection = (req.headers['connection'] || '').toLowerCase();
  const upgrade = (req.headers['upgrade'] || '').toLowerCase();
  const validKey =
    typeof key === 'string' &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(key) &&
    Buffer.from(key, 'base64').length === 16;
  if (
    path !== '/ws' ||
    req.method !== 'GET' ||
    upgrade !== 'websocket' ||
    !connection.includes('upgrade') ||
    !validKey
  ) {
    sock.write('HTTP/1.1 400 Bad Request\nConnection: close\nContent-Length: 0\n\n');
    try {
      sock.end();
    } catch {
      /* ignore */
    }
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(key + GUID)
    .digest('base64');
  sock.write(
    'HTTP/1.1 101 Switching Protocols\n' +
      'Upgrade: websocket\n' +
      'Connection: Upgrade\n' +
      'Sec-WebSocket-Accept: ' +
      accept +
      '\n\n'
  );
  sock.setTimeout(0);
  initWs(sock, head);
}

// ---- server factory ----
function makeServer(): http.Server {
  const s = http.createServer((req, res) => handleRequest(req, res));
  s.on('upgrade', (req, sock, head) => handleUpgrade(req, sock, head));
  // Close connections that never finish their request/upgrade within 10s.
  s.on('connection', (sock) => {
    sock.setTimeout(10000);
    sock.once('timeout', () => {
      try {
        sock.destroy();
      } catch {
        /* ignore */
      }
    });
  });
  return s;
}

function createFanoutServer(): http.Server {
  return makeServer();
}

const server = makeServer();

// ---- graceful shutdown ----
function shutdown(): void {
  for (const c of allClients.slice()) {
    if (c.done) continue;
    c.done = true;
    if (!c.cleaned) cleanup(c);
    const sock = c.socket;
    if (sock && !sock.destroyed) {
      try {
        sock.write(buildFrame(0x8, closePayload(1001)));
      } catch {
        /* ignore */
      }
    }
  }
  setTimeout(() => {
    for (const c of allClients.slice()) {
      try {
        if (!c.socket.destroyed) c.socket.destroy();
      } catch {
        /* ignore */
      }
    }
    try {
      server.close();
    } catch {
      /* ignore */
    }
    process.exit(0);
  }, 300);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

function run(): void {
  server.listen(PORT, HOST);
}
if (process.env.FANOUT_AUTO !== '0') run();

export { server, run, createFanoutServer, makeServer, E };

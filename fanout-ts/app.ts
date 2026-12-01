import http from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { isUtf8 } from 'node:buffer';

const MAX_DATA_CHARS = 16384;
const MAX_HTTP_BODY = 1024 * 1024;
const MAX_WS_MESSAGE = 4096;
const MAX_TOPICS = 200;
const SLOW_MESSAGE_LIMIT = 1000;
const SLOW_BYTE_LIMIT = 1024 * 1024;
const WRITE_HIGH_WATER = 64 * 1024;
const PING_INTERVAL_MS = 2000;
const IDLE_TIMEOUT_MS = 10000;
const CLOSE_GRACE_MS = 1000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const PROCESS_ID = randomBytes(16).toString('hex');

const topicCounts = new Map();
const topicSubs = new Map();
const clients = new Set();
let dropped = 0;
let shuttingDown = false;

function headerLength(len) {
  if (len < 126) return 2;
  if (len < 65536) return 4;
  return 10;
}

function writeHeader(out, opcode, len) {
  out[0] = 0x80 | opcode;
  if (len < 126) {
    out[1] = len;
  } else if (len < 65536) {
    out[1] = 126;
    out.writeUInt16BE(len, 2);
  } else {
    out[1] = 127;
    out.writeBigUInt64BE(BigInt(len), 2);
  }
}

function makeFrame(opcode, payload) {
  const len = payload.length;
  const start = headerLength(len);
  const out = Buffer.allocUnsafe(start + len);
  writeHeader(out, opcode, len);
  payload.copy(out, start);
  return out;
}

function textFrame(text) {
  const len = Buffer.byteLength(text, 'utf8');
  const start = headerLength(len);
  const out = Buffer.allocUnsafe(start + len);
  writeHeader(out, 1, len);
  out.write(text, start, len, 'utf8');
  return out;
}

function closePayload(code, reason) {
  if (code === undefined || code === null) return Buffer.alloc(0);
  const r = Buffer.from(reason || '', 'utf8');
  const cut = r.length > 123 ? r.subarray(0, 123) : r;
  const p = Buffer.allocUnsafe(2 + cut.length);
  p.writeUInt16BE(code, 0);
  cut.copy(p, 2);
  return p;
}

function validCloseCode(code) {
  if (code >= 3000 && code <= 4999) return true;
  if (code < 1000 || code > 1014) return false;
  return code !== 1004 && code !== 1005 && code !== 1006;
}

function sendJson(res, status, obj, extraHeaders) {
  if (res.headersSent || res.writableEnded) return;
  const body = JSON.stringify(obj);
  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  };
  if (extraHeaders) {
    for (const key of Object.keys(extraHeaders)) headers[key] = extraHeaders[key];
  }
  try {
    res.writeHead(status, headers);
    res.end(body);
  } catch {
    try {
      res.destroy();
    } catch {
      // The response is already gone.
    }
  }
}

function validTopic(topic) {
  if (typeof topic !== 'string' || topic.length < 1 || topic.length > 60) return false;
  for (let i = 0; i < topic.length; i += 1) {
    const c = topic.charCodeAt(i);
    if (
      !(
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 46 ||
        c === 45
      )
    ) {
      return false;
    }
  }
  return true;
}

function headerText(value) {
  if (Array.isArray(value)) return value.length ? String(value[0]) : '';
  return value === undefined ? '' : String(value);
}

function hasToken(value, token) {
  return value
    .toLowerCase()
    .split(',')
    .some((part) => part.trim() === token);
}

const STATUS_TEXT = {
  400: 'Bad Request',
  404: 'Not Found',
  405: 'Method Not Allowed',
};

function destroyLater(socket, ms) {
  const timer = setTimeout(() => {
    try {
      if (!socket.destroyed) socket.destroy();
    } catch {
      // Already gone.
    }
  }, ms);
  if (typeof timer.unref === 'function') timer.unref();
}

function rejectSocket(socket, status, extraHeader) {
  if (socket.destroyed) return;
  const text = STATUS_TEXT[status] || 'Error';
  const body = text;
  const lines = [
    `HTTP/1.1 ${status} ${text}`,
    'Connection: close',
    'Content-Type: text/plain; charset=utf-8',
    `Content-Length: ${Buffer.byteLength(body)}`,
  ];
  if (extraHeader) lines.push(extraHeader);
  lines.push('', body);
  // The socket timeout was disabled for the upgrade path, so a peer that
  // never closes its side must still be destroyed or it lingers forever.
  destroyLater(socket, 1000);
  try {
    socket.end(lines.join('\r\n'));
  } catch {
    try {
      socket.destroy();
    } catch {
      // Nothing left to do.
    }
  }
}

class WsClient {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.fragOpcode = 0;
    this.fragChunks = [];
    this.fragLen = 0;
    this.subs = new Set();
    this.queue = [];
    this.head = 0;
    this.waitingMsgs = 0;
    this.waitingBytes = 0;
    this.pumping = false;
    this.closing = false;
    this.closed = false;
    this.cleaned = false;
    this.closeTimer = null;
    this.lastRecv = Date.now();
    this.droppedForSlow = false;

    if (socket.destroyed) {
      this.cleaned = true;
      this.closed = true;
      this.closing = true;
      return;
    }

    this.onData = (chunk) => {
      if (this.closing || this.closed) return;
      this.lastRecv = Date.now();
      this.feed(chunk);
    };
    this.onDrain = () => this.pump();
    this.onEnd = () => {
      if (!this.closing && !this.closed) this.closeWith(1001, 'peer ended');
    };
    this.onError = () => this.destroyNow();
    this.onClose = () => this.cleanup();

    socket.on('data', this.onData);
    socket.on('drain', this.onDrain);
    socket.on('end', this.onEnd);
    socket.on('error', this.onError);
    socket.on('close', this.onClose);

    clients.add(this);
    const hello = textFrame(JSON.stringify({ hello: PROCESS_ID }));
    this.enqueue(hello, hello.length, false);
  }

  cleanup() {
    if (this.cleaned) return;
    this.cleaned = true;
    this.closed = true;
    this.closing = true;
    clients.delete(this);
    this.removeAllSubs();
    this.queue.length = 0;
    this.head = 0;
    this.waitingMsgs = 0;
    this.waitingBytes = 0;
    this.buf = Buffer.alloc(0);
    this.fragChunks.length = 0;
    this.fragLen = 0;
    this.fragOpcode = 0;
    if (this.closeTimer) {
      clearTimeout(this.closeTimer);
      this.closeTimer = null;
    }
    // Break both directions of the socket <-> client reference so a dead
    // client can be collected even while Node still holds the socket.
    const s = this.socket;
    if (s) {
      s.removeListener('data', this.onData);
      s.removeListener('drain', this.onDrain);
      s.removeListener('end', this.onEnd);
      s.removeListener('error', this.onError);
      s.removeListener('close', this.onClose);
    }
    this.socket = null;
  }

  destroyNow() {
    this.closing = true;
    const s = this.socket;
    try {
      if (s && !s.destroyed) s.destroy();
    } catch {
      // The close event will clean up if it is still delivered.
    }
    // Free every global reference immediately, even if the close event is
    // never delivered for a vanished peer.
    this.cleanup();
  }

  enqueue(frame, bytes, isMessage) {
    if (this.closing || this.closed) return;
    const count = isMessage ? 1 : 0;
    this.queue.push({ frame, bytes, count });
    this.waitingMsgs += count;
    this.waitingBytes += bytes;
    if (this.waitingMsgs > SLOW_MESSAGE_LIMIT || this.waitingBytes > SLOW_BYTE_LIMIT) {
      this.slowClose();
      return;
    }
    this.pump();
  }

  slowClose() {
    if (this.droppedForSlow || this.closing || this.closed) return;
    this.droppedForSlow = true;
    dropped += 1;
    this.closeWith(1013, 'slow');
  }

  clearQueue() {
    this.queue.length = 0;
    this.head = 0;
    this.waitingMsgs = 0;
    this.waitingBytes = 0;
  }

  pump() {
    if (this.pumping || this.closing || this.closed) return;
    this.pumping = true;
    try {
      while (
        !this.closing &&
        !this.closed &&
        this.head < this.queue.length &&
        this.socket.writableLength < WRITE_HIGH_WATER
      ) {
        const item = this.queue[this.head];
        this.queue[this.head] = null;
        this.head += 1;
        let ok = false;
        try {
          ok = this.socket.write(item.frame, (err) => {
            if (err) {
              this.destroyNow();
              return;
            }
            if (!this.closing && !this.closed) {
              this.waitingMsgs -= item.count;
              this.waitingBytes -= item.bytes;
            }
            this.pump();
          });
        } catch {
          this.destroyNow();
          return;
        }
        if (!ok) break;
      }
    } finally {
      this.pumping = false;
    }
    if (this.head === this.queue.length) {
      this.queue.length = 0;
      this.head = 0;
    } else if (this.head > 1024) {
      this.queue = this.queue.slice(this.head);
      this.head = 0;
    }
  }

  sendControl(frame) {
    if (this.closing || this.closed) return;
    if (this.socket.writableLength > SLOW_BYTE_LIMIT) {
      this.destroyNow();
      return;
    }
    try {
      this.socket.write(frame);
    } catch {
      this.destroyNow();
    }
  }

  feed(chunk) {
    if (this.closing || this.closed) return;
    if (!chunk || chunk.length === 0) return;
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    this.parse();
  }

  parse() {
    while (!this.closing && !this.closed && this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;

      if (rsv !== 0) {
        this.closeWith(1002, 'reserved bits');
        return;
      }
      if (!masked) {
        this.closeWith(1002, 'unmasked frame');
        return;
      }
      if (
        opcode !== 0 &&
        opcode !== 1 &&
        opcode !== 2 &&
        opcode !== 8 &&
        opcode !== 9 &&
        opcode !== 10
      ) {
        this.closeWith(1002, 'unknown opcode');
        return;
      }

      const control = opcode >= 8;
      if (control) {
        if (!fin || len > 125) {
          this.closeWith(1002, 'bad control frame');
          return;
        }
      } else {
        if (opcode === 2) {
          this.closeWith(1003, 'binary not supported');
          return;
        }
        if (opcode === 0 && this.fragOpcode === 0) {
          this.closeWith(1002, 'broken fragmentation');
          return;
        }
        if (opcode === 1 && this.fragOpcode !== 0) {
          this.closeWith(1002, 'broken fragmentation');
          return;
        }
      }

      let offset = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_WS_MESSAGE)) {
          this.closeWith(1009, 'message too big');
          return;
        }
        len = Number(big);
        offset = 10;
      }

      if (!control) {
        const base = opcode === 0 ? this.fragLen : 0;
        if (base + len > MAX_WS_MESSAGE) {
          this.closeWith(1009, 'message too big');
          return;
        }
      }

      if (this.buf.length < offset + 4) return;
      const mask = this.buf.subarray(offset, offset + 4);
      offset += 4;
      if (this.buf.length < offset + len) return;

      const payload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i += 1) {
        payload[i] = this.buf[offset + i] ^ mask[i & 3];
      }
      this.buf = this.buf.subarray(offset + len);
      this.processFrame(fin, opcode, payload);
    }
  }

  processFrame(fin, opcode, payload) {
    if (this.closing || this.closed) return;
    if (opcode === 1) {
      if (fin) {
        this.handleText(payload);
      } else {
        this.fragOpcode = 1;
        this.fragChunks = [payload];
        this.fragLen = payload.length;
      }
    } else if (opcode === 0) {
      this.fragChunks.push(payload);
      this.fragLen += payload.length;
      if (fin) {
        const whole = Buffer.concat(this.fragChunks, this.fragLen);
        this.fragChunks = [];
        this.fragLen = 0;
        this.fragOpcode = 0;
        this.handleText(whole);
      }
    } else if (opcode === 8) {
      this.handleClose(payload);
    } else if (opcode === 9) {
      this.sendControl(makeFrame(10, payload));
    }
  }

  handleText(payload) {
    if (!isUtf8(payload)) {
      this.closeWith(1007, 'invalid utf-8');
      return;
    }
    let msg;
    try {
      msg = JSON.parse(payload.toString('utf8'));
    } catch {
      this.closeWith(1008, 'bad json');
      return;
    }
    if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
      this.closeWith(1008, 'bad message');
      return;
    }
    const keys = Object.keys(msg);
    if (keys.length !== 1) {
      this.closeWith(1008, 'bad message');
      return;
    }
    const key = keys[0];
    if (key === 'sub') {
      const topic = msg.sub;
      if (!validTopic(topic)) {
        this.closeWith(1008, 'bad topic');
        return;
      }
      if (!this.subs.has(topic) && this.subs.size >= MAX_TOPICS) {
        this.closeWith(1008, 'too many topics');
        return;
      }
      if (!this.subs.has(topic)) {
        this.subs.add(topic);
        let set = topicSubs.get(topic);
        if (!set) {
          set = new Set();
          topicSubs.set(topic, set);
        }
        set.add(this);
      }
      const last = topicCounts.get(topic) || 0;
      const ack = textFrame(JSON.stringify({ sub: topic, last }));
      this.enqueue(ack, ack.length, false);
    } else if (key === 'unsub') {
      const topic = msg.unsub;
      if (!validTopic(topic)) {
        this.closeWith(1008, 'bad topic');
        return;
      }
      this.unsubscribe(topic);
      const ack = textFrame(JSON.stringify({ unsub: topic }));
      this.enqueue(ack, ack.length, false);
    } else {
      this.closeWith(1008, 'unknown key');
    }
  }

  unsubscribe(topic) {
    if (!this.subs.delete(topic)) return;
    const set = topicSubs.get(topic);
    if (set) {
      set.delete(this);
      if (set.size === 0) topicSubs.delete(topic);
    }
  }

  removeAllSubs() {
    for (const topic of this.subs) {
      const set = topicSubs.get(topic);
      if (set) {
        set.delete(this);
        if (set.size === 0) topicSubs.delete(topic);
      }
    }
    this.subs.clear();
  }

  handleClose(payload) {
    if (this.closing || this.closed) return;
    if (payload.length === 1) {
      this.closeWith(1002, 'bad close frame');
      return;
    }
    if (payload.length >= 2) {
      const code = payload.readUInt16BE(0);
      if (!validCloseCode(code)) {
        this.closeWith(1002, 'bad close code');
        return;
      }
      if (!isUtf8(payload.subarray(2))) {
        this.closeWith(1007, 'invalid utf-8');
        return;
      }
    }
    this.closeWithPayload(payload);
  }

  closeWith(code, reason) {
    this.closeWithPayload(closePayload(code, reason));
  }

  closeWithPayload(payload) {
    if (this.closing || this.closed) return;
    this.closing = true;
    clients.delete(this);
    this.removeAllSubs();
    this.clearQueue();
    this.buf = Buffer.alloc(0);
    this.fragChunks.length = 0;
    this.fragLen = 0;
    this.fragOpcode = 0;

    // Arm the fallback destroy before the final writes so that cleanup can
    // always cancel it, even if the peer is already gone.
    this.closeTimer = setTimeout(() => {
      this.closeTimer = null;
      const s = this.socket;
      try {
        if (s && !s.destroyed) s.destroy();
      } catch {
        // Already gone.
      }
      this.cleanup();
    }, CLOSE_GRACE_MS);
    if (typeof this.closeTimer.unref === 'function') this.closeTimer.unref();

    const frame = makeFrame(8, payload);
    try {
      if (!this.socket.destroyed) {
        this.socket.write(frame);
        this.socket.end();
      } else {
        this.destroyNow();
      }
    } catch {
      this.destroyNow();
    }
  }
}

function readBody(req, res, onObject) {
  const chunks = [];
  let size = 0;
  let finished = false;

  req.on('data', (chunk) => {
    if (finished) return;
    size += chunk.length;
    if (size > MAX_HTTP_BODY) {
      finished = true;
      chunks.length = 0;
      sendJson(res, 413, { error: 'too large' }, { Connection: 'close' });
      req.resume();
      return;
    }
    chunks.push(chunk);
  });

  const release = () => {
    finished = true;
    chunks.length = 0;
  };

  req.on('end', () => {
    if (finished) return;
    finished = true;
    const body = Buffer.concat(chunks);
    chunks.length = 0;
    if (!isUtf8(body)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    let obj;
    try {
      obj = JSON.parse(body.toString('utf8'));
    } catch {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    onObject(obj);
  });

  req.on('error', release);
  req.on('aborted', release);
  // 'close' also follows a normal 'end'; only drop the buffered chunks so a
  // completed request is still handled.
  req.on('close', () => {
    chunks.length = 0;
  });
}

function handlePublish(obj, res) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }
  const topic = obj.topic;
  const data = obj.data;
  if (!validTopic(topic)) {
    sendJson(res, 400, { error: 'bad topic' });
    return;
  }
  if (typeof data !== 'string') {
    sendJson(res, 400, { error: 'bad data' });
    return;
  }

  let chars = 0;
  for (const _ of data) {
    chars += 1;
    if (chars > MAX_DATA_CHARS) {
      sendJson(res, 413, { error: 'data too long' });
      return;
    }
  }

  const n = (topicCounts.get(topic) || 0) + 1;
  topicCounts.set(topic, n);
  const subs = topicSubs.get(topic);
  // Build the frame only when someone is listening. Once every client is gone
  // the publish path must not allocate per-message payload memory.
  if (subs && subs.size > 0) {
    const frame = textFrame(JSON.stringify({ topic, n, data }));
    const bytes = Buffer.byteLength(data, 'utf8');
    for (const client of subs) {
      client.enqueue(frame, bytes, true);
    }
  }
  sendJson(res, 200, { n });
}

function handleRequest(req, res) {
  req.on('error', () => {
    // A vanished publisher must not affect other clients.
  });
  res.on('error', () => {
    // A vanished publisher must not affect other clients.
  });
  let pathname;
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  if (pathname === '/publish') {
    if (req.method !== 'POST') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
      return;
    }
    readBody(req, res, (obj) => handlePublish(obj, res));
    return;
  }

  if (pathname === '/stats') {
    if (req.method !== 'GET') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
      return;
    }
    sendJson(res, 200, { clients: clients.size, dropped });
    return;
  }

  if (pathname === '/ws') {
    if (req.method !== 'GET') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
      return;
    }
    req.resume();
    sendJson(res, 400, { error: 'not a websocket upgrade' });
    return;
  }

  req.resume();
  sendJson(res, 404, { error: 'not found' });
}

function handleUpgrade(req, socket, head) {
  try {
    socket.setTimeout(0);
    socket.setNoDelay(true);
  } catch {
    // The socket is already unusable.
  }
  socket.on('error', () => {
    // Rejected or half-written upgrades must not crash the process.
  });

  let pathname;
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    rejectSocket(socket, 400);
    return;
  }

  if (pathname !== '/ws') {
    rejectSocket(socket, 404);
    return;
  }
  if (req.method !== 'GET') {
    rejectSocket(socket, 405, 'Allow: GET');
    return;
  }
  if (req.httpVersion !== '1.1') {
    rejectSocket(socket, 400);
    return;
  }

  const upgrade = headerText(req.headers.upgrade).toLowerCase();
  const connection = headerText(req.headers.connection);
  const version = headerText(req.headers['sec-websocket-version']).trim();
  const key = headerText(req.headers['sec-websocket-key']).trim();

  if (!hasToken(upgrade, 'websocket') || !hasToken(connection, 'upgrade') || version !== '13') {
    rejectSocket(socket, 400);
    return;
  }

  const keyBytes = Buffer.from(key, 'base64');
  if (keyBytes.length !== 16) {
    rejectSocket(socket, 400);
    return;
  }

  const accept = createHash('sha1').update(key + WS_GUID).digest('base64');
  const response =
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n` +
    '\r\n';

  try {
    socket.write(response);
  } catch {
    try {
      socket.destroy();
    } catch {
      // Already gone.
    }
    return;
  }

  const client = new WsClient(socket);
  if (socket.destroyed) {
    // The peer vanished between the 101 and listener setup; do not keep it.
    client.destroyNow();
    return;
  }
  if (head && head.length > 0) client.feed(head);
}

const server = http.createServer(handleRequest);

server.on('connection', (socket) => {
  socket.setTimeout(10000);
  socket.on('timeout', () => {
    socket.destroy();
  });
});
server.on('upgrade', handleUpgrade);
server.on('clientError', (err, socket) => {
  if (socket.destroyed) return;
  if (err && err.code === 'ECONNRESET') {
    socket.destroy();
    return;
  }
  destroyLater(socket, 1000);
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  } catch {
    socket.destroy();
  }
});

server.requestTimeout = 10000;
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;
server.timeout = 10000;
server.connectionsCheckingInterval = 250;

const PING_FRAME = makeFrame(9, Buffer.alloc(0));

const heartbeat = setInterval(() => {
  const now = Date.now();
  for (const client of clients) {
    if (client.closing || client.closed) continue;
    if (now - client.lastRecv > IDLE_TIMEOUT_MS) {
      client.closeWith(1001, 'idle');
      continue;
    }
    client.sendControl(PING_FRAME);
  }
}, PING_INTERVAL_MS);

function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  clearInterval(heartbeat);
  try {
    server.close();
  } catch {
    // Already closing.
  }
  for (const client of Array.from(clients)) {
    client.closeWith(1001, 'shutdown');
  }
  setTimeout(() => process.exit(0), 1000);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

const rawPort = process.env.PORT;
const parsedPort = rawPort === undefined || rawPort === '' ? 8080 : Number(rawPort);
const port = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 8080;
server.listen(port, '127.0.0.1');

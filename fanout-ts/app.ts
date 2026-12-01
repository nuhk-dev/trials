import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const wsModule = require('ws');
const WebSocketServer = wsModule.WebSocketServer || wsModule.Server;

const portText = (process.env.PORT ?? '').trim();
const parsedPort = portText === '' ? 8080 : Number(portText);
const PORT = Number.isInteger(parsedPort) && parsedPort >= 0 ? parsedPort : 8080;
const HOST = '127.0.0.1';

const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA = 16384;
const MAX_TOPICS = 200;
const MAX_PAYLOAD = 4096;
const MAX_QUEUE_MESSAGES = 1000;
const MAX_QUEUE_BYTES = 1024 * 1024;
const MAX_BODY = 1024 * 1024;
const HTTP_DEADLINE_MS = 9500;
const IDLE_TIMEOUT_MS = 10000;
const PING_INTERVAL_MS = 1500;
const HELLO = randomUUID();

interface TopicEntry {
  seq: number;
  subs: Set<Client>;
}

interface OutMsg {
  buf: Buffer;
  bytes: number;
}

interface Client {
  ws: any;
  topics: Set<string>;
  queue: OutMsg[];
  queueBytes: number;
  inFlight: boolean;
  inFlightBytes: number;
  lastActivity: number;
  lastPing: number;
  closed: boolean;
  closing: boolean;
  slow: boolean;
  termTimer: any;
}

const topics = new Map<string, TopicEntry>();
const clients = new Set<Client>();
let dropped = 0;
let shuttingDown = false;

function getTopic(name: string): TopicEntry {
  let t = topics.get(name);
  if (t === undefined) {
    t = { seq: 0, subs: new Set<Client>() };
    topics.set(name, t);
  }
  return t;
}

function jsonBuf(value: unknown): Buffer {
  return Buffer.from(JSON.stringify(value), 'utf8');
}

function outMsg(value: unknown): OutMsg {
  const buf = jsonBuf(value);
  return { buf, bytes: buf.length };
}

function newClient(ws: any): Client {
  const now = Date.now();
  return {
    ws,
    topics: new Set<string>(),
    queue: [],
    queueBytes: 0,
    inFlight: false,
    inFlightBytes: 0,
    lastActivity: now,
    lastPing: 0,
    closed: false,
    closing: false,
    slow: false,
    termTimer: null,
  };
}

function detach(c: Client): void {
  for (const name of c.topics) {
    const t = topics.get(name);
    if (t !== undefined) t.subs.delete(c);
  }
  c.topics.clear();
  clients.delete(c);
}

function scheduleTerminate(c: Client): void {
  if (c.termTimer !== null) return;
  c.termTimer = setTimeout(() => {
    c.termTimer = null;
    try {
      c.ws.terminate();
    } catch (e) {
      // already gone
    }
  }, 1000);
  if (typeof c.termTimer.unref === 'function') c.termTimer.unref();
}

function cleanup(c: Client): void {
  if (c.closed) return;
  c.closed = true;
  c.closing = true;
  c.queue.length = 0;
  c.queueBytes = 0;
  c.inFlightBytes = 0;
  detach(c);
  if (c.termTimer !== null) {
    clearTimeout(c.termTimer);
    c.termTimer = null;
  }
}

function destroyClient(c: Client): void {
  if (c.closed) return;
  c.closing = true;
  c.queue.length = 0;
  c.queueBytes = 0;
  detach(c);
  try {
    c.ws.terminate();
  } catch (e) {
    // already gone
  }
}

function closeWith(c: Client, code: number, reason: string): void {
  if (c.closed || c.closing) return;
  c.closing = true;
  c.queue.length = 0;
  c.queueBytes = 0;
  detach(c);
  try {
    if (c.ws.readyState === 1) {
      c.ws.close(code, reason);
    } else if (c.ws.readyState === 0) {
      c.ws.terminate();
    }
  } catch (e) {
    // already gone
  }
  scheduleTerminate(c);
}

function markSlow(c: Client): void {
  if (c.slow || c.closed || c.closing) return;
  c.slow = true;
  dropped += 1;
  closeWith(c, 1013, 'slow consumer');
}

function pump(c: Client): void {
  if (c.closed || c.closing || c.inFlight || c.queue.length === 0) return;
  if (c.ws.readyState !== 1) {
    destroyClient(c);
    return;
  }
  const item = c.queue.shift();
  if (item === undefined) return;
  c.queueBytes -= item.bytes;
  c.inFlight = true;
  c.inFlightBytes = item.bytes;
  try {
    c.ws.send(item.buf, { binary: false }, (err: any) => {
      c.inFlight = false;
      c.inFlightBytes = 0;
      if (err) {
        destroyClient(c);
        return;
      }
      if (c.closed || c.closing) return;
      pump(c);
    });
  } catch (e) {
    destroyClient(c);
  }
}

function enqueue(c: Client, item: OutMsg): void {
  if (c.closed || c.closing) return;
  c.queue.push(item);
  c.queueBytes += item.bytes;
  if (
    c.queue.length + (c.inFlight ? 1 : 0) > MAX_QUEUE_MESSAGES ||
    c.queueBytes + c.inFlightBytes > MAX_QUEUE_BYTES
  ) {
    markSlow(c);
    return;
  }
  if (!c.inFlight) pump(c);
}

function publish(topic: string, data: string): number {
  const t = getTopic(topic);
  t.seq += 1;
  const n = t.seq;
  if (t.subs.size > 0) {
    const item = {
      buf: jsonBuf({ topic, n, data }),
      bytes: Buffer.byteLength(data, 'utf8'),
    };
    for (const c of t.subs) enqueue(c, item);
  }
  return n;
}

function handleCommand(c: Client, msg: any): void {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
    closeWith(c, 1008, 'expected object');
    return;
  }
  const keys = Object.keys(msg);
  if (keys.length !== 1) {
    closeWith(c, 1008, 'expected one key');
    return;
  }
  const key = keys[0];

  if (key === 'sub') {
    const name = msg.sub;
    if (typeof name !== 'string' || !TOPIC_RE.test(name)) {
      closeWith(c, 1008, 'bad topic');
      return;
    }
    const t = getTopic(name);
    if (!c.topics.has(name)) {
      if (c.topics.size >= MAX_TOPICS) {
        closeWith(c, 1008, 'too many topics');
        return;
      }
      c.topics.add(name);
      t.subs.add(c);
    }
    enqueue(c, outMsg({ sub: name, last: t.seq }));
    return;
  }

  if (key === 'unsub') {
    const name = msg.unsub;
    if (typeof name !== 'string' || !TOPIC_RE.test(name)) {
      closeWith(c, 1008, 'bad topic');
      return;
    }
    if (c.topics.delete(name)) {
      const t = topics.get(name);
      if (t !== undefined) t.subs.delete(c);
    }
    enqueue(c, outMsg({ unsub: name }));
    return;
  }

  closeWith(c, 1008, 'unknown key');
}

function onClientMessage(c: Client, data: any, isBinary: boolean): void {
  c.lastActivity = Date.now();
  if (c.closed || c.closing) return;

  if (isBinary) {
    closeWith(c, 1003, 'binary messages are not supported');
    return;
  }

  let text: string;
  try {
    if (typeof data === 'string') text = data;
    else if (Buffer.isBuffer(data)) text = data.toString('utf8');
    else if (Array.isArray(data)) text = Buffer.concat(data).toString('utf8');
    else text = Buffer.from(data).toString('utf8');
  } catch (e) {
    closeWith(c, 1008, 'bad message');
    return;
  }

  let msg: any;
  try {
    msg = JSON.parse(text);
  } catch (e) {
    closeWith(c, 1008, 'invalid json');
    return;
  }

  handleCommand(c, msg);
}

function sendJson(res: any, status: number, value: unknown): void {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': String(body.length),
    });
    res.end(body);
  } catch (e) {
    // response already gone
  }
}

function sendJsonClose(res: any, status: number, value: unknown): void {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': String(body.length),
      Connection: 'close',
    });
    res.end(body);
  } catch (e) {
    // response already gone
  }
}

function readBody(req: any, cb: (body: Buffer, tooLarge: boolean) => void): void {
  let done = false;
  let tooLarge = false;
  let size = 0;
  const chunks: Buffer[] = [];
  const timer = setTimeout(() => {
    if (done) return;
    done = true;
    try {
      req.destroy();
    } catch (e) {
      // already gone
    }
  }, HTTP_DEADLINE_MS);
  if (typeof timer.unref === 'function') timer.unref();

  req.on('data', (chunk: Buffer) => {
    if (done) return;
    size += chunk.length;
    if (size > MAX_BODY) {
      tooLarge = true;
      chunks.length = 0;
      return;
    }
    chunks.push(chunk);
  });

  req.on('end', () => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    cb(tooLarge ? Buffer.alloc(0) : Buffer.concat(chunks), tooLarge);
  });

  req.on('error', () => {
    if (done) return;
    done = true;
    clearTimeout(timer);
  });

  req.on('aborted', () => {
    if (done) return;
    done = true;
    clearTimeout(timer);
  });
}

function handlePublish(body: Buffer, res: any): void {
  let msg: any;
  try {
    msg = JSON.parse(body.toString('utf8'));
  } catch (e) {
    sendJson(res, 400, { error: 'invalid json' });
    return;
  }

  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
    sendJson(res, 400, { error: 'invalid body' });
    return;
  }

  const keys = Object.keys(msg);
  if (
    keys.length !== 2 ||
    !Object.prototype.hasOwnProperty.call(msg, 'topic') ||
    !Object.prototype.hasOwnProperty.call(msg, 'data')
  ) {
    sendJson(res, 400, { error: 'invalid body' });
    return;
  }

  if (typeof msg.topic !== 'string' || !TOPIC_RE.test(msg.topic)) {
    sendJson(res, 400, { error: 'invalid topic' });
    return;
  }

  if (typeof msg.data !== 'string') {
    sendJson(res, 400, { error: 'invalid data' });
    return;
  }

  if (msg.data.length > MAX_DATA) {
    sendJson(res, 413, { error: 'data too large' });
    return;
  }

  const n = publish(msg.topic, msg.data);
  sendJson(res, 200, { n });
}

const server = http.createServer(
  { connectionsCheckingInterval: 100 },
  (req: any, res: any) => {
    // Headers are complete, so the connection-level deadline no longer
    // applies; the request-level deadline below takes over.
    clearConnDeadline(req.socket);

    // Headers are complete. Give the body only the time that is left from
    // the connection's 10 second budget.
    const connStart =
      req.socket && typeof req.socket._fanoutConnStart === 'number'
        ? req.socket._fanoutConnStart
        : Date.now();
    const remaining = Math.max(0, HTTP_DEADLINE_MS - (Date.now() - connStart));

    const deadline = setTimeout(() => {
      if (!res.writableEnded) {
        try {
          req.destroy();
        } catch (e) {
          // already gone
        }
      }
    }, remaining);
    if (typeof deadline.unref === 'function') deadline.unref();
    const clearDeadline = () => {
      clearTimeout(deadline);
      // Start the clock again for the next request on a keep-alive socket.
      if (req.socket) req.socket._fanoutConnStart = Date.now();
    };
    req.on('close', clearDeadline);
    res.on('finish', clearDeadline);

    let pathname: string;
    try {
      pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    } catch (e) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }

    if (pathname === '/publish') {
      if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        sendJson(res, 405, { error: 'method not allowed' });
        return;
      }
      readBody(req, (body, tooLarge) => {
        if (tooLarge) {
          sendJson(res, 413, { error: 'body too large' });
          return;
        }
        handlePublish(body, res);
      });
      return;
    }

    if (pathname === '/stats') {
      if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        sendJson(res, 405, { error: 'method not allowed' });
        return;
      }
      let open = 0;
      for (const c of clients) {
        if (!c.closed && !c.closing && c.ws.readyState === 1) open += 1;
      }
      sendJson(res, 200, { clients: open, dropped });
      return;
    }

    if (pathname === '/ws') {
      // A plain request that never attempted an upgrade is a wrong method if
      // it is not GET; anything else here is simply not a valid upgrade.
      if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        sendJsonClose(res, 405, { error: 'method not allowed' });
        return;
      }
      sendJsonClose(res, 400, { error: 'websocket upgrade required' });
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  },
);

function clearConnDeadline(socket: any): void {
  if (socket === null || socket === undefined) return;
  if (socket._fanoutConnTimer !== null && socket._fanoutConnTimer !== undefined) {
    clearTimeout(socket._fanoutConnTimer);
    socket._fanoutConnTimer = null;
  }
}

// Absolute deadline for the first request or upgrade on a connection. This
// closes connections that send nothing at all or that trickle headers, which
// an inactivity timeout alone would not catch.
server.on('connection', (socket: any) => {
  socket._fanoutConnStart = Date.now();
  const t = setTimeout(() => {
    try {
      socket.destroy();
    } catch (e) {
      // already gone
    }
  }, HTTP_DEADLINE_MS);
  if (typeof t.unref === 'function') t.unref();
  socket._fanoutConnTimer = t;
  socket.once('close', () => clearConnDeadline(socket));
});

// Disable Node's request timeout so it can never touch an upgraded socket;
// the per-request timer above covers slow bodies, and headersTimeout covers
// slow or missing request headers.
server.requestTimeout = 0;
server.headersTimeout = HTTP_DEADLINE_MS;
server.keepAliveTimeout = 5000;
server.timeout = 0;

function rawResponse(socket: any, status: number, reason: string): void {
  const body = JSON.stringify({ error: reason });
  const head =
    `HTTP/1.1 ${status} ${reason}\r\n` +
    `Content-Type: application/json\r\n` +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    `Connection: close\r\n\r\n` +
    body;
  try {
    socket.end(head);
  } catch (e) {
    try {
      socket.destroy();
    } catch (e2) {
      // already gone
    }
  }
}

// Validate an RFC 6455 opening handshake. `ws` accepts a few things RFC 6455
// does not (HTTP/1.0, Sec-WebSocket-Version 8), and Node's request path turns
// a non-GET into 405, so check everything ourselves and answer 400 otherwise.
function invalidUpgrade(req: any): { status: number; reason: string } | null {
  const bad = { status: 400, reason: 'Bad Request' };

  if (req.method !== 'GET') return bad;

  const major =
    typeof req.httpVersionMajor === 'number' ? req.httpVersionMajor : 1;
  const minor =
    typeof req.httpVersionMinor === 'number' ? req.httpVersionMinor : 1;
  if (major < 1 || (major === 1 && minor < 1)) return bad;

  const upgrade = String(req.headers.upgrade ?? '').trim().toLowerCase();
  if (upgrade !== 'websocket') return bad;

  const connection = String(req.headers.connection ?? '').toLowerCase();
  let hasUpgradeToken = false;
  for (const token of connection.split(',')) {
    if (token.trim() === 'upgrade') {
      hasUpgradeToken = true;
      break;
    }
  }
  if (!hasUpgradeToken) return bad;

  const version = String(req.headers['sec-websocket-version'] ?? '').trim();
  if (version !== '13') return bad;

  const key = req.headers['sec-websocket-key'];
  if (typeof key !== 'string' || !/^[+/0-9A-Za-z]{22}==$/.test(key.trim())) {
    return bad;
  }

  return null;
}

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_PAYLOAD,
  perMessageDeflate: false,
  clientTracking: true,
  closeTimeout: 1000,
});

wss.on('error', () => {
  // individual socket failures are handled per connection
});

server.on('upgrade', (req: any, socket: any, head: Buffer) => {
  clearConnDeadline(socket);

  // Node removes its own socket error listener before emitting 'upgrade'.
  // Keep one so a rejected or dying upgrade can never crash the process.
  socket.on('error', () => {
    try {
      socket.destroy();
    } catch (e) {
      // already gone
    }
  });

  try {
    socket.setTimeout(0);
  } catch (e) {
    // ignore
  }

  let pathname: string;
  try {
    pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
  } catch (e) {
    rawResponse(socket, 400, 'Bad Request');
    return;
  }

  if (pathname !== '/ws') {
    rawResponse(socket, 404, 'Not Found');
    return;
  }

  const bad = invalidUpgrade(req);
  if (bad !== null) {
    rawResponse(socket, bad.status, bad.reason);
    return;
  }

  try {
    wss.handleUpgrade(req, socket, head, (ws: any) => {
      wss.emit('connection', ws, req);
    });
  } catch (e) {
    try {
      socket.destroy();
    } catch (e2) {
      // already gone
    }
  }
});

// CONNECT is never a valid WebSocket upgrade either.
server.on('connect', (req: any, socket: any) => {
  rawResponse(socket, 400, 'Bad Request');
});

wss.on('connection', (ws: any, req: any) => {
  const c = newClient(ws);
  clients.add(c);

  ws.on('message', (data: any, isBinary: boolean) => {
    onClientMessage(c, data, isBinary);
  });

  ws.on('pong', () => {
    c.lastActivity = Date.now();
  });

  ws.on('ping', () => {
    c.lastActivity = Date.now();
  });

  ws.on('error', () => {
    // ws has already decided to close (protocol error, size limit, etc.).
    // Stop feeding this connection but give its close frame time to flush.
    if (!c.closed && !c.closing) {
      c.closing = true;
      c.queue.length = 0;
      c.queueBytes = 0;
      detach(c);
    }
    scheduleTerminate(c);
  });

  ws.on('close', () => {
    cleanup(c);
  });

  enqueue(c, outMsg({ hello: HELLO }));
});

const pingTimer = setInterval(() => {
  const now = Date.now();
  for (const c of Array.from(clients)) {
    if (c.closed || c.closing) continue;

    if (
      c.queue.length + (c.inFlight ? 1 : 0) > MAX_QUEUE_MESSAGES ||
      c.queueBytes + c.inFlightBytes > MAX_QUEUE_BYTES
    ) {
      markSlow(c);
      continue;
    }

    if (now - c.lastActivity > IDLE_TIMEOUT_MS) {
      closeWith(c, 1001, 'idle timeout');
      continue;
    }

    if (now - c.lastPing >= PING_INTERVAL_MS) {
      c.lastPing = now;
      try {
        if (c.ws.readyState === 1) c.ws.ping();
      } catch (e) {
        // the close path will clean this up
      }
    }
  }
}, 1000);
if (typeof pingTimer.unref === 'function') pingTimer.unref();

function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  clearInterval(pingTimer);

  try {
    server.close();
  } catch (e) {
    // ignore
  }

  for (const c of clients) {
    if (c.closed) continue;
    c.closing = true;
    c.queue.length = 0;
    c.queueBytes = 0;
    try {
      if (c.ws.readyState === 1) {
        c.ws.close(1001, 'server shutting down');
      } else if (c.ws.readyState === 0) {
        c.ws.terminate();
      }
    } catch (e) {
      // ignore
    }
  }

  setTimeout(() => {
    for (const c of clients) {
      try {
        c.ws.terminate();
      } catch (e) {
        // ignore
      }
    }
  }, 700);

  setTimeout(() => {
    process.exit(0);
  }, 1500);
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.on('error', () => {
  if (shuttingDown) return;
  if (!server.listening) process.exit(1);
});

server.listen(PORT, HOST);

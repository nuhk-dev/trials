import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import { randomUUID } from 'node:crypto';
import { WebSocketServer } from 'ws';
import type { WebSocket } from 'ws';

const HOST = '127.0.0.1';
const PORT = process.env.PORT !== undefined ? Number(process.env.PORT) : 8080;

const TOPIC_RE = /^[a-z0-9.-]{1,60}$/;
const MAX_DATA_CHARS = 16_384;
const MAX_BODY_BYTES = 1 << 20;
const MAX_WS_MESSAGE_BYTES = 4_096;
const MAX_TOPICS_PER_CLIENT = 200;
const SLOW_BYTES = 1 << 20;
const SLOW_MESSAGES = 1_000;
const PING_EVERY_MS = 1_500;
const LIVENESS_MS = 10_000;
const HTTP_DEADLINE_MS = 10_000;
const CLOSE_GRACE_MS = 1_000;
const OPEN = 1;

const HELLO = randomUUID();

type Client = {
  ws: WebSocket;
  subs: Set<string>;
  pendingBytes: number;
  pendingCount: number;
  lastSeen: number;
  lastPing: number;
  closed: boolean;
  slow: boolean;
  killTimer: ReturnType<typeof setTimeout> | null;
};

type TopicState = {
  n: number;
  subs: Set<Client>;
};

const clients = new Set<Client>();
const topics = new Map<string, TopicState>();
let dropped = 0;

function topicState(topic: string): TopicState {
  let state = topics.get(topic);
  if (state === undefined) {
    state = { n: 0, subs: new Set<Client>() };
    topics.set(topic, state);
  }
  return state;
}

function byteLength(value: string): number {
  return Buffer.byteLength(value, 'utf8');
}

function charCount(value: string): number {
  let count = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i += 1;
    }
    count += 1;
  }
  return count;
}

function closeClient(client: Client, code: number, reason: string): void {
  if (client.closed) return;
  client.closed = true;

  const ws = client.ws;
  try {
    if (ws.readyState === OPEN) {
      ws.close(code, reason);
    } else {
      ws.terminate();
    }
  } catch {
    // The socket may already be gone.
  }

  const timer = setTimeout(() => {
    client.killTimer = null;
    try {
      ws.terminate();
    } catch {
      // Ignore.
    }
  }, CLOSE_GRACE_MS);
  timer.unref();
  client.killTimer = timer;
}

function markSlow(client: Client): void {
  if (client.slow || client.closed) return;
  client.slow = true;
  dropped += 1;
  closeClient(client, 1013, 'slow client');
}

function rawSend(client: Client, payload: Buffer, countedBytes: number): void {
  if (client.closed) return;
  const ws = client.ws;
  if (ws.readyState !== OPEN) return;

  client.pendingBytes += countedBytes;
  client.pendingCount += 1;

  try {
    ws.send(payload, { binary: false }, (err?: Error) => {
      client.pendingBytes -= countedBytes;
      client.pendingCount -= 1;
      if (err !== undefined && err !== null) {
        // The message did not leave; close rather than leave a gap.
        closeClient(client, 1011, 'send failed');
      }
    });
  } catch {
    client.pendingBytes -= countedBytes;
    client.pendingCount -= 1;
    closeClient(client, 1011, 'send failed');
    return;
  }

  if (!client.slow && (client.pendingBytes > SLOW_BYTES || client.pendingCount > SLOW_MESSAGES)) {
    markSlow(client);
  }
}

function sendControl(client: Client, message: unknown): void {
  const text = JSON.stringify(message);
  rawSend(client, Buffer.from(text, 'utf8'), byteLength(text));
}

function handleMessage(client: Client, data: Buffer | ArrayBuffer | Buffer[]): void {
  let buf: Buffer;
  if (Buffer.isBuffer(data)) {
    buf = data;
  } else if (Array.isArray(data)) {
    buf = Buffer.concat(data);
  } else {
    buf = Buffer.from(data);
  }

  if (buf.length > MAX_WS_MESSAGE_BYTES) {
    closeClient(client, 1009, 'message too large');
    return;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(buf.toString('utf8'));
  } catch {
    closeClient(client, 1008, 'bad message');
    return;
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    closeClient(client, 1008, 'bad message');
    return;
  }

  const keys = Object.keys(parsed);
  if (keys.length !== 1) {
    closeClient(client, 1008, 'bad message');
    return;
  }

  const key = keys[0];
  if (key !== 'sub' && key !== 'unsub') {
    closeClient(client, 1008, 'bad message');
    return;
  }

  const topic = (parsed as Record<string, unknown>)[key];
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) {
    closeClient(client, 1008, 'bad topic');
    return;
  }

  if (key === 'sub') {
    if (!client.subs.has(topic) && client.subs.size >= MAX_TOPICS_PER_CLIENT) {
      closeClient(client, 1008, 'too many topics');
      return;
    }
    const state = topicState(topic);
    client.subs.add(topic);
    state.subs.add(client);
    sendControl(client, { sub: topic, last: state.n });
  } else {
    client.subs.delete(topic);
    const state = topics.get(topic);
    if (state !== undefined) state.subs.delete(client);
    sendControl(client, { unsub: topic });
  }
}

function onConnection(ws: WebSocket): void {
  const now = Date.now();
  const client: Client = {
    ws,
    subs: new Set<string>(),
    pendingBytes: 0,
    pendingCount: 0,
    lastSeen: now,
    lastPing: now,
    closed: false,
    slow: false,
    killTimer: null,
  };
  clients.add(client);

  ws.on('message', (data, isBinary) => {
    client.lastSeen = Date.now();
    if (client.closed) return;
    if (isBinary) {
      closeClient(client, 1003, 'binary not allowed');
      return;
    }
    handleMessage(client, data);
  });

  ws.on('ping', () => {
    client.lastSeen = Date.now();
  });

  ws.on('pong', () => {
    client.lastSeen = Date.now();
  });

  ws.on('error', () => {
    // ws is already tearing the connection down; make sure it cannot linger.
    client.closed = true;
    const timer = setTimeout(() => {
      try {
        ws.terminate();
      } catch {
        // Ignore.
      }
    }, CLOSE_GRACE_MS);
    timer.unref();
  });

  ws.on('close', () => {
    client.closed = true;
    if (client.killTimer !== null) {
      clearTimeout(client.killTimer);
      client.killTimer = null;
    }
    clients.delete(client);
    for (const topic of client.subs) {
      const state = topics.get(topic);
      if (state !== undefined) state.subs.delete(client);
    }
    client.subs.clear();
  });

  sendControl(client, { hello: HELLO });
}

function publish(topic: string, data: string): number {
  const state = topicState(topic);
  state.n += 1;
  const n = state.n;

  if (state.subs.size > 0) {
    const payload = Buffer.from(JSON.stringify({ topic, n, data }), 'utf8');
    const counted = byteLength(data);
    for (const client of state.subs) {
      rawSend(client, payload, counted);
    }
  }

  return n;
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers?: Record<string, string>,
): void {
  if (res.headersSent) return;
  const text = JSON.stringify(body);
  const responseHeaders: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(text),
  };
  if (headers !== undefined) {
    for (const name of Object.keys(headers)) responseHeaders[name] = headers[name];
  }
  try {
    res.writeHead(status, responseHeaders);
    res.end(text);
  } catch {
    try {
      res.destroy();
    } catch {
      // Ignore.
    }
  }
}

function handlePublish(req: IncomingMessage, res: ServerResponse): void {
  const declared = req.headers['content-length'];
  if (declared !== undefined) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > MAX_BODY_BYTES) {
      sendJson(res, 413, { error: 'payload too large' });
      req.resume();
      return;
    }
  }

  const chunks: Buffer[] = [];
  let size = 0;
  let done = false;

  req.on('data', (chunk: Buffer) => {
    if (done) return;
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      done = true;
      chunks.length = 0;
      sendJson(res, 413, { error: 'payload too large' });
      return;
    }
    chunks.push(chunk);
  });

  req.on('error', () => {
    done = true;
  });

  req.on('end', () => {
    if (done) return;
    done = true;

    const body = Buffer.concat(chunks, size).toString('utf8');

    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      sendJson(res, 400, { error: 'malformed json' });
      return;
    }

    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      sendJson(res, 400, { error: 'malformed request' });
      return;
    }

    const keys = Object.keys(parsed);
    if (keys.length !== 2 || !keys.includes('topic') || !keys.includes('data')) {
      sendJson(res, 400, { error: 'malformed request' });
      return;
    }

    const record = parsed as Record<string, unknown>;
    const topic = record.topic;
    const data = record.data;

    if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) {
      sendJson(res, 400, { error: 'bad topic' });
      return;
    }
    if (typeof data !== 'string') {
      sendJson(res, 400, { error: 'bad data' });
      return;
    }
    if (charCount(data) > MAX_DATA_CHARS) {
      sendJson(res, 413, { error: 'data too large' });
      return;
    }

    sendJson(res, 200, { n: publish(topic, data) });
  });
}

function handleRequest(req: IncomingMessage, res: ServerResponse): void {
  let pathname: string;
  try {
    pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    req.resume();
    return;
  }

  if (pathname === '/publish') {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
      req.resume();
      return;
    }
    handlePublish(req, res);
    return;
  }

  if (pathname === '/stats') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
      req.resume();
      return;
    }
    req.resume();
    let open = 0;
    for (const client of clients) {
      if (client.ws.readyState === OPEN) open += 1;
    }
    sendJson(res, 200, { clients: open, dropped });
    return;
  }

  if (pathname === '/ws') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
      req.resume();
      return;
    }
    sendJson(res, 400, { error: 'expected websocket upgrade' });
    req.resume();
    return;
  }

  sendJson(res, 404, { error: 'not found' });
  req.resume();
}

const deadlines = new WeakMap<Socket, ReturnType<typeof setTimeout>>();

function clearDeadline(socket: Socket): void {
  const timer = deadlines.get(socket);
  if (timer !== undefined) {
    clearTimeout(timer);
    deadlines.delete(socket);
  }
}

function armDeadline(socket: Socket): void {
  clearDeadline(socket);
  const timer = setTimeout(() => {
    deadlines.delete(socket);
    socket.destroy();
  }, HTTP_DEADLINE_MS);
  timer.unref();
  deadlines.set(socket, timer);
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function rejectSocket(socket: Socket, status: number, text: string, extra?: string): void {
  if (socket.destroyed) return;
  const response =
    `HTTP/1.1 ${status} ${text}\r\n` +
    'Connection: close\r\n' +
    'Content-Length: 0\r\n' +
    (extra !== undefined ? extra + '\r\n' : '') +
    '\r\n';
  try {
    socket.end(response);
  } catch {
    socket.destroy();
  }
}

const wss = new WebSocketServer({
  noServer: true,
  clientTracking: false,
  perMessageDeflate: false,
  maxPayload: MAX_WS_MESSAGE_BYTES,
});

wss.on('connection', (ws: WebSocket) => {
  onConnection(ws);
});

wss.on('error', () => {
  // Server-level error; individual sockets report their own.
});

function handleUpgrade(req: IncomingMessage, socket: Socket, head: Buffer): void {
  let pathname: string;
  try {
    pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
  } catch {
    rejectSocket(socket, 400, 'Bad Request');
    return;
  }

  if (pathname !== '/ws') {
    rejectSocket(socket, 404, 'Not Found');
    return;
  }

  if (req.method !== 'GET') {
    rejectSocket(socket, 405, 'Method Not Allowed', 'Allow: GET');
    return;
  }

  const upgrade = headerValue(req.headers.upgrade);
  const version = headerValue(req.headers['sec-websocket-version']);
  if (upgrade === undefined || upgrade.toLowerCase() !== 'websocket' || version !== '13') {
    rejectSocket(socket, 400, 'Bad Request');
    return;
  }

  armDeadline(socket);

  try {
    wss.handleUpgrade(req, socket, head, (ws) => {
      clearDeadline(socket);
      wss.emit('connection', ws, req);
    });
  } catch {
    rejectSocket(socket, 400, 'Bad Request');
  }
}

const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.on('error', () => {
    // Ignore request-stream errors; the response path cleans up.
  });
  res.on('error', () => {
    // Ignore response-stream errors.
  });
  armDeadline(req.socket);
  res.on('finish', () => {
    armDeadline(req.socket);
  });
  handleRequest(req, res);
});

server.on('connection', (socket: Socket) => {
  socket.setNoDelay(true);
  socket.on('error', () => {
    // Ignore; the close event clears the deadline.
  });
  armDeadline(socket);
  socket.on('close', () => {
    clearDeadline(socket);
  });
});

server.on('upgrade', handleUpgrade);

server.on('error', () => {
  // Keep a stray server error from taking the process down.
});

server.on('clientError', (_err, socket) => {
  try {
    if (socket.writable) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    } else {
      socket.destroy();
    }
  } catch {
    try {
      socket.destroy();
    } catch {
      // Ignore.
    }
  }
});

const sweep = setInterval(() => {
  const now = Date.now();
  for (const client of clients) {
    if (client.closed) continue;

    if (now - client.lastSeen > LIVENESS_MS) {
      closeClient(client, 1001, 'timeout');
      continue;
    }

    if (now - client.lastPing >= PING_EVERY_MS) {
      client.lastPing = now;
      try {
        if (client.ws.readyState === OPEN) client.ws.ping();
      } catch {
        // Ignore; the close event handles cleanup.
      }
    }
  }
}, 1_000);

let shuttingDown = false;

process.on('SIGTERM', () => {
  if (shuttingDown) return;
  shuttingDown = true;

  clearInterval(sweep);
  try {
    server.close();
  } catch {
    // Ignore.
  }

  for (const client of clients) {
    client.closed = true;
    try {
      if (client.ws.readyState === OPEN) {
        client.ws.close(1001, 'shutdown');
      } else {
        client.ws.terminate();
      }
    } catch {
      // Ignore.
    }
  }

  setTimeout(() => {
    for (const client of clients) {
      try {
        client.ws.terminate();
      } catch {
        // Ignore.
      }
    }
    process.exit(0);
  }, CLOSE_GRACE_MS);
});

process.on('uncaughtException', (err) => {
  process.stderr.write(`uncaught: ${String(err)}\n`);
});

process.on('unhandledRejection', (err) => {
  process.stderr.write(`unhandled: ${String(err)}\n`);
});

server.listen(PORT, HOST);

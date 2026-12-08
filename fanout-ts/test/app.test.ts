import { test } from 'node:test';
import assert from 'node:assert';
import net from 'node:net';
import crypto from 'node:crypto';
import { createFanoutServer } from '../app.ts';

// ---- tiny WebSocket client (RFC 6455, masked frames) ----------------------

class Client {
  socket: net.Socket;
  text: any[] = [];
  hello: string | null = null;
  closeCode: number | null = null;
  closed = false;
  private buf = Buffer.alloc(0);
  private fActive = false;
  private fOpcode = 0;
  private fParts: Buffer[] = [];
  private fLen = 0;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on('close', () => {
      this.closed = true;
    });
    socket.on('error', () => {});
  }

  push(chunk: Buffer) {
    this.buf = Buffer.concat([this.buf, chunk]);
    this.parse();
  }

  private parse() {
    const b = this.buf;
    while (true) {
      if (b.length < 2) break;
      const b0 = b[0];
      const b1 = b[1];
      const fin = b0 & 0x80;
      const opcode = b0 & 0x0f;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) break;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) break;
        len = Number(b.readBigUInt64BE(2));
        off = 10;
      }
      if (b.length < off + len) break;
      this.parseFrame(opcode, fin, b.slice(off, off + len));
      this.buf = b.slice(off + len);
    }
  }

  private parseFrame(opcode: number, fin: number, payload: Buffer) {
    if (opcode === 0x8) {
      this.closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
      this.closed = true;
      return;
    }
    if (opcode === 0x9) {
      this.socket.write(this.ctrl(0xa, payload)); // pong with same payload
      return;
    }
    if (opcode === 0xa) return; // pong
    if (opcode === 0x2) {
      this.reset();
      return; // binary ignored
    }
    if (opcode === 0x1) {
      this.fActive = true;
      this.fOpcode = 0x1;
      this.fParts = [payload];
      this.fLen = payload.length;
    } else if (opcode === 0x0) {
      this.fParts.push(payload);
      this.fLen += payload.length;
    } else {
      this.reset();
      return;
    }
    if (!fin) return;
    const full = Buffer.concat(this.fParts);
    this.reset();
    if (this.fOpcode === 0x1) {
      let obj: any;
      try {
        obj = JSON.parse(full.toString('utf8'));
      } catch {
        return;
      }
      if (obj && typeof obj === 'object' && 'hello' in obj) this.hello = obj.hello;
      else this.text.push(obj);
    }
  }

  private reset() {
    this.fActive = false;
    this.fOpcode = 0;
    this.fParts = [];
    this.fLen = 0;
  }

  private ctrl(opcode: number, payload: Buffer): Buffer {
    const n = payload.length;
    const lenField =
      n < 126
        ? Buffer.from([n])
        : n < 65536
        ? (() => {
            const x = Buffer.alloc(2);
            x.writeUInt16BE(n, 0);
            return x;
          })()
        : (() => {
            const x = Buffer.alloc(8);
            x.writeBigUInt64BE(BigInt(n), 0);
            return x;
          })();
    return Buffer.concat([Buffer.from([0x80 | opcode, lenField.length]), lenField]);
  }

  send(obj: unknown) {
    const data = Buffer.from(JSON.stringify(obj), 'utf8');
    const n = data.length;
    const lenField =
      n < 126
        ? Buffer.from([n])
        : n < 65536
        ? (() => {
            const x = Buffer.alloc(2);
            x.writeUInt16BE(n, 0);
            return x;
          })()
        : (() => {
            const x = Buffer.alloc(8);
            x.writeBigUInt64BE(BigInt(n), 0);
            return x;
          })();
    const mask = crypto.randomBytes(4);
    const masked = Buffer.allocUnsafe(n);
    for (let i = 0; i < n; i++) masked[i] = data[i] ^ mask[i & 3];
    this.socket.write(Buffer.concat([Buffer.from([0xc0 | 0x1, 0x80 | lenField.length]), mask, masked]));
  }
}

export function connect(port: number): Promise<Client> {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(
        'GET /ws HTTP/1.1\r\n' +
          'Host: 127.0.0.1:' +
          port +
          '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
          'Sec-WebSocket-Key: ' +
          key +
          '\r\nSec-WebSocket-Version: 13\r\n\r\n'
      );
    });
    const client = new Client(socket);
    let resp = Buffer.alloc(0);
    let handshake = true;
    socket.on('data', (chunk: Buffer) => {
      if (handshake) {
        resp = Buffer.concat([resp, chunk]);
        const idx = resp.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = resp.subarray(0, idx).toString('latin1');
        if (!/^HTTP\/1\.1 101 /.test(head)) {
          handshake = false;
          client.closed = true;
          socket.destroy();
          reject(new Error('bad handshake: ' + head.split('\r\n')[0]));
          return;
        }
        handshake = false;
        const rest = resp.subarray(idx + 4);
        if (rest.length > 0) client.push(rest);
        resolve(client);
        return;
      }
      client.push(chunk);
    });
    socket.on('error', (e) => {
      if (handshake) reject(e);
    });
    socket.on('close', () => {
      if (handshake) {
        handshake = false;
        reject(new Error('closed during handshake'));
      }
    });
  });
}

// ---- helpers --------------------------------------------------------------

function startServer(): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const s = createFanoutServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address() as net.AddressInfo;
      resolve({
        port: addr.port,
        close: () => new Promise((r) => s.close(() => r())),
      });
    });
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(pred: (m: any) => boolean, c: Client, timeout = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const m = c.text.find(pred);
    if (m) return m;
    await sleep(10);
  }
  throw new Error('timeout waiting for message');
}

async function expectClosed(c: Client, timeout = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (c.closed) return;
    await sleep(10);
  }
  throw new Error('client did not close');
}

async function status(port: number) {
  return (await (await fetch('http://127.0.0.1:' + port + '/stats')).json()) as {
    clients: number;
    dropped: number;
  };
}

// ---- HTTP -----------------------------------------------------------------

test('publish increments per topic', async () => {
  const { port, close } = await startServer();
  const p = (b: unknown) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(b),
    });
  assert.equal((await p({ topic: 'a', data: 'x' })).status, 200);
  assert.deepEqual(await (await p({ topic: 'a', data: 'x' })).json(), { n: 1 });
  assert.deepEqual(await (await p({ topic: 'a', data: 'y' })).json(), { n: 2 });
  assert.deepEqual(await (await p({ topic: 'b', data: 'z' })).json(), { n: 1 });
  await close();
});

test('publish validation', async () => {
  const { port, close } = await startServer();
  const post = (body: string, json = true) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: json ? { 'content-type': 'application/json' } : {},
      body,
    });
  assert.equal((await post('{bad json')).status, 400);
  assert.equal((await post(JSON.stringify({ data: 'x' }))).status, 400); // no topic
  assert.equal((await post(JSON.stringify({ topic: 'Bad', data: 'x' }))).status, 400); // bad topic
  assert.equal((await post(JSON.stringify({ topic: 'a', data: 5 }))).status, 400); // data not string
  assert.equal((await post(JSON.stringify({ topic: 'a', data: 'z'.repeat(16385) }))).status, 413);
  assert.equal((await post(JSON.stringify({ topic: 'a', data: '' }))).status, 200); // empty allowed
  await close();
});

test('method/path errors', async () => {
  const { port, close } = await startServer();
  assert.equal((await fetch('http://127.0.0.1:' + port + '/publish')).status, 405); // GET not allowed
  assert.equal(
    (await fetch('http://127.0.0.1:' + port + '/stats', { method: 'POST' })).status,
    405,
  ); // POST not allowed
  assert.equal((await fetch('http://127.0.0.1:' + port + '/nope')).status, 404);
  assert.equal((await fetch('http://127.0.0.1:' + port + '/stats')).status, 200);
  await close();
});

test('stats shape', async () => {
  const { port, close } = await startServer();
  const s = await status(port);
  assert.equal(typeof s.clients, 'number');
  assert.equal(typeof s.dropped, 'number');
  assert.equal(s.clients, 0);
  await close();
});

// ---- WebSocket ------------------------------------------------------------

test('hello sent on open', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  const h = await waitFor((m) => 'hello' in m, c);
  assert.equal(typeof h.hello, 'string');
  assert.ok((h.hello as string).length > 0);
  c.socket.end();
  await close();
});

test('sub then receive messages in order', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  c.send({ sub: 'news' });
  const ack = await waitFor((m) => m.sub === 'news', c);
  assert.equal(ack.last, 0);
  const post = (t: string, d: string) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ topic: t, data: d }),
    });
  await post('news', 'one');
  await post('news', 'two');
  const m1 = await waitFor((m) => m.topic === 'news' && m.n === 1, c);
  const m2 = await waitFor((m) => m.topic === 'news' && m.n === 2, c);
  assert.equal(m1.data, 'one');
  assert.equal(m2.data, 'two');
  c.socket.end();
  await close();
});

test('re-sub gives current last without duplicates', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  const post = (d: string) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ topic: 't', data: d }),
    });
  c.send({ sub: 't' });
  await waitFor((m) => m.sub === 't' && m.last === 0, c);
  await post('a'); // n=1
  const first = await waitFor((m) => m.topic === 't' && m.n === 1, c);
  assert.equal(first.data, 'a');
  c.send({ sub: 't' }); // already subscribed
  const ack2 = await waitFor((m) => m.sub === 't' && m.last === 1, c);
  assert.equal(ack2.last, 1);
  await post('b'); // n=2
  await waitFor((m) => m.topic === 't' && m.n === 2, c);
  const ones = c.text.filter((m) => m.topic === 't' && m.n === 1);
  assert.equal(ones.length, 1); // no duplicate
  c.socket.end();
  await close();
});

test('unsub stops further messages', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  const post = (d: string) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ topic: 'u', data: d }),
    });
  c.send({ sub: 'u' });
  await waitFor((m) => m.sub === 'u' && m.last === 0, c);
  await post('a');
  await waitFor((m) => m.topic === 'u' && m.n === 1, c);
  c.send({ unsub: 'u' });
  await waitFor((m) => m.unsub === 'u', c);
  await post('b'); // must not arrive
  await sleep(120);
  const has2 = c.text.some((m) => m.topic === 'u' && m.n === 2);
  assert.equal(has2, false);
  c.socket.end();
  await close();
});

test('slow client is dropped and counted', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  c.send({ sub: 'hot' });
  await waitFor((m) => m.sub === 'hot', c);
  const post = (i: number) =>
    fetch('http://127.0.0.1:' + port + '/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ topic: 'hot', data: 'x' }),
    });
  for (let i = 0; i < 1100; i++) await post(i);
  await expectClosed(c, 3000);
  const s = await status(port);
  assert.ok(s.dropped >= 1, 'expected dropped >= 1, got ' + s.dropped);
  c.socket.end();
  await close();
});

test('too many topics closes with 1008', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  for (let i = 0; i < 200; i++) c.send({ sub: 't' + i });
  c.send({ sub: 'overflow' }); // 201st distinct topic
  await expectClosed(c, 3000);
  assert.equal(c.closeCode, 1008);
  c.socket.end();
  await close();
});

test('malformed frame (unknown key) closes with 1008', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  c.send({ foo: 'bar' });
  await expectClosed(c, 3000);
  assert.equal(c.closeCode, 1008);
  c.socket.end();
  await close();
});

test('binary frame closes with 1003', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  const data = Buffer.from([1, 2, 3, 4]);
  const n = data.length;
  const lenField = Buffer.from([n]);
  const mask = crypto.randomBytes(4);
  const masked = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) masked[i] = data[i] ^ mask[i & 3];
  c.socket.write(Buffer.concat([Buffer.from([0xc2, 0x80 | lenField.length]), mask, masked]));
  await expectClosed(c, 3000);
  assert.equal(c.closeCode, 1003);
  c.socket.end();
  await close();
});

test('oversized message closes with 1009', async () => {
  const { port, close } = await startServer();
  const c = await connect(port);
  await waitFor((m) => 'hello' in m, c);
  c.send({ big: 'a'.repeat(5000) }); // JSON > 4096 bytes
  await expectClosed(c, 3000);
  assert.equal(c.closeCode, 1009);
  c.socket.end();
  await close();
});

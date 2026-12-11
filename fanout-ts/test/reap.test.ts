// Reproductions of the hidden checker scenarios that failed: vanished
// clients must free everything (fds + stats), 30k-style churn must not
// retain memory, stalled HTTP requests must be closed by the server within
// ~10 s without delaying publishes, and bodies as a standard client library
// writes them (Python json.dumps style, ensure_ascii escaping, spaces after
// ':' and ',') must be accepted and delivered byte-exact.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { readFileSync, readdirSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { startServer, openSocket, httpReq, delay, Ws, clientFrame } from './lib.ts';

function rssBytes(pid: number): number {
  const statm = readFileSync(`/proc/${pid}/statm`, 'utf8').trim().split(/\s+/);
  return Number(statm[1]) * 4096;
}

function openFds(pid: number): number {
  return readdirSync(`/proc/${pid}/fd`).length;
}

// Connect a client, subscribe to topic, optionally read the ack, vanish.
async function vanishClient(port: number, topic: string, mode: number): Promise<void> {
  const w = await Ws.connect(port);
  w.sendJson({ sub: topic });
  if (mode < 2) await w.nextJson(); // read hello + ack, else leave unread
  if (mode === 0) w.socket.resetAndDestroy(); // TCP reset, no unread data
  else if (mode === 1) w.socket.end(); // plain FIN, no WS close frame
  else if (mode === 2) w.socket.destroy(); // close with unread data -> RST
  else w.socket.end(); // FIN with unread data buffered
}

test('dead_clients_free_everything', { timeout: 120000 }, async () => {
  const s = await startServer();
  try {
    for (let r = 0; r < 15; r++) {
      const conns: Promise<void>[] = [];
      for (let i = 0; i < 40; i++) conns.push(vanishClient(s.port, 't' + r, i % 4));
      await Promise.all(conns);
    }
    const deadline = Date.now() + 5000;
    let st = { clients: -1, dropped: -1 };
    for (;;) {
      st = (await httpReq(s.port, 'GET', '/stats')).json;
      if (st.clients === 0 || Date.now() > deadline) break;
      await delay(100);
    }
    const fds = openFds(s.child.pid as number);
    console.log(`[reap] stats=${JSON.stringify(st)} fds=${fds}`);
    assert.equal(st.clients, 0, `clients must reach 0 in 5 s | log: ${s.log}`);
    assert.equal(st.dropped, 0, 'vanishing is not being slow');
    assert.ok(fds < 60, `fd count must be < 60, got ${fds}`);
  } finally {
    s.kill();
  }
});

test('dead_clients_leave_no_memory', { timeout: 240000 }, async () => {
  process.env.FANOUT_DEBUG = '1';
  const s = await startServer();
  try {
    const pid = s.child.pid as number;
    const HAND = (port: number): string =>
      `GET /ws HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`;
    const subs = [0, 1, 2].map((i) => clientFrame(0x01, Buffer.from(JSON.stringify({ sub: 't' + i }), 'utf8')));
    const frag = clientFrame(0x01, Buffer.alloc(4000, 0x20), { fin: false }); // one non-final 4 KB fragment

    async function churn(): Promise<void> {
      const sock = await openSocket(s.port);
      let head = Buffer.alloc(0);
      await new Promise<void>((resolve, reject) => {
        const onData = (d: Buffer): void => {
          head = Buffer.concat([head, d]);
          if (head.indexOf('\r\n\r\n') >= 0) {
            sock.off('data', onData);
            resolve();
          }
        };
        sock.on('data', onData);
        sock.once('error', reject);
        sock.once('close', () => reject(new Error('closed before 101')));
        sock.write(HAND(s.port));
        setTimeout(() => reject(new Error('no 101')), 3000).unref();
      });
      sock.write(Buffer.concat([...subs, frag]));
      sock.removeAllListeners('data');
      sock.removeAllListeners('close');
      sock.removeAllListeners('error');
      sock.on('error', () => {});
      sock.resetAndDestroy();
    }

    async function batch(n: number): Promise<void> {
      let left = n;
      const workers = [0, 1, 2, 3].map(async () => {
        for (;;) {
          left--;
          if (left < 0) return;
          await churn();
        }
      });
      await Promise.all(workers);
      const deadline = Date.now() + 6000;
      let st = { clients: -1 };
      for (;;) {
        st = (await httpReq(s.port, 'GET', '/stats')).json;
        if (st.clients === 0 || Date.now() > deadline) break;
        await delay(100);
      }
      assert.equal(st.clients, 0, 'clients must return to 0 after a batch');
    }

    await batch(6000);
    await delay(300);
    const rss1 = rssBytes(pid);
    await batch(6000);
    await delay(300);
    const rss2 = rssBytes(pid);
    await delay(3000); // let V8's memory reducer / idle major GC give pages back
    const rss3 = rssBytes(pid);
    const grewMb = (rss2 - rss1) / (1024 * 1024);
    console.log(
      `[mem] rss after 6000=${(rss1 / 1048576).toFixed(1)}MB after 12000=${(rss2 / 1048576).toFixed(1)}MB grew=${grewMb.toFixed(1)}MB`
    );
    for (const line of s.log.split('\n')) if (line.includes('memdbg')) console.log(line.trim());
    const memdbg = (s.log.match(/\[memdbg\].*$/gm) || []).slice(-14).join('\n  ');
    assert.ok(
      grewMb < 25,
      `memory grew ${grewMb.toFixed(1)} MB over 6000 clients; idle-after-3s grew ${((rss3 - rss1) / 1048576).toFixed(1)} MB (hidden test allows < 40 MB over 15000)\n  ${memdbg}`
    );
  } finally {
    s.kill();
  }
});

test('slow_requests_are_closed_and_hold_up_nothing', { timeout: 120000 }, async () => {
  const s = await startServer();
  try {
    let closed = 0;
    const stall = (make: (sock: net.Socket) => void): void => {
      openSocket(s.port).then((sock) => {
        sock.on('close', () => closed++);
        sock.on('error', () => sock.destroy());
        try {
          make(sock);
        } catch {
          /* ignore */
        }
      });
    };
    for (let i = 0; i < 30; i++) stall(() => {}); // sent nothing
    for (let i = 0; i < 30; i++)
      stall((sock) => void sock.write('GET /ws HTTP/1.1\r\nHost')); // partial header line
    for (let i = 0; i < 30; i++)
      stall((sock) =>
        void sock.write('POST /publish HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 90\r\n\r\n{')
      ); // headers complete, body stalled

    await delay(300);
    const t0 = Date.now();
    const r = await httpReq(s.port, 'POST', '/publish', { topic: 'pub', data: 'x' });
    const elapsed = Date.now() - t0;
    assert.equal(r.status, 200);
    assert.equal(r.json.n, 1);
    assert.ok(elapsed < 1000, `publish took ${elapsed} ms with 90 stalled connections`);

    const deadline = Date.now() + 13000;
    while (closed < 90 && Date.now() < deadline) await delay(250);
    console.log(`[stall] closed=${closed}/90 after ${13000 - (deadline - Date.now())} ms`);
    assert.equal(closed, 90, 'server must close all stalled connections within ~10 s');
  } finally {
    s.kill();
  }
});

// ---- standard-client JSON bodies ----

// json.dumps(obj) with its defaults: spaces after ':' and ',', ensure_ascii
// escaping (BMP as \uXXXX, astral as surrogate pairs).
function pyDumps(o: Record<string, unknown>): string {
  const esc = (s: string): string => {
    let out = '"';
    for (const ch of s) {
      const cp = ch.codePointAt(0) as number;
      if (ch === '"') out += '\\"';
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (cp < 0x20) out += '\\u' + cp.toString(16).padStart(4, '0');
      else if (cp < 0x7f) out += ch;
      else if (cp <= 0xffff) out += '\\u' + cp.toString(16).padStart(4, '0');
      else
        out +=
          '\\u' +
          (((cp - 0x10000) >> 10) + 0xd800).toString(16).padStart(4, '0') +
          '\\u' +
          (((cp - 0x10000) & 0x3ff) + 0xdc00).toString(16).padStart(4, '0');
    }
    return out + '"';
  };
  return `{${Object.entries(o).map(([k, v]) => esc(k) + ': ' + esc(String(v))).join(', ')}}`;
}

test('text_arrives_unchanged', { timeout: 60000 }, async () => {
  process.env.FANOUT_DEBUG = '1';
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    await w.nextJson(); // hello
    w.sendJson({ sub: 'texts' });
    assert.deepEqual(await w.nextJson(), { sub: 'texts', last: 0 });

    const nextText = async (): Promise<Buffer> => {
      for (;;) {
        const f = await w.nextFrame(5000);
        if (f.opcode === 0x09) {
          w.sendFrame(0x0a, f.payload); // answer heartbeat, keep looking
          continue;
        }
        if (f.opcode === 0x01) return f.payload;
      }
    };

    const datas = [
      '',
      'café 👻',
      'A' + String.fromCharCode(0) + 'B"\\C\nD',
      ' </script>',
      'e'.repeat(16384),
      '👻'.repeat(8000), // 8000 chars, 32000 UTF-8 bytes: the limit is in chars
    ];
    let expectedN = 0;
    for (let i = 0; i < datas.length; i++) {
      const data = datas[i];
      for (const body of [pyDumps({ topic: 'texts', data }), JSON.stringify({ topic: 'texts', data })]) {
        const r = await httpReq(s.port, 'POST', '/publish', body);
        assert.equal(r.status, 200, `refused body len=${body.length} head=${body.slice(0, 40)} -> ${r.text}`);
        const payload = await nextText();
        const n = ++expectedN;
        const want = Buffer.from(JSON.stringify({ topic: 'texts', n, data }), 'utf8');
        assert.ok(
          want.equals(payload),
          `delivery mismatch at n=${n}: got ${payload.length} bytes head=${JSON.stringify(payload.subarray(0, 60).toString('utf8'))} want head=${JSON.stringify(want.subarray(0, 60).toString('utf8'))} | log: ${s.log.slice(-1500)}`
        );
      }
    }
  } finally {
    s.kill();
  }
});

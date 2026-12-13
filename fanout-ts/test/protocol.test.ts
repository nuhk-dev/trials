import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publish, rawHTTP, RawWS, OP } from './helpers.ts';

async function withRaw(port: number, fn: (r: RawWS) => Promise<void>): Promise<void> {
  const r = await RawWS.connect(port);
  try {
    await fn(r);
  } finally {
    r.destroy();
  }
}

test('a broken upgrade handshake is answered with 400', async () => {
  await withServer(async (port) => {
    const noKey = await rawHTTP(
      port,
      'GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n',
    );
    assert.match(noKey.split('\r\n')[0], /400/);
    const badVersion = await rawHTTP(
      port,
      'GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 7\r\n\r\n',
    );
    assert.match(badVersion.split('\r\n')[0], /400/);
    const noUpgrade = await rawHTTP(
      port,
      'GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n',
    );
    assert.match(noUpgrade.split('\r\n')[0], /400/);
  });
});

test('unmasked client frames close with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.text('{"sub":"x"}', { mask: false });
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('reserved bits close with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.text('{"sub":"x"}', { rsv1: true });
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('unknown opcodes close with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.send(0x3, Buffer.from('hi'));
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('control frames over 125 bytes close with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.send(OP.PING, Buffer.alloc(126, 7));
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('fragmented control frames close with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.send(OP.PING, Buffer.from('hi'), { fin: false });
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('broken fragmentation closes with 1002', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.send(OP.CONT, Buffer.from('{"sub":"a"}'));
      assert.equal(await r.expectClose(), 1002);
    });
  });
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.text('{"sub":"a"', { fin: false });
      r.text('}');
      assert.equal(await r.expectClose(), 1002);
    });
  });
});

test('text that is not UTF-8 closes with 1007', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.send(OP.TEXT, Buffer.from([0xff, 0xfe, 0x41, 0x42]));
      assert.equal(await r.expectClose(), 1007);
    });
  });
});

test('a message over 4096 bytes closes with 1009', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.text('a'.repeat(5000));
      assert.equal(await r.expectClose(), 1009);
    });
  });
  // Accumulated across fragments, answered before the whole body is read.
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.text('a'.repeat(3000), { fin: false });
      r.send(OP.CONT, Buffer.from('b'.repeat(2000)));
      assert.equal(await r.expectClose(), 1009);
    });
  });
});

test('pings are answered with the same payload', async () => {
  await withServer(async (port) => {
    await withRaw(port, async (r) => {
      r.ping('probe-payload');
      const f = await r.next(5000);
      // skip the hello text frame if it arrives first
      let frame = f;
      if (frame.opcode === OP.TEXT) frame = await r.next(5000);
      assert.equal(frame.opcode, OP.PONG);
      assert.equal(frame.payload.toString('utf8'), 'probe-payload');
    });
  });
});

test('a close is answered with a close and the connection ends', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    r.close(1000, 'bye');
    assert.equal(await r.expectClose(), 1000);
    await new Promise<void>((res) => {
      const t = setTimeout(() => res(), 2000);
      r.socket.once('end', () => {
        clearTimeout(t);
        res();
      });
      r.socket.once('close', () => {
        clearTimeout(t);
        res();
      });
    });
    r.destroy();
  });
});

test('fragmented messages with control frames between the pieces are accepted', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    const pongs: string[] = [];
    const json: any[] = [];
    const log: string[] = [];
    const collect = async (ms: number): Promise<void> => {
      const end = Date.now() + ms;
      for (;;) {
        const left = end - Date.now();
        if (left <= 0) return;
        let f;
        try {
          f = await r.next(left);
        } catch {
          return;
        }
        log.push(`op=${f.opcode} fin=${f.fin} len=${f.payload.length}`);
        if (f.opcode === OP.PONG) pongs.push(f.payload.toString('utf8'));
        else if (f.opcode === OP.TEXT) json.push(JSON.parse(f.payload.toString('utf8')));
        else if (f.opcode === OP.CLOSE) log.push(`close=${f.payload.length >= 2 ? f.payload.readUInt16BE(0) : 1005}`);
      }
    };
    // Plain fragmentation first: the message must be assembled and answered.
    r.text('{"sub":"fr', { fin: false });
    r.send(OP.CONT, Buffer.from('ag2">}'));
    await collect(3000);
    assert.ok(
      json.some((m) => m.sub === 'frag2' && m.last === 0),
      `plain fragmented sub accepted (frames=${JSON.stringify(log)} json=${JSON.stringify(json)})`,
    );
    // A ping sits between two fragments of one message; the whole message is
    // accepted and the ping is answered.
    r.text('{"sub":"fr', { fin: false });
    r.ping('mid');
    r.send(OP.CONT, Buffer.from('ag">}', 'utf8'));
    await collect(4000);
    assert.ok(pongs.includes('mid'), `ping between fragments was answered (frames=${JSON.stringify(log)})`);
    assert.ok(
      json.some((m) => m.sub === 'frag' && m.last === 0),
      `fragmented sub accepted (frames=${JSON.stringify(log)} json=${JSON.stringify(json)})`,
    );
    await publish(port, 'frag', 'came-through');
    await collect(4000);
    assert.ok(
      json.some((m) => m.topic === 'frag' && m.n === 1 && m.data === 'came-through'),
      `delivered after a fragmented sub (frames=${JSON.stringify(log)} json=${JSON.stringify(json)})`,
    );
    r.destroy();
  });
});

test('the server pings every client at least every 3 seconds', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    const times: number[] = [];
    const start = Date.now();
    while (Date.now() - start < 7000) {
      const f = await r.next(4000);
      if (f.opcode === OP.PING) {
        times.push(Date.now());
        r.pong(f.payload);
      }
    }
    assert.ok(times.length >= 2, `saw ${times.length} pings in 7s`);
    const firstGap = times[0] - start;
    assert.ok(firstGap <= 3500, `first ping after ${firstGap}ms`);
    for (let i = 1; i < times.length; i += 1) {
      const gap = times[i] - times[i - 1];
      assert.ok(gap <= 3500, `ping gap ${gap}ms`);
    }
    r.destroy();
  });
});

test('a client that sends nothing for 10 seconds is closed within 3 more', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello; never answers the pings
    const start = Date.now();
    const code = await r.expectClose(14000);
    const elapsed = Date.now() - start;
    assert.ok(elapsed >= 9500, `closed after ${elapsed}ms, expected >= ~10s`);
    assert.ok(elapsed <= 13500, `closed after ${elapsed}ms, expected <= 13s`);
    assert.ok([1000, 1001, 1008, 1011, 1013].includes(code), `close code ${code}`);
    r.destroy();
  });
});

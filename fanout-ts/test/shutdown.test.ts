import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { startServer, Ws } from './lib.ts';

test('SIGTERM: every websocket closed with 1001, exit 0, within 3 s', async () => {
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    await w.nextJson(); // hello
    const w2 = await Ws.connect(s.port);
    await w2.nextJson();
    const t0 = Date.now();
    const exitP = once(s.child, 'exit') as Promise<[number | null, string | null]>;
    s.child.kill('SIGTERM');
    assert.equal(await w.expectClose(2900), 1001);
    assert.equal(await w2.expectClose(2900), 1001);
    const [code] = await exitP;
    assert.equal(code, 0);
    assert.ok(Date.now() - t0 < 2900, 'must exit within 3 s');
  } finally {
    s.kill();
  }
});

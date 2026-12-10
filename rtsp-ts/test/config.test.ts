import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadCameras } from '../src/config.ts';

function withFile(obj: unknown, fn: (p: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rtsp-cfg-'));
  const p = path.join(dir, 'cameras.json');
  fs.writeFileSync(p, JSON.stringify(obj));
  try {
    fn(p);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('valid cameras', () => {
  withFile(
    [
      { camera: 'cam-1', url: 'rtsp://127.0.0.1:554/live', username: 'u', password: 'p' },
      { camera: 'cam2', url: 'rtsp://10.0.0.2/primary' },
    ],
    (p) => {
      const cams = loadCameras(p);
      assert.equal(cams.length, 2);
      assert.equal(cams[0].username, 'u');
      assert.equal(cams[1].username, '');
      assert.equal(cams[1].password, '');
    },
  );
});

test('rejects bad names, duplicates, non-rtsp', () => {
  withFile([{ camera: 'BAD NAME', url: 'rtsp://h/x' }], (p) => assert.throws(() => loadCameras(p)));
  withFile([{ camera: 'a', url: 'rtsp://h/x' }, { camera: 'a', url: 'rtsp://h/y' }], (p) =>
    assert.throws(() => loadCameras(p), /duplicate/),
  );
  withFile([{ camera: 'a', url: 'http://h/x' }], (p) => assert.throws(() => loadCameras(p)));
  withFile({ not: 'a list' }, (p) => assert.throws(() => loadCameras(p)));
});

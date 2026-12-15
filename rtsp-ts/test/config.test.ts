import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig, parseSink } from '../src/config.ts';

test('parseSink', () => {
  assert.deepEqual(parseSink('127.0.0.1:9000'), { host: '127.0.0.1', port: 9000 });
  assert.deepEqual(parseSink('rec.local:1'), { host: 'rec.local', port: 1 });
  assert.throws(() => parseSink('noport'));
});

test('loadConfig reads the cameras file', () => {
  const file = join(tmpdir(), 'cameras-test.json');
  writeFileSync(
    file,
    JSON.stringify([
      { camera: 'front-door', url: 'rtsp://10.0.0.5:554/live', username: 'u', password: 'p' },
      { camera: 'x-2', url: 'rtsp://host/path', username: '', password: '' },
    ]),
  );
  try {
    const cfg = loadConfig({ CAMERAS: file, SINK: '127.0.0.1:9000' });
    assert.equal(cfg.cameras.length, 2);
    assert.equal(cfg.cameras[0]?.camera, 'front-door');
    assert.equal(cfg.cameras[1]?.username, '');
    assert.deepEqual(cfg.sink, { host: '127.0.0.1', port: 9000 });
  } finally {
    rmSync(file);
  }
});

test('rejects bad names, duplicates and urls', () => {
  const t = (list: unknown) => {
    const file = join(tmpdir(), 'cameras-bad.json');
    writeFileSync(file, JSON.stringify(list));
    try {
      loadConfig({ CAMERAS: file });
    } finally {
      rmSync(file);
    }
  };
  assert.throws(() => t([{ camera: 'Bad_Name', url: 'rtsp://h/p', username: '', password: '' }]));
  assert.throws(() => t([{ camera: 'a', url: 'rtsp://h/p' }, { camera: 'a', url: 'rtsp://q/p' }]));
  assert.throws(() => t([{ camera: 'a', url: 'http://h/p', username: '', password: '' }]));
  assert.throws(() => t([{ camera: 'a'.repeat(41), url: 'rtsp://h/p', username: '', password: '' }]));
});

test('accepts root and deep paths, host-only, IPv6 sink', () => {
  const file = join(tmpdir(), 'cameras-paths.json');
  writeFileSync(
    file,
    JSON.stringify([
      { camera: 'root', url: 'rtsp://127.0.0.1:554/', username: '', password: '' },
      { camera: 'deep', url: 'rtsp://127.0.0.1:554/a/b/c', username: 'u', password: 'p' },
      { camera: 'noport', url: 'rtsp://cam/live', username: '', password: '' },
    ]),
  );
  try {
    const cfg = loadConfig({ CAMERAS: file, SINK: '127.0.0.1:9' });
    assert.equal(cfg.cameras.length, 3);
  } finally {
    rmSync(file);
  }
});

test('missing CAMERAS gives no cameras', () => {
  const cfg = loadConfig({});
  assert.equal(cfg.cameras.length, 0);
  assert.equal(cfg.sink, null);
});

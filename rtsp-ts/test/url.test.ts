import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveControl } from '../src/url.ts';

test('absolute control wins', () => {
  assert.equal(
    resolveControl('rtsp://h:554/base/sdp', 'rtsp://other:554/track'),
    'rtsp://other:554/track',
  );
});

test('star means the base', () => {
  assert.equal(resolveControl('rtsp://h:554/base/sdp', '*'), 'rtsp://h:554/base/sdp');
});

test('relative controls resolve like RFC 3986', () => {
  const base = 'rtsp://example.com/live/stream1.sdp';
  assert.equal(resolveControl(base, 'trackID=1'), 'rtsp://example.com/live/trackID=1');
  assert.equal(resolveControl(base, './trackID=2'), 'rtsp://example.com/live/trackID=2');
  assert.equal(resolveControl(base, '../x'), 'rtsp://example.com/x');
  assert.equal(resolveControl(base, 'sub/t'), 'rtsp://example.com/live/sub/t');
  assert.equal(resolveControl('rtsp://example.com/live/', 'a/b'), 'rtsp://example.com/live/a/b');
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { RtspStreamParser, type RtspMessage } from '../src/rtspFraming.ts';
import { mkRtp, interleaved } from './helpers/rtp.ts';

function collect() {
  const messages: RtspMessage[] = [];
  const frames: { ch: number; payload: Buffer }[] = [];
  let unreadable: string | null = null;
  const p = new RtspStreamParser(
    (m) => messages.push(m),
    (ch, payload) => frames.push({ ch, payload }),
    (why) => {
      unreadable = why;
    },
  );
  return { p, messages, frames, get unreadable() { return unreadable; } };
}

test('parses a response with body', () => {
  const c = collect();
  c.p.feed(Buffer.from('RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Length: 4\r\n\r\nabcd'));
  assert.equal(c.messages.length, 1);
  const m = c.messages[0];
  assert.equal(m?.kind, 'response');
  assert.ok(m?.kind === 'response');
  assert.equal(m.status, 200);
  assert.equal(m.cseq, 3);
  assert.equal(m.body.toString(), 'abcd');
});

test('parses interleaved frames split across chunks', () => {
  const c = collect();
  const rtp = mkRtp(1, 1000, true, Buffer.from([1, 2, 3]));
  const raw = interleaved(5, rtp);
  for (let i = 0; i < raw.length; i++) c.p.feed(raw.subarray(i, i + 1));
  assert.equal(c.frames.length, 1);
  assert.equal(c.frames[0]?.ch, 5);
  assert.deepEqual(c.frames[0]?.payload, rtp);
});

test('parses a camera request', () => {
  const c = collect();
  c.p.feed(Buffer.from('OPTIONS rtsp://cam/ RTSP/1.0\r\nCSeq: 9\r\n\r\n'));
  const m = c.messages[0];
  assert.ok(m?.kind === 'request');
  assert.equal(m.method, 'OPTIONS');
  assert.equal(m.cseq, 9);
});

test('mixed stream: interleaved, response, request', () => {
  const c = collect();
  const rtp = mkRtp(2, 1000, true, Buffer.from([9]));
  const buf = Buffer.concat([
    interleaved(0, rtp),
    Buffer.from('RTSP/1.0 461 OK\r\nCSeq: 4\r\n\r\n'),
    Buffer.from('TEARDOWN rtsp://x RTSP/1.0\r\nCSeq: 5\r\n\r\n'),
  ]);
  c.p.feed(buf);
  assert.equal(c.frames.length, 1);
  assert.equal(c.messages.length, 2);
});

test('unreadable start line', () => {
  const c = collect();
  c.p.feed(Buffer.from('hello\r\n\r\n'));
  assert.notEqual(c.unreadable, null);
});

test('incomplete message stays buffered', () => {
  const c = collect();
  c.p.feed(Buffer.from('RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 5\r\n\r\nab'));
  assert.equal(c.messages.length, 0);
  c.p.feed(Buffer.from('cde'));
  assert.equal(c.messages.length, 1);
});

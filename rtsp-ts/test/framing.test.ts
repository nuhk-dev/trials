import test from 'node:test';
import assert from 'node:assert/strict';
import { StreamParser, UnreadableError, getHeader, type ParseEvent, type RtspMessage } from '../src/framing.ts';

function msg(e: ParseEvent): RtspMessage {
  if (e.kind !== 'rtsp') throw new Error('expected an rtsp message');
  return e.msg;
}

function inter(e: ParseEvent): { channel: number; packet: Buffer } {
  if (e.kind !== 'interleaved') throw new Error('expected an interleaved packet');
  return e;
}

test('response with headers and CSeq', () => {
  const p = new StreamParser();
  const evs = p.feed(
    Buffer.from('RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 12;timeout=60\r\n\r\n', 'latin1'),
  );
  assert.equal(evs.length, 1);
  assert.equal(msg(evs[0]).kind, 'response');
  assert.equal(msg(evs[0]).status, 200);
  assert.equal(msg(evs[0]).cseq, 3);
  assert.equal(getHeader(msg(evs[0]), 'session'), '12;timeout=60');
});

test('request from a camera', () => {
  const p = new StreamParser();
  const evs = p.feed(Buffer.from('GET_PARAMETER rtsp://h/live RTSP/1.0\r\nCSeq: 7\r\n\r\n', 'latin1'));
  assert.equal(msg(evs[0]).kind, 'request');
  assert.equal(msg(evs[0]).method, 'GET_PARAMETER');
  assert.equal(msg(evs[0]).uri, 'rtsp://h/live');
  assert.equal(msg(evs[0]).cseq, 7);
});

test('message split across chunks, including the CRLFs', () => {
  const p = new StreamParser();
  const full = Buffer.from(
    'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm="x"\r\n\r\n',
    'latin1',
  );
  let total = 0;
  for (let i = 0; i < full.length; i++) total += p.feed(full.subarray(i, i + 1)).length;
  assert.equal(total, 1);
});

test('Content-Length body arrives later', () => {
  const p = new StreamParser();
  const head = 'RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: 5\r\n\r\n';
  assert.equal(p.feed(Buffer.from(head, 'latin1')).length, 0);
  const evs = p.feed(Buffer.from('HELLO', 'latin1'));
  assert.equal(evs.length, 1);
  assert.equal(msg(evs[0]).body.toString(), 'HELLO');
});

test('interleaved packet split across chunks, then a text message', () => {
  const p = new StreamParser();
  const pkt = Buffer.from([1, 2, 3, 4, 5]);
  const frame = Buffer.concat([Buffer.from([0x24, 2, 0, 5]), pkt]);
  assert.equal(p.feed(frame.subarray(0, 3)).length, 0);
  const evs = p.feed(frame.subarray(3));
  assert.equal(evs.length, 1);
  assert.equal(inter(evs[0]).channel, 2);
  assert.deepEqual(inter(evs[0]).packet, pkt);
  const mixed = p.feed(
    Buffer.concat([frame, Buffer.from('RTSP/1.0 200 OK\r\nCSeq: 9\r\n\r\n', 'latin1')]),
  );
  assert.equal(mixed.length, 2);
  assert.equal(mixed[0].kind, 'interleaved');
  assert.equal(msg(mixed[1]).cseq, 9);
});

test('unreadable: header stream without terminator', () => {
  const p = new StreamParser();
  assert.throws(() => p.feed(Buffer.alloc(2_000_000, 0x41)), UnreadableError);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { pickStream, resolveUrl } from '../src/sdp.ts';

const SDP = [
  'v=0',
  'o=- 1 1 IN IP4 127.0.0.1',
  's=c',
  'c=IN IP4 0.0.0.0',
  't=0 0',
  'a=control:agg',
  'm=video 0 RTP/AVP 96 97',
  'a=rtpmap:96 H264/90000',
  'a=rtpmap:97 MP4A/90000',
  'a=fmtp:96 packet-mode=1;sprop-parameter-sets=QUJD,RA==',
  'a=control:trackID=1',
  'm=audio 0 RTP/AVP 97',
  'a=rtpmap:97 MP4A/90000',
].join('\r\n') + '\r\n';

test('picks the first H264/90000 video and resolves URLs', () => {
  const s = pickStream(SDP, 'rtsp://cam:554/live');
  assert.ok(s);
  assert.equal(s.pt, 96);
  assert.equal(s.controlUrl, 'rtsp://cam:554/trackID=1');
  assert.equal(s.aggregateUrl, 'rtsp://cam:554/agg');
  assert.deepEqual(s.spropSps, Buffer.from([0x41, 0x42, 0x43]));
  assert.deepEqual(s.spropPps, Buffer.from([0x44])); // 'RA==' is base64 of 0x44
});

test('Content-Base wins as the base', () => {
  const s = pickStream(SDP, 'rtsp://cam:554/live', 'rtsp://cam:554/base/');
  assert.ok(s);
  assert.equal(s.controlUrl, 'rtsp://cam:554/base/trackID=1');
  assert.equal(s.aggregateUrl, 'rtsp://cam:554/base/agg');
});

test('"*" control means the base', () => {
  const sdp = SDP.replace('a=control:trackID=1', 'a=control:*').replace('a=control:agg', 'a=control:*');
  const s = pickStream(sdp, 'rtsp://cam:554/live', 'rtsp://cam:554/base/');
  assert.ok(s);
  assert.equal(s.controlUrl, 'rtsp://cam:554/base/');
  assert.equal(s.aggregateUrl, 'rtsp://cam:554/base/');
});

test('absolute control URLs are used as-is', () => {
  const sdp = SDP.replace('a=control:trackID=1', 'a=control:rtsp://other:554/t1');
  const s = pickStream(sdp, 'rtsp://cam:554/live');
  assert.ok(s);
  assert.equal(s.controlUrl, 'rtsp://other:554/t1');
});

test('no session control: aggregate is the described URL', () => {
  const sdp = SDP.replace('a=control:agg', 'a=toolong:1');
  const s = pickStream(sdp, 'rtsp://cam:554/live');
  assert.ok(s);
  assert.equal(s.aggregateUrl, 'rtsp://cam:554/live');
});

test('RFC 3986 relative resolution', () => {
  assert.equal(resolveUrl('rtsp://h:554/a/b', 'c'), 'rtsp://h:554/a/c');
  assert.equal(resolveUrl('rtsp://h:554/a/b', '/c'), 'rtsp://h:554/c');
  assert.equal(resolveUrl('rtsp://h:554/a/b', '../c'), 'rtsp://h:554/c');
});

test('no H264/90000 video: null', () => {
  const sdp = ['v=0', 'm=audio 0 RTP/AVP 0', 'a=rtpmap:0 PCMU/8000'].join('\r\n');
  assert.equal(pickStream(sdp, 'rtsp://cam/x'), null);
});

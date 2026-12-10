import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSdp } from '../src/sdp.ts';
import { makeSps, makePps } from './helpers.ts';

const sps = makeSps({ profile: 100, high: true, scalingLists: true, widthInMbs: 20, heightInMapUnits: 15 });
const pps = makePps();

const SDP = [
  'v=0',
  'o=- 0 0 IN IP4 127.0.0.1',
  's=c',
  't=0 0',
  'a=control:.',
  'm=audio 0 RTP/AVP 0',
  'a=rtpmap:0 PCMU/8000',
  'a=control:audio',
  'm=video 0 RTP/AVP 96',
  'a=rtpmap:96 H264/90000',
  `a=fmtp:96 packetization-mode=1;sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`,
  'a=control:video',
  'm=video 0 RTP/AVP 97',
  'a=rtpmap:97 H264/90000',
  'a=control:second',
].join('\r\n');

test('first video media with H264/90000', () => {
  const r = parseSdp(SDP);
  assert.ok(r);
  assert.equal(r.pt, 96);
  assert.equal(r.mediaControl, 'video');
  assert.equal(r.sessionControl, '.');
  assert.equal(r.sprop.length, 2);
  assert.deepEqual(r.sprop[0], sps);
  assert.deepEqual(r.sprop[1], pps);
});

test('skips media without a matching rtpmap', () => {
  const sdp = [
    'm=video 0 RTP/AVP 96',
    'a=rtpmap:96 MP4V-ES/90000',
    'a=control:skip',
    'm=video 0 RTP/AVP 98',
    'a=rtpmap:98 H264/90000',
    'a=control:take',
  ].join('\r\n');
  const r = parseSdp(sdp);
  assert.ok(r);
  assert.equal(r.pt, 98);
  assert.equal(r.mediaControl, 'take');
  assert.equal(r.sessionControl, null);
});

test('no h264 media', () => {
  assert.equal(parseSdp('m=video 0 RTP/AVP 96\r\na=rtpmap:96 raw/90000\r\n'), null);
});

test('rtpmap pt must be in the media format list', () => {
  const sdp = ['m=video 0 RTP/AVP 96', 'a=rtpmap:97 H264/90000', 'a=control:v'].join('\r\n');
  assert.equal(parseSdp(sdp), null);
});

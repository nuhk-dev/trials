import test from 'node:test';
import sdpTransform from 'sdp-transform';
import { pickStream } from '../src/sdp.ts';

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

test('diag: parse shapes', () => {
  const p1 = sdpTransform.parse(SDP) as unknown as Record<string, unknown>;
  process.stdout.write('DIAG base: ' + JSON.stringify(p1) + '\n');
  const abs = SDP.replace('a=control:trackID=1', 'a=control:rtsp://other:554/t1');
  const p2 = sdpTransform.parse(abs) as unknown as Record<string, unknown>;
  process.stdout.write('DIAG abs: ' + JSON.stringify(p2) + '\n');
  process.stdout.write('DIAG pickStream(abs) = ' + JSON.stringify(pickStream(abs, 'rtsp://cam:554/live')) + '\n');
  const noagg = SDP.replace('a=control:agg', 'a=toolong:1');
  const p3 = sdpTransform.parse(noagg) as unknown as Record<string, unknown>;
  process.stdout.write('DIAG noagg: ' + JSON.stringify(p3) + '\n');
  process.stdout.write('DIAG pickStream(noagg) = ' + JSON.stringify(pickStream(noagg, 'rtsp://cam:554/live')) + '\n');
});

// Temporary probe: prints ground truth from the sandbox to fix the real code.
import test from 'node:test';
import sdpTransform from 'sdp-transform';
import { createHash } from 'node:crypto';
import { md5Hex } from '../src/md5.ts';

test('probe sdp-transform shape', () => {
  const sdp = [
    'v=0',
    'o=- 1 1 IN IP4 127.0.0.1',
    's=c',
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
  const parsed = sdpTransform.parse(sdp);
  console.log('PROBE sdp-version', (sdpTransform as { version?: string }).version);
  console.log('PROBE sdp-parsed', JSON.stringify(parsed));
});

test('probe md5 mismatch lengths', () => {
  const bad: number[] = [];
  for (let len = 0; len <= 200; len++) {
    const s = 'a'.repeat(len);
    if (md5Hex(s) !== createHash('md5').update(s, 'utf8').digest('hex')) bad.push(len);
  }
  console.log('PROBE md5-bad-lengths', JSON.stringify(bad));
});

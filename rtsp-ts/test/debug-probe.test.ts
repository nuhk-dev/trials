// Temporary probe: prints ground truth from the sandbox to fix the real code.
import test from 'node:test';
import net from 'node:net';
import sdpTransform from 'sdp-transform';
import { createHash } from 'node:crypto';
import { md5Hex } from '../src/md5.ts';
import { RecorderSink } from '../src/sink.ts';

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

test('probe sink buffering against a paused recorder', async () => {
  const server = net.createServer((s) => {
    s.pause();
  });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as { port: number }).port;
  const sink = new RecorderSink('c', { host: '127.0.0.1', port });
  sink.setEpoch(1);
  sink.setDims(16, 16);
  sink.setConfig(Buffer.from([1]), Buffer.from([2]));
  const big = Buffer.alloc(4 * 1024 * 1024, 7);
  const seq: number[] = [];
  for (let i = 0; i < 10; i++) {
    const r = sink.sendFrame(i === 0, i * 3600, [big]);
    seq.push(sink.waitingBytes());
    if (!r) break;
  }
  console.log('PROBE sink-waiting', JSON.stringify(seq));
  sink.close();
  server.close();
});

test('probe md5 on varied inputs', () => {
  const cases = [
    '12345678901234567890123456789012345678901234567890123456789012345678901234567890',
    '1234567890123456789012345678901234567890123456789012345678901234567890123456789',
    '1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890',
    'abcdefghij'.repeat(13),
    'x'.repeat(64) + 'y'.repeat(16),
    'Mufasa:testrealm@host.com:Circle of Life',
  ];
  for (const s of cases) {
    const n = createHash('md5').update(s, 'utf8').digest('hex');
    const j = md5Hex(s);
    console.log(`PROBE md5 len=${s.length} eq=${n === j} node=${n} js=${j}`);
  }
});

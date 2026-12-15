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
  const seq: string[] = [];
  for (let i = 0; i < 10; i++) {
    const r = sink.sendFrame(i === 0, i * 3600, [big]);
    seq.push(`i=${i} r=${r} ${JSON.stringify(sink.state())}`);
    if (!r) break;
  }
  console.log('PROBE sink-waiting', JSON.stringify(seq));
  sink.close();
  server.close();
});

function md5BigInt(s: string): string {
  const M32 = 0xffffffffn;
  const sh = [7n, 12n, 17n, 22n, 5n, 9n, 14n, 20n, 4n, 11n, 16n, 23n, 6n, 10n, 15n, 21n];
  const rot = (x: bigint, n: bigint): bigint => ((x << n) | (x >> (32n - n))) & M32;
  const k: bigint[] = [];
  for (let i = 0; i < 64; i++) k.push(BigInt(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296)));
  const msg = Buffer.from(s, 'utf8');
  const total = (((msg.length + 8) >> 6) + 1) << 6;
  const buf = Buffer.alloc(total, 0);
  msg.copy(buf, 0);
  buf[msg.length] = 0x80;
  buf.writeBigUInt64LE(BigInt(msg.length) * 8n, total - 8);
  let a = 0x67452301n;
  let b = 0xefcdab89n;
  let c = 0x98badcfen;
  let d = 0x10325476n;
  const stateAfterBlocks: string[] = [];
  for (let off = 0; off < total; off += 64) {
    const m: bigint[] = [];
    for (let i = 0; i < 16; i++) m.push(BigInt(buf.readUInt32LE(off + i * 4)));
    let A = a;
    let B = b;
    let C = c;
    let D = d;
    for (let i = 0; i < 64; i++) {
      let F = 0n;
      let g = 0;
      let r = 0;
      if (i < 16) {
        F = (B & C) | (~B & M32 & D);
        g = i;
        r = 0;
      } else if (i < 32) {
        F = (D & B) | (~D & M32 & C);
        g = (5 * i + 1) % 16;
        r = 1;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
        r = 2;
      } else {
        F = C ^ (B | (~D & M32));
        g = (7 * i) % 16;
        r = 3;
      }
      F = (F + A + k[i] + m[g]) & M32;
      A = D;
      D = C;
      C = B;
      B = (B + rot(F, sh[r])) & M32;
    }
    a = (a + A) & M32;
    b = (b + B) & M32;
    c = (c + C) & M32;
    d = (d + D) & M32;
    stateAfterBlocks.push(`${a.toString(16)} ${b.toString(16)} ${c.toString(16)} ${d.toString(16)}`);
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE(Number(a & 0xffffffffn), 0);
  out.writeUInt32LE(Number(b), 4);
  out.writeUInt32LE(Number(c), 8);
  out.writeUInt32LE(Number(d), 12);
  console.log('PROBE md5-bigint-states', JSON.stringify(stateAfterBlocks));
  return out.toString('hex');
}

test('probe md5 bigint ground truth', () => {
  const digits80 = '12345678901234567890123456789012345678901234567890123456789012345678901234567890';
  console.log('PROBE bigint-empty', md5BigInt(''));
  console.log('PROBE bigint-abc', md5BigInt('abc'));
  console.log('PROBE bigint-digits80 len', digits80.length, md5BigInt(digits80));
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

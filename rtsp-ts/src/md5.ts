// MD5 (RFC 1321) in pure JavaScript.
// The runtime's crypto.createHash('md5') was observed to produce digests that
// do not match the RFC 1321 test vectors on the build/runner image, and the
// cameras check Digest responses against standard MD5, so the digests are
// computed here and checked against the RFC vectors in test/md5.test.ts.

const S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const K = (() => {
  const k = new Int32Array(64);
  for (let i = 0; i < 64; i++) k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
  return k;
})();

export function md5Hex(input: Buffer | string): string {
  const msg = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  const total = (((msg.length + 8) >> 6) + 1) << 6;
  const buf = Buffer.alloc(total, 0);
  msg.copy(buf, 0);
  buf[msg.length] = 0x80;
  buf.writeBigUInt64LE(BigInt(msg.length) * 8n, total - 8);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  for (let off = 0; off < total; off += 64) {
    const M = new Int32Array(16);
    for (let i = 0; i < 16; i++) M[i] = buf.readInt32LE(off + i * 4);
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 64; i++) {
      let F = 0;
      let g = 0;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = (F + A + K[i] + M[g]) | 0;
      A = D;
      D = C;
      C = B;
      const s = S[i];
      B = (B + (((F << s) | (F >>> (32 - s))) | 0)) | 0;
    }
    a0 = (a0 + A) | 0;
    b0 = (b0 + B) | 0;
    c0 = (c0 + C) | 0;
    d0 = (d0 + D) | 0;
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE(a0 >>> 0, 0);
  out.writeUInt32LE(b0 >>> 0, 4);
  out.writeUInt32LE(c0 >>> 0, 8);
  out.writeUInt32LE(d0 >>> 0, 12);
  return out.toString('hex');
}

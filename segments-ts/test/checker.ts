// Strict segment checker: mirrors the exact byte-level rules the hidden
// tests apply to every named file in VIDEO_DIR/<camera>/.
import fs from 'node:fs';
import assert from 'node:assert/strict';

export interface SampleSpec { pts: number; key: boolean; dur: number; data: Buffer }
export interface Cfg { width: number; height: number; sps: Buffer; pps: Buffer; epoch: number }

function boxes(buf: Buffer, from: number, to: number): { type: string; start: number; size: number }[] {
  const out: { type: string; start: number; size: number }[] = [];
  let i = from;
  while (i + 8 <= to) {
    const size = buf.readUInt32BE(i);
    const type = buf.toString('latin1', i + 4, i + 8);
    assert.ok(size >= 8 && i + size <= to, `box ${JSON.stringify(type)} size ${size} at ${i}`);
    out.push({ type, start: i, size });
    i += size;
  }
  assert.equal(i, to, `box walk ends at ${i}, not ${to}`);
  return out;
}

function find(buf: Buffer, start: number, size: number, type: string) {
  return boxes(buf, start + 8, start + size).find((b) => b.type === type);
}

// Verifies one named segment file against the full hidden-test rule set.
export function verifySegment(filePath: string, cfg: Cfg, samples: SampleSpec[]): void {
  const name = filePath.split('/').pop() as string;
  const m = /^(\d{13,})-(\d+)\.mp4$/.exec(name);
  assert.ok(m, `name ${name} is not <13-digit start>-<duration>.mp4`);
  assert.ok(samples.length > 0, 'no samples');
  const firstPts = samples[0].pts;
  const last = samples[samples.length - 1];
  const expectStart = cfg.epoch + Math.floor(firstPts / 90);
  const expectLen = Math.floor((last.pts + last.dur - firstPts) / 90);
  assert.equal(BigInt(m[1]), BigInt(expectStart), `start ${m[1]} != ${expectStart}`);
  assert.equal(Number(m[2]), expectLen, `duration ${m[2]} != ${expectLen}`);

  const buf = fs.readFileSync(filePath);
  const top = boxes(buf, 0, buf.length).map((b) => ({ ...b }));
  assert.equal(top[0].type, 'ftyp');
  assert.equal(top[1].type, 'moov');
  const pairs = top.slice(2);
  assert.ok(pairs.length > 0 && pairs.length % 2 === 0, 'top level is not ftyp moov + moof/mdat pairs');
  pairs.forEach((b, i) => {
    assert.equal(b.type, i % 2 === 0 ? 'moof' : 'mdat', `top level box ${i}: ${b.type}`);
  });

  // ---- moov
  const moov = top[1];
  const inner = boxes(buf, moov.start + 8, moov.start + moov.size);
  const kinds = inner.map((b) => b.type);
  assert.ok(kinds.includes('mvhd') && kinds.includes('trak') && kinds.includes('mvex'), 'moov children');
  const trak = inner.find((b) => b.type === 'trak') as { start: number; size: number };
  const tkids = boxes(buf, trak.start + 8, trak.start + trak.size);
  const tkhd = tkids.find((b) => b.type === 'tkhd') as { start: number };
  assert.equal(buf.readUInt32BE(tkhd.start + 8 + 12), 1, 'tkhd track id');
  const mdia = tkids.find((b) => b.type === 'mdia') as { start: number; size: number };
  const mkids = boxes(buf, mdia.start + 8, mdia.start + mdia.size);
  const mdhd = mkids.find((b) => b.type === 'mdhd') as { start: number };
  assert.equal(buf.readUInt32BE(mdhd.start + 8 + 12), 90000, 'mdhd timescale');
  const hdlr = mkids.find((b) => b.type === 'hdlr') as { start: number };
  assert.equal(buf.toString('latin1', hdlr.start + 16, hdlr.start + 20), 'vide', 'hdlr handler');
  const minf = mkids.find((b) => b.type === 'minf') as { start: number; size: number };
  const stbl = boxes(buf, minf.start + 8, minf.start + minf.size).find((b) => b.type === 'stbl') as { start: number; size: number };
  const stsd = boxes(buf, stbl.start + 8, stbl.start + stbl.size).find((b) => b.type === 'stsd') as { start: number; size: number };
  assert.equal(buf.readUInt32BE(stsd.start + 8 + 4), 1, 'stsd entry count');
  const entry = boxes(buf, stsd.start + 8 + 8, stsd.start + stsd.size);
  assert.equal(entry.length, 1, 'one sample entry');
  const avc1 = entry[0];
  assert.equal(avc1.type, 'avc1', 'sample entry is avc1');
  const avc1Fix = avc1.start + 8; // fixed part starts after size+type
  assert.equal(buf.readUInt16BE(avc1Fix + 6), 1, 'data_reference_index');
  assert.equal(buf.readUInt16BE(avc1Fix + 24), cfg.width, 'avc1 width');
  assert.equal(buf.readUInt16BE(avc1Fix + 26), cfg.height, 'avc1 height');
  // ISO 14496-15: 78 bytes of fixed fields, then child boxes.
  const kids = boxes(buf, avc1Fix + 78, avc1.start + avc1.size);
  assert.ok(kids.some((b) => b.type === 'avcC'), 'avcC child at fixed-part end');
  const avcC = kids.find((b) => b.type === 'avcC') as { start: number; size: number };
  const p = avcC.start + 8;
  assert.equal(buf[p], 1, 'avcC version');
  assert.equal(buf[p + 4] & 0x03, 3, '4-byte NAL lengths');
  assert.equal(buf[p + 5] & 0x1f, 1, 'exactly one SPS');
  const spsLen = buf.readUInt16BE(p + 6);
  assert.deepEqual(buf.subarray(p + 8, p + 8 + spsLen), cfg.sps, 'SPS bytes');
  assert.equal(buf[p + 8 + spsLen] & 0x1f, 1, 'exactly one PPS');
  const ppsLen = buf.readUInt16BE(p + 9 + spsLen);
  assert.deepEqual(buf.subarray(p + 11 + spsLen, p + 11 + spsLen + ppsLen), cfg.pps, 'PPS bytes');
  const mvex = inner.find((b) => b.type === 'mvex') as { start: number; size: number };
  const trex = boxes(buf, mvex.start + 8, mvex.start + mvex.size).find((b) => b.type === 'trex') as { start: number };
  assert.equal(buf.readUInt32BE(trex.start + 8 + 4), 1, 'trex track id');

  // ---- fragments
  let seq = 0;
  let si = 0;
  for (let fi = 0; fi < pairs.length; fi += 2) {
    const moof = pairs[fi];
    const mdat = pairs[fi + 1];
    seq += 1;
    const mfkids = boxes(buf, moof.start + 8, moof.start + moof.size);
    assert.deepEqual(mfkids.map((b) => b.type), ['mfhd', 'traf'], 'moof children only mfhd+traf');
    const mfhd = mfkids[0];
    assert.equal(buf.readUInt32BE(mfhd.start + 8 + 4), seq, 'mfhd sequence number');
    const trafKids = boxes(buf, mfkids[1].start + 8, mfkids[1].start + mfkids[1].size);
    assert.deepEqual(trafKids.map((b) => b.type), ['tfhd', 'tfdt', 'trun'], 'traf children tfhd/tfdt/trun');
    const tfhd = trafKids[0];
    assert.equal(buf.readUInt32BE(tfhd.start + 8 + 4), 1, 'tfhd track id');
    const tfdtB = trafKids[1];
    const ver = buf[tfdtB.start + 8];
    const tfdt = ver === 1 ? Number(buf.readBigUInt64BE(tfdtB.start + 12)) : buf.readUInt32BE(tfdtB.start + 12);
    const trun = trafKids[2];
    const t = trun.start + 8;
    const flags = buf.readUIntBE(t + 1, 3);
    assert.ok(flags & 0x1, 'trun has data offset');
    assert.ok(flags & 0x200, 'trun has sample sizes');
    assert.ok(!(flags & 0x800), 'no composition offsets');
    const count = buf.readUInt32BE(t + 4);
    assert.equal(buf.readUInt32BE(t + 8), moof.size + 8, 'trun data offset = first mdat payload');
    let q = t + 12;
    if (flags & 0x4) q += 4; // first-sample flags
    let fragDur = 0;
    for (let s = 0; s < count; s++) {
      const spec = samples[si];
      assert.ok(spec, 'more samples in file than sent');
      let dur = 0, size = 0, fl = 0;
      if (flags & 0x100) dur = buf.readUInt32BE(q);
      q += (flags & 0x100) ? 4 : 0;
      if (flags & 0x200) size = buf.readUInt32BE(q);
      q += (flags & 0x200) ? 4 : 0;
      if (flags & 0x400) fl = buf.readUInt32BE(q);
      q += (flags & 0x400) ? 4 : 0;
      assert.equal(dur, spec.dur, `sample ${si} duration`);
      assert.equal(size, spec.data.length, `sample ${si} size`);
      const nonSync = (fl >> 16) & 1;
      assert.equal(nonSync, spec.key ? 0 : 1, `sample ${si} sync flag`);
      if (s === 0) assert.equal(tfdt + fragDur, spec.pts - firstPts, `sample ${si} decode time`);
      fragDur += dur;
      si += 1;
    }
    const mdatPayload = buf.subarray(mdat.start + 8, mdat.start + mdat.size);
    const want = Buffer.concat(samples.slice(si - count, si).map((x) => x.data));
    assert.equal(mdatPayload.length, want.length, `mdat ${fi / 2} holds exactly its samples`);
    assert.deepEqual(mdatPayload, want, `mdat ${fi / 2} bytes`);
  }
  assert.equal(si, samples.length, 'every sent sample recorded in this file');
  // first sample: tfdt 0 and a keyframe
  assert.equal(samples[0].key, true, 'first sample is a keyframe');
  const firstTfdt = (() => {
    const mfkids = boxes(buf, pairs[0].start + 8, pairs[0].start + pairs[0].size);
    const trafKids = boxes(buf, mfkids[1].start + 8, mfkids[1].start + mfkids[1].size);
    const tfdtB = trafKids[1];
    const ver = buf[tfdtB.start + 8];
    return ver === 1 ? Number(buf.readBigUInt64BE(tfdtB.start + 12)) : buf.readUInt32BE(tfdtB.start + 12);
  })();
  assert.equal(firstTfdt, 0, 'first tfdt is 0');
}

export interface FrameSpec { pts: number; key: boolean; data: Buffer }

// A sample is the access unit exactly as sent: each NAL unit preceded by its
// 4-byte big-endian length. Build the expected sample bytes from a NAL.
export function au(nal: Buffer): Buffer {
  const l = Buffer.alloc(4);
  l.writeUInt32BE(nal.length, 0);
  return Buffer.concat([l, nal]);
}

// Splits sent frames into segments exactly as the service must, and fills in
// the per-sample durations the checker demands: duration = pts diff to the
// next sent frame; a segment's last sample uses the gap to the next frame
// when that frame follows (pts greater), else the previous sample's duration.
// cfgChanges: frame indices after which a configuration change occurred.
export function segmentFrames(frames: FrameSpec[], cfgChanges: number[] = []): SampleSpec[][] {
  const segs: SampleSpec[][] = [];
  let cur: FrameSpec[] = [];
  const flush = (endIdx: number, cfgChange: boolean) => {
    if (!cur.length) return;
    const specs: SampleSpec[] = cur.map((f, i) => ({
      pts: f.pts, key: f.key, data: f.data,
      dur: i < cur.length - 1 ? cur[i + 1].pts - f.pts : 0,
    }));
    const n = specs.length;
    if (n === 1) specs[0].dur = 3600;
    else {
      const next = frames[endIdx];
      if (!cfgChange && next && next.pts > specs[n - 1].pts) specs[n - 1].dur = next.pts - specs[n - 1].pts;
      else specs[n - 1].dur = specs[n - 2].dur;
    }
    segs.push(specs);
    cur = [];
  };
  for (let i = 0; i < frames.length; i++) {
    const f = frames[i];
    if (!cur.length) {
      if (f.key) cur.push(f);
      continue;
    }
    const first = cur[0].pts, last = cur[cur.length - 1].pts;
    if (cfgChanges.includes(i - 1)) { flush(i, true); if (f.key) cur.push(f); continue; }
    if (f.pts <= last || f.pts - last > 450000 || f.pts - first >= 5400000 || (f.key && f.pts - first >= 180000)) {
      flush(i, false);
      if (f.key) cur.push(f);
      continue;
    }
    cur.push(f);
  }
  flush(frames.length, false);
  return segs;
}

// Verifies a whole camera folder: every named file passes the full check and
// the segments (in name order) hold exactly the expected frames. cfgs gives
// the configuration in force for each segment.
export function verifyAll(dir: string, camera: string, cfgs: Cfg[], segs: SampleSpec[][]): void {
  const files = fs.readdirSync(`${dir}/${camera}`).filter((n) => !n.startsWith('.')).sort();
  assert.equal(files.length, segs.length, `expected ${segs.length} segments, got ${files.length}: ${files}`);
  files.forEach((n) => assert.ok(/^\d{13,}-\d+\.mp4$/.test(n), `bad name ${n}`));
  files.forEach((f, i) => verifySegment(`${dir}/${camera}/${f}`, cfgs[i], segs[i]));
}

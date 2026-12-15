// Strict fragmented-MP4 checker, mirroring what ordinary clients and standard
// parsers enforce: ISO/IEC 14496-12 box layout, the VisualSampleEntry fixed
// part of exactly 78 bytes, per-fragment structure, mdat/sample agreement.

import fs from 'node:fs';

interface BoxRef { type: string; start: number; size: number }

function boxes(buf: Buffer, start: number, end: number): BoxRef[] {
  const out: BoxRef[] = [];
  let i = start;
  while (i + 8 <= end) {
    const size = buf.readUInt32BE(i);
    const type = buf.toString('latin1', i + 4, i + 8);
    if (size < 8) throw new Error(`box ${JSON.stringify(type)} at ${i}: size ${size}`);
    if (i + size > end) throw new Error(`box ${JSON.stringify(type)} at ${i}: size ${size} overruns end ${end}`);
    out.push({ type, start: i, size });
    i += size;
  }
  if (i !== end) throw new Error(`trailing ${end - i} bytes at ${i}`);
  return out;
}

function only(buf: Buffer, parent: BoxRef, types: string[]): BoxRef[] {
  const kids = boxes(buf, parent.start + 8, parent.start + parent.size);
  const got = kids.map((k) => k.type);
  if (got.length !== types.length || got.some((t, i) => t !== types[i])) {
    throw new Error(`children of ${JSON.stringify(parent.type)}: got ${JSON.stringify(got)}, want ${JSON.stringify(types)}`);
  }
  return kids;
}

function one(buf: Buffer, parent: BoxRef, type: string): BoxRef {
  const kids = boxes(buf, parent.start + 8, parent.start + parent.size);
  const b = kids.find((k) => k.type === type);
  if (!b) throw new Error(`no ${type} inside ${JSON.stringify(parent.type)}`);
  return b;
}

export interface Sample { tfdt: number; dur: number; size: number; flags: number; data: Buffer }
export interface Checked { samples: Sample[]; buf: Buffer }

// keyframes are sync samples: sample_is_non_sync_sample (bit 16) clear
export function isKey(flags: number): boolean { return (flags & 0x00010000) === 0; }

export function checkSegment(buf: Buffer, width: number, height: number, sps: Buffer, pps: Buffer): Checked {
  const top = boxes(buf, 0, buf.length);
  if (top.length < 2 || top[0].type !== 'ftyp' || top[1].type !== 'moov') {
    throw new Error(`top level starts ${JSON.stringify(top.slice(0, 2).map((b) => b.type))}`);
  }
  const rest = top.slice(2).map((b) => b.type);
  if (rest.length % 2 !== 0) throw new Error('unpaired fragment box');
  for (let i = 0; i < rest.length; i += 2) {
    if (rest[i] !== 'moof' || rest[i + 1] !== 'mdat') throw new Error(`top level after moov: ${JSON.stringify(rest)}`);
  }

  // ---- moov: one video track, id 1, 90000, vide, avc1 of the hello size, avcC
  const moov = top[1];
  const trak = one(buf, moov, 'trak');
  const tkhd = one(buf, trak, 'tkhd');
  if (buf.readUInt32BE(tkhd.start + 8 + 4 + 4 + 4) !== 1) throw new Error('tkhd track id');
  const mdia = one(buf, trak, 'mdia');
  const mdhd = one(buf, mdia, 'mdhd');
  if (buf.readUInt32BE(mdhd.start + 8 + 4 + 4 + 4) !== 90000) throw new Error('mdhd timescale');
  const hdlr = one(buf, mdia, 'hdlr');
  // hdlr: fullbox(8) + predefined(4) + handler_type(4) at box+16
  if (buf.toString('latin1', hdlr.start + 16, hdlr.start + 20) !== 'vide') throw new Error('hdlr handler');
  const minf = one(buf, mdia, 'minf');
  const stbl = one(buf, minf, 'stbl');
  const stsd = one(buf, stbl, 'stsd');
  const entryStart = stsd.start + 8 + 4 + 4;
  const entrySize = buf.readUInt32BE(entryStart);
  if (buf.toString('latin1', entryStart + 4, entryStart + 8) !== 'avc1') throw new Error('sample entry format');
  if (entryStart + entrySize !== stsd.start + stsd.size) throw new Error('sample entry size');
  // VisualSampleEntry: exactly 78 fixed bytes, then child boxes
  if (buf.readUInt16BE(entryStart + 8 + 24) !== width) throw new Error(`avc1 width ${buf.readUInt16BE(entryStart + 8 + 24)} want ${width}`);
  if (buf.readUInt16BE(entryStart + 8 + 26) !== height) throw new Error(`avc1 height ${buf.readUInt16BE(entryStart + 8 + 26)} want ${height}`);
  const avc1Kids = boxes(buf, entryStart + 8 + 78, entryStart + entrySize);
  const avcC = avc1Kids.find((k) => k.type === 'avcC');
  if (!avcC) throw new Error('no avcC at avc1+78');
  const a = avcC.start + 8;
  if (buf[a] !== 1) throw new Error('avcC version');
  if ((buf[a + 4] & 0x03) !== 3) throw new Error('avcC nal length size');
  if ((buf[a + 5] & 0x1f) !== 1) throw new Error('avcC sps count');
  let p = a + 6;
  const spsLen = buf.readUInt16BE(p); p += 2;
  const gotSps = buf.subarray(p, p + spsLen); p += spsLen;
  if (buf[p++] !== 1) throw new Error('avcC pps count');
  const ppsLen = buf.readUInt16BE(p); p += 2;
  const gotPps = buf.subarray(p, p + ppsLen); p += ppsLen;
  if (!gotSps.equals(sps)) throw new Error('avcC SPS mismatch');
  if (!gotPps.equals(pps)) throw new Error('avcC PPS mismatch');
  if (p !== avcC.start + avcC.size) throw new Error('avcC trailing bytes');
  const mvex = one(buf, moov, 'mvex');
  const trex = one(buf, mvex, 'trex');
  if (buf.readUInt32BE(trex.start + 8 + 4) !== 1) throw new Error('trex track id');

  // ---- fragments: moof = mfhd + traf(tfhd, tfdt, trun); mdat = the samples
  const samples: Sample[] = [];
  let seq = 0;
  for (let i = 2; i < top.length; i += 2) {
    const moof = top[i];
    const mdat = top[i + 1];
    seq += 1;
    const kids2 = only(buf, moof, ['mfhd', 'traf']);
    if (buf.readUInt32BE(kids2[0].start + 8 + 4) !== seq) throw new Error(`mfhd sequence ${buf.readUInt32BE(kids2[0].start + 8 + 4)} want ${seq}`);
    const traf = kids2[1];
    const kids3 = only(buf, traf, ['tfhd', 'tfdt', 'trun']);
    let tfdt = -1;
    for (const k of kids3) {
      if (k.type === 'tfhd' && buf.readUInt32BE(k.start + 8 + 4) !== 1) throw new Error('tfhd track id');
      if (k.type === 'tfdt') {
        tfdt = buf[k.start + 8] === 1 ? Number(buf.readBigUInt64BE(k.start + 12)) : buf.readUInt32BE(k.start + 12);
      }
    }
    if (tfdt < 0) throw new Error('no tfdt');
    if (seq === 1 && tfdt !== 0) throw new Error(`first tfdt ${tfdt}`);
    const c = kids3[2].start + 8;
    const flags = buf.readUIntBE(c + 1, 3);
    if (flags & 0x800) throw new Error('composition offsets in trun');
    if (!(flags & 0x1)) throw new Error('no data offset in trun');
    const count = buf.readUInt32BE(c + 4);
    let q = c + 12; // version/flags(4) count(4) data-offset(4)
    if (flags & 0x4) q += 4; // first-sample flags
    const rows: { dur: number; size: number; flags: number }[] = [];
    for (let s = 0; s < count; s++) {
      let dur = 0, size = 0, fl = 0;
      if (flags & 0x100) { dur = buf.readUInt32BE(q); q += 4; }
      if (flags & 0x200) { size = buf.readUInt32BE(q); q += 4; }
      if (flags & 0x400) { fl = buf.readUInt32BE(q); q += 4; }
      rows.push({ dur, size, flags: fl });
    }
    if (q !== kids3[2].start + kids3[2].size) throw new Error('trun not consumed');
    const total = rows.reduce((s, r) => s + r.size, 0);
    if (mdat.size - 8 !== total) throw new Error(`mdat ${mdat.size - 8} vs samples ${total}`);
    for (const r of rows) {
      const nonSync = (r.flags & 0x00010000) !== 0;
      const depends = (r.flags & 0x03000000) >> 24;
      if (!nonSync && depends !== 2) throw new Error(`sync sample flags 0x${r.flags.toString(16)}`);
      if (nonSync && depends !== 1) throw new Error(`non-sync sample flags 0x${r.flags.toString(16)}`);
    }
    let d = mdat.start + 8;
    for (const r of rows) {
      samples.push({ tfdt, dur: r.dur, size: r.size, flags: r.flags, data: buf.subarray(d, d + r.size) });
      d += r.size;
    }
  }
  return { samples, buf };
}

export function checkFile(file: string, width: number, height: number, sps: Buffer, pps: Buffer): Checked {
  return checkSegment(fs.readFileSync(file), width, height, sps, pps);
}

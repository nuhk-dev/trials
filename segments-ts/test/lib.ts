import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import type { ChildProcess } from 'node:child_process';

const APP = fileURLToPath(new URL('../app.ts', import.meta.url));

export function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'segt-'));
}

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

export async function waitListen(port: number, timeoutMs = 9000): Promise<void> {
  const t0 = Date.now();
  for (;;) {
    const ok = await new Promise<boolean>((res) => {
      const s = net.connect(port, '127.0.0.1');
      s.once('connect', () => { s.destroy(); res(true); });
      s.once('error', () => res(false));
    });
    if (ok) return;
    if (Date.now() - t0 > timeoutMs) throw new Error(`server on port ${port} never listened`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

export function startApp(port: number, dir: string): ChildProcess {
  const p = spawn(process.execPath, [APP], {
    env: { ...process.env, PORT: String(port), VIDEO_DIR: dir },
    stdio: 'ignore',
  });
  p.on('error', (e) => console.error('spawn failed', e));
  return p;
}

export function connect(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('connect', () => resolve(s));
    s.once('error', reject);
  });
}

export function closed(s: net.Socket, timeoutMs = 4000): Promise<void> {
  return new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error('socket did not close')), timeoutMs);
    s.once('close', () => { clearTimeout(to); resolve(); });
    s.once('error', () => { /* close follows */ });
  });
}

function msg(t: string, body: Buffer): Buffer {
  const h = Buffer.alloc(5);
  h.writeUInt8(t.charCodeAt(0), 0);
  h.writeUInt32BE(body.length, 1);
  return Buffer.concat([h, body]);
}

export function helloBody(camera: string, epoch: number, width = 64, height = 64): Buffer {
  return Buffer.from(JSON.stringify({ camera, epoch, width, height }), 'utf8');
}

export function configBody(sps: Buffer, pps: Buffer): Buffer {
  const b = Buffer.alloc(2 + sps.length + 2 + pps.length);
  b.writeUInt16BE(sps.length, 0);
  sps.copy(b, 2);
  b.writeUInt16BE(pps.length, 2 + sps.length);
  pps.copy(b, 2 + sps.length + 2);
  return b;
}

export function frameBody(key: boolean, pts: number, nal: Buffer): Buffer {
  const b = Buffer.alloc(9 + 4 + nal.length);
  b.writeUInt8(key ? 1 : 0, 0);
  b.writeBigUInt64BE(BigInt(pts), 1);
  b.writeUInt32BE(nal.length, 9);
  nal.copy(b, 13);
  return b;
}

export const SPS = Buffer.from([0x67, 0x42, 0xc0, 0x1f, 0xab, 0xcd]);
export const PPS = Buffer.from([0x68, 0xce, 0x38, 0x80]);

export function sendH(s: net.Socket, cam: string, epoch: number): void {
  s.write(msg('H', helloBody(cam, epoch)));
}
export function sendC(s: net.Socket, sps: Buffer = SPS, pps: Buffer = PPS): void {
  s.write(msg('C', configBody(sps, pps)));
}
export function sendF(s: net.Socket, key: boolean, pts: number): void {
  s.write(msg('F', frameBody(key, pts, Buffer.from([0x41, 0x9a, 0xf5, 0x77]))));
}
export function sendRaw(s: net.Socket, t: string, body: Buffer): void {
  s.write(msg(t, body));
}

export async function sleep(ms: number): Promise<void> {
  await new Promise((r) => setTimeout(r, ms));
}

// ---------------- MP4 reading ----------------

export type Box = { type: string; start: number; size: number; payloadStart: number };

export function topBoxes(buf: Buffer): Box[] {
  const out: Box[] = [];
  let off = 0;
  while (off + 8 <= buf.length) {
    const size = buf.readUInt32BE(off);
    const type = buf.toString('latin1', off + 4, off + 8);
    assert.ok(size >= 8 && off + size <= buf.length, `bad box ${type} at ${off} in file of ${buf.length}`);
    out.push({ type, start: off, size, payloadStart: off + 8 });
    off += size;
  }
  assert.equal(off, buf.length, 'trailing bytes');
  return out;
}

export function childBoxes(buf: Buffer, start: number, end: number): Box[] {
  const out: Box[] = [];
  let off = start;
  while (off + 8 <= end) {
    const size = buf.readUInt32BE(off);
    const type = buf.toString('latin1', off + 4, off + 8);
    assert.ok(size >= 8 && off + size <= end, `bad child ${type}`);
    out.push({ type, start: off, size, payloadStart: off + 8 });
    off += size;
  }
  assert.equal(off, end, 'children do not fill parent');
  return out;
}

export type Trun = { count: number; dataOffset: number; samples: { dur: number; flags: number; size: number }[] };

export function parseMoof(buf: Buffer, moof: Box): { seq: number; tfdt: number; trun: Trun | null } {
  const children = childBoxes(buf, moof.payloadStart, moof.start + moof.size);
  assert.deepEqual(children.map((b) => b.type), ['mfhd', 'traf'], 'moof children');
  const mfhd = children[0]!;
  const seq = buf.readUInt32BE(mfhd.payloadStart + 4);
  const traf = children[1]!;
  const trafKids = childBoxes(buf, traf.payloadStart, traf.start + traf.size);
  assert.deepEqual(trafKids.map((b) => b.type), ['tfhd', 'tfdt', 'trun'], 'traf children');
  const tfdtBox = trafKids[1]!;
  const tfdt = buf.readUInt32BE(tfdtBox.payloadStart + 4);
  const trunBox = trafKids[2]!;
  const verFlags = buf.readUInt32BE(trunBox.payloadStart);
  const flags = verFlags & 0xffffff;
  assert.equal(verFlags >>> 24, 0, 'trun version');
  let off = trunBox.payloadStart + 4;
  const count = buf.readUInt32BE(off); off += 4;
  let dataOffset = -1;
  if (flags & 0x000001) { dataOffset = buf.readUInt32BE(off); off += 4; }
  // spec flags: 0x000004 first-sample-flags, 0x000100 duration, 0x000200 size, 0x000400 flags, 0x000800 composition
  assert.ok(!(flags & 0x000004), 'no first-sample-flags');
  assert.ok(!(flags & 0x000800), 'no composition offsets');
  const samples: Trun['samples'] = [];
  for (let i = 0; i < count; i++) {
    const dur = flags & 0x000100 ? buf.readUInt32BE(off) : 0; if (flags & 0x000100) off += 4;
    const size = flags & 0x000200 ? buf.readUInt32BE(off) : 0; if (flags & 0x000200) off += 4;
    const flagsS = flags & 0x000400 ? buf.readUInt32BE(off) : 0; if (flags & 0x000400) off += 4;
    samples.push({ dur, flags: flagsS, size });
  }
  assert.equal(off, trunBox.start + trunBox.size, 'trun body consumed');
  return { seq, tfdt, trun: { count, dataOffset, samples } };
}

export type Segment = {
  buf: Buffer;
  firstPts: number;
  firstKey: boolean;
  tfdts: number[];
  seqs: number[];
  sampleCount: number;
  durations: number[];
  keyFlags: boolean[]; // sync sample?
  sampleBytes: Buffer[];
};

export function readSegment(p: string): Segment {
  const buf = fs.readFileSync(p);
  const boxes = topBoxes(buf);
  assert.equal(boxes[0]!.type, 'ftyp');
  assert.equal(boxes[1]!.type, 'moov');
  const rest = boxes.slice(2);
  assert.ok(rest.length >= 2 && rest.length % 2 === 0, 'fragments come in moof/mdat pairs');
  const tfdts: number[] = [];
  const seqs: number[] = [];
  const durations: number[] = [];
  const keyFlags: boolean[] = [];
  const sampleBytes: Buffer[] = [];
  let mdatPayload = 0;
  for (let i = 0; i < rest.length; i += 2) {
    assert.equal(rest[i]!.type, 'moof', `box ${i + 2}`);
    assert.equal(rest[i + 1]!.type, 'mdat', `box ${i + 3}`);
    const m = parseMoof(buf, rest[i]!);
    assert.ok(m.trun);
    seqs.push(m.seq);
    tfdts.push(m.tfdt);
    const mdat = rest[i + 1]!;
    const payload = buf.subarray(mdat.payloadStart, mdat.start + mdat.size);
    if (m.trun.dataOffset >= 0) {
      const off = rest[i]!.start + m.trun.dataOffset;
      assert.equal(off, mdat.payloadStart, 'data_offset points at mdat payload');
    }
    let off = 0;
    for (const s of m.trun.samples) {
      assert.ok(off + s.size <= payload.length, 'sample fits mdat');
      sampleBytes.push(Buffer.from(payload.subarray(off, off + s.size)));
      off += s.size;
      durations.push(s.dur);
      keyFlags.push((s.flags & 0x00010000) === 0);
    }
    assert.equal(off, payload.length, 'mdat fully consumed by samples');
    mdatPayload += payload.length;
  }
  const firstKey = keyFlags[0] === true;
  return {
    buf,
    firstPts: 0,
    firstKey,
    tfdts,
    seqs,
    sampleCount: durations.length,
    durations,
    keyFlags,
    sampleBytes,
  };
}

export function expectStructure(seg: Segment, width: number, height: number, sps: Buffer, pps: Buffer): void {
  const boxes = topBoxes(seg.buf);
  const moov = boxes[1]!;
  const kids = childBoxes(seg.buf, moov.payloadStart, moov.start + moov.size);
  assert.deepEqual(kids.map((b) => b.type), ['mvhd', 'trak', 'mvex'], 'moov children');
  // mdhd timescale
  const trak = kids[1]!;
  const mdia = childBoxes(seg.buf, trak.payloadStart, trak.start + trak.size).find((b) => b.type === 'mdia')!;
  const mdiaKids = childBoxes(seg.buf, mdia.payloadStart, mdia.start + mdia.size);
  assert.deepEqual(mdiaKids.map((b) => b.type), ['mdhd', 'hdlr', 'minf']);
  const mdhd = mdiaKids[0]!;
  assert.equal(seg.buf.readUInt32BE(mdhd.payloadStart + 12), 90000, 'mdhd timescale');
  const hdlr = mdiaKids[1]!;
  assert.equal(seg.buf.toString('latin1', hdlr.payloadStart + 8, hdlr.payloadStart + 12), 'vide', 'handler');
  const minf = mdiaKids[2]!;
  const stbl = childBoxes(seg.buf, minf.payloadStart, minf.start + minf.size).find((b) => b.type === 'stbl')!;
  const stsd = childBoxes(seg.buf, stbl.payloadStart, stbl.start + stbl.size).find((b) => b.type === 'stsd')!;
  const avc1 = childBoxes(seg.buf, stsd.payloadStart + 8, stsd.start + stsd.size)[0]!;
  assert.equal(avc1.type, 'avc1');
  assert.equal(seg.buf.readUInt16BE(avc1.payloadStart + 24), width, 'avc1 width');
  assert.equal(seg.buf.readUInt16BE(avc1.payloadStart + 26), height, 'avc1 height');
  const avcC = childBoxes(seg.buf, avc1.payloadStart + 78, avc1.start + avc1.size).find((b) => b.type === 'avcC')!;
  const spsLen = seg.buf.readUInt16BE(avcC.payloadStart + 6);
  assert.equal(spsLen, sps.length, 'SPS length in avcC');
  assert.deepEqual(Buffer.from(seg.buf.subarray(avcC.payloadStart + 8, avcC.payloadStart + 8 + spsLen)), sps, 'SPS bytes');
  const ppsCnt = seg.buf[avcC.payloadStart + 8 + spsLen]!;
  assert.equal(ppsCnt, 1, 'one PPS');
  const ppsLen = seg.buf.readUInt16BE(avcC.payloadStart + 9 + spsLen);
  assert.equal(ppsLen, pps.length, 'PPS length in avcC');
  assert.deepEqual(Buffer.from(seg.buf.subarray(avcC.payloadStart + 11 + spsLen, avcC.payloadStart + 11 + spsLen + ppsLen)), pps, 'PPS bytes');
  // mvex/trex
  const mvex = kids[2]!;
  const trex = childBoxes(seg.buf, mvex.payloadStart, mvex.start + mvex.size)[0]!;
  assert.equal(trex.type, 'trex');
  assert.equal(seg.buf.readUInt32BE(trex.payloadStart + 4), 1, 'trex track id');
  // tkhd track id and dimensions
  const tkhd = childBoxes(seg.buf, trak.payloadStart, trak.start + trak.size).find((b) => b.type === 'tkhd')!;
  assert.equal(seg.buf.readUInt32BE(tkhd.payloadStart + 12), 1, 'track id');
  assert.equal(seg.buf.readUInt32BE(tkhd.payloadStart + 76), width * 65536, 'tkhd width');
  assert.equal(seg.buf.readUInt32BE(tkhd.payloadStart + 80), height * 65536, 'tkhd height');
}

export async function waitFiles(dir: string, timeoutMs = 9000): Promise<string[]> {
  const t0 = Date.now();
  for (;;) {
    let names: string[] = [];
    try { names = fs.readdirSync(dir).filter((f) => !f.startsWith('.')); } catch { /* dir may not exist */ }
    if (names.length > 0) return names.sort();
    if (Date.now() - t0 > timeoutMs) return [];
    await sleep(50);
  }
}

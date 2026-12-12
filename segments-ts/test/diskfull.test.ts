// Disk-full scenarios, as run by the hidden checker: VIDEO_DIR on a disk that
// is filled, then freed. Uses /dev/shm (a small tmpfs) so that write() fails
// with a real ENOSPC; skipped when /dev/shm is not a small enough tmpfs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { test } from 'node:test';
import {
  childBoxes, closed, connect, expectStructure, freePort, readSegment, sleep,
  startApp, topBoxes, waitListen, SPS, PPS,
} from './lib.ts';

const shm = '/dev/shm';

function shmUsable(): boolean {
  try {
    const st = fs.statfsSync(shm);
    return st.bsize * st.blocks <= 256 * 1048576;
  } catch { return false; }
}

class Disk {
  fillers: string[] = [];
  fillDir = '';

  freeBytes(): number {
    const st = fs.statfsSync(shm);
    return st.bsize * st.bavail;
  }

  private mkFillDir(): void {
    this.fillDir = path.join(shm, `filler.${process.pid}.${Math.floor(performance.now())}`);
    fs.mkdirSync(this.fillDir, { recursive: true });
  }

  // Write filler files until at most `leave` bytes remain on the shm disk.
  fillTo(leave: number): void {
    this.mkFillDir();
    let n = 0;
    for (;;) {
      const free = this.freeBytes();
      if (free <= leave + 128 * 1024) break;
      const chunk = Math.min(free - leave, 4 * 1048576);
      const p = path.join(this.fillDir, `f${n++}`);
      const h = fs.openSync(p, 'w');
      const buf = Buffer.alloc(chunk, 0x41);
      let off = 0;
      while (off < chunk) off += fs.writeSync(h, buf, off, chunk - off);
      fs.fsyncSync(h);
      fs.closeSync(h);
      this.fillers.push(p);
    }
  }

  // Fill until no further write of 256 KiB can be fsynced.
  fillFull(): void {
    this.mkFillDir();
    const buf = Buffer.alloc(256 * 1024, 0x41);
    for (let n = 0; n < 512; n++) {
      const p = path.join(this.fillDir, `f${n}`);
      const h = fs.openSync(p, 'w');
      try {
        fs.writeSync(h, buf);
        fs.fsyncSync(h);
        this.fillers.push(p);
      } catch {
        try { fs.unlinkSync(p); } catch { /* ignore */ }
        fs.closeSync(h);
        break;
      }
      fs.closeSync(h);
    }
  }

  free(): void {
    for (const p of this.fillers) { try { fs.unlinkSync(p); } catch { /* already gone */ } }
    this.fillers = [];
    if (this.fillDir) { try { fs.rmdirSync(this.fillDir); } catch { /* ignore */ } this.fillDir = ''; }
  }
}

// A frame body whose payload embeds the pts, so a reader can identify each
// recorded frame uniquely.
function bigFrame(key: boolean, pts: number, size: number): Buffer {
  const nal = Buffer.alloc(size - 9 - 4, 0x5a);
  nal.writeUInt8(0x41, 0);
  nal.writeBigUInt64BE(BigInt(pts), 1);
  const b = Buffer.alloc(9 + 4 + nal.length);
  b.writeUInt8(key ? 1 : 0, 0);
  b.writeBigUInt64BE(BigInt(pts), 1);
  b.writeUInt32BE(nal.length, 9);
  nal.copy(b, 13);
  return b;
}

function msg(t: string, body: Buffer): Buffer {
  const h = Buffer.alloc(5);
  h.writeUInt8(t.charCodeAt(0), 0);
  h.writeUInt32BE(body.length, 1);
  return Buffer.concat([h, body]);
}

async function send(s: net.Socket, t: string, body: Buffer): Promise<void> {
  s.write(msg(t, body));
  await sleep(2);
}

// send frames [from, from+count); pts = 3600 * global index; key every 50.
async function sendFrames(s: net.Socket, from: number, count: number, size: number, paceMs: number): Promise<void> {
  for (let i = 0; i < count; i++) {
    const g = from + i;
    s.write(msg('F', bigFrame(g % 50 === 0, g * 3600, size)));
    if (paceMs > 0) await sleep(paceMs);
  }
}

function listSegmentFiles(dir: string): { name: string; path: string; start: number; len: number }[] {
  const out: { name: string; path: string; start: number; len: number }[] = [];
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    assert.ok(!name.startsWith('.'), `leftover temp file ${name}`);
    const m = /^(\d{13})-(\d+)\.mp4$/.exec(name);
    assert.ok(m, `bad file name ${name}`);
    out.push({ name, path: path.join(dir, name), start: Number(m[1]), len: Number(m[2]) });
  }
  return out.sort((a, b) => a.start - b.start || a.len - b.len);
}

function moofSeqs(buf: Buffer): number[] {
  return topBoxes(buf).filter((b) => b.type === 'moof').map((b) => {
    const kids = childBoxes(buf, b.payloadStart, b.start + b.size);
    const mfhd = kids.find((k) => k.type === 'mfhd')!;
    return buf.readUInt32BE(mfhd.payloadStart + 4);
  });
}

// parse a segment; check name vs content and structure; return its frames
function checkValidSegment(p: string, epoch: number): { pts: number[]; keys: boolean[]; durSum: number } {
  const name = path.basename(p);
  const m = /^(\d{13})-(\d+)\.mp4$/.exec(name);
  assert.ok(m, `name ${name} does not match <13 digits>-<ms>.mp4`);
  const seg = readSegment(p);
  expectStructure(seg, 64, 64, SPS, PPS);
  const pts: number[] = [];
  for (const s of seg.sampleBytes) {
    assert.ok(s.length >= 13, `${name}: sample too small to carry a pts`);
    pts.push(Number(s.readBigUInt64BE(5))); // 4-byte NAL length + 1-byte header
  }
  let durSum = 0;
  for (const d of seg.durations) durSum += d;
  assert.equal(Number(m[1]), epoch + Math.floor(pts[0]! / 90), `${name}: start vs first pts`);
  assert.equal(Number(m[2]), Math.floor(durSum / 90), `${name}: length vs summed sample durations (sum=${durSum})`);
  const seqs = moofSeqs(seg.buf);
  for (let i = 0; i < seqs.length; i++) assert.equal(seqs[i], i + 1, `${name}: mfhd seq ${seqs[i]} at ${i}`);
  assert.equal(seg.keyFlags[0], true, `${name}: first sample not a keyframe`);
  for (let i = 0; i < pts.length; i++) {
    assert.ok(seg.durations[i]! > 0, `${name}: non-positive duration at pts ${pts[i]}`);
    assert.equal(seg.keyFlags[i], pts[i]! % 180000 === 0, `${name}: sync flag wrong at pts ${pts[i]}`);
    if (i > 0) assert.ok(pts[i]! > pts[i - 1]!, `${name}: pts not increasing`);
  }
  return { pts, keys: seg.keyFlags, durSum };
}

const EPOCH = 1780000000000;
const SKIP = !shmUsable();
const maybe = SKIP ? test.skip : test;

maybe('disk full: space returns -> all later frames recorded, all segments named right', async () => {
  const port = await freePort();
  const vdir = path.join(shm, `vid.${process.pid}.a`);
  fs.rmSync(vdir, { recursive: true, force: true });
  fs.mkdirSync(vdir, { recursive: true });
  const proc = startApp(port, vdir);
  await waitListen(port);
  const disk = new Disk();
  try {
    const a = await connect(port);
    const b = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));
    await send(b, 'H', Buffer.from(JSON.stringify({ camera: 'b', epoch: EPOCH, width: 64, height: 64 })));
    await send(b, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    disk.fillTo(3 * 1048576);

    // a: 100 frames of 60 KB, 10 ms apart; b: 50 frames of 60 KB
    await sendFrames(a, 0, 100, 61440, 10);
    await sendFrames(b, 0, 50, 61440, 10);
    await sleep(300);
    disk.free();
    const t0 = Date.now();

    // a: 150 frames of 20 KB, 20 ms apart, after space came back
    await sendFrames(a, 100, 150, 20480, 20);
    a.end(); b.end();
    await Promise.all([closed(a), closed(b)]);
    await sleep(1500);

    const adir = path.join(vdir, 'a');
    const files = listSegmentFiles(adir);
    assert.ok(files.length >= 3, `expected several segments in a, got ${files.map((f) => f.name).join(',')}`);

    const seen = new Map<number, string>();
    let prevEnd = -1;
    for (const f of files) {
      const s = checkValidSegment(f.path, EPOCH);
      for (const p of s.pts) {
        assert.ok(!seen.has(p), `frame pts ${p} recorded twice (${seen.get(p)} and ${f.name})`);
        seen.set(p, f.name);
      }
      assert.ok(s.pts[0]! > prevEnd, `segment ${f.name} overlaps the previous one`);
      prevEnd = s.pts[0]! + s.durSum - 1;
    }

    // frames sent more than 2 s after space returned: burst index >= 100
    for (let g = 200; g < 250; g++) {
      assert.ok(seen.has(g * 3600), `frame ${g} pts ${g * 3600} (sent >2 s after space returned) not recorded`);
    }
    // the first window was written while there was space: complete file
    const win0 = Array.from({ length: 50 }, (_, j) => j * 3600);
    assert.equal(win0.filter((p) => seen.has(p)).length, 50, 'first window lost frames');
    assert.match(seen.get(win0[25]!)!, /-2000\.mp4$/, `first window named ${seen.get(win0[25]!)}`);
    // the window that was refused while the disk was full must still be
    // recorded once space returned (kept for a retry), as a complete 2 s file
    const win = Array.from({ length: 50 }, (_, j) => (50 + j) * 3600);
    const have = win.filter((p) => seen.has(p));
    assert.equal(have.length, 50, `refused window incomplete: ${have.length}/50; files: ${files.map((f) => f.name).join(',')}`);
    const inFile = seen.get(win[25]!)!;
    assert.match(inFile, /-2000\.mp4$/, `refused window segment named ${inFile}`);
    // windows fully sent after the 2 s grace: frames 200..249 -> one -2000 segment
    const late = Array.from({ length: 50 }, (_, j) => (200 + j) * 3600);
    assert.equal(late.filter((p) => seen.has(p)).length, 50, 'late window incomplete');
    assert.match(seen.get(late[25]!)!, /-2000\.mp4$/);
  } finally {
    disk.free();
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
  }
});

maybe('disk full: keeps what was written, resumes after space returns', async () => {
  const port = await freePort();
  const vdir = path.join(shm, `vid.${process.pid}.b`);
  fs.rmSync(vdir, { recursive: true, force: true });
  fs.mkdirSync(vdir, { recursive: true });
  const proc = startApp(port, vdir);
  await waitListen(port);
  const disk = new Disk();
  try {
    const a = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    await sendFrames(a, 0, 60, 20480, 4); // 60 frames of 20 KB
    await sleep(800);
    disk.fillFull();
    await sendFrames(a, 60, 40, 20480, 20); // 40 more, 20 ms apart, disk full
    await sleep(200);
    disk.free();
    a.end();
    await closed(a);
    await sleep(1500);

    const adir = path.join(vdir, 'a');
    const files = listSegmentFiles(adir);
    assert.ok(files.length >= 1, 'no segments for a');
    const seen = new Set<number>();
    for (const f of files) {
      const s = checkValidSegment(f.path, EPOCH);
      for (const p of s.pts) {
        assert.ok(!seen.has(p), `frame pts ${p} recorded twice`);
        seen.add(p);
      }
    }
    for (let i = 0; i <= 58; i++) {
      assert.ok(seen.has(i * 3600), `frame ${i} (written before the disk filled) not recorded`);
    }
  } finally {
    disk.free();
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
  }
});

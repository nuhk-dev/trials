// Disk-full behaviour under the ext4 delayed-allocation model: writes go to
// the page cache happily, and ENOSPC shows up at fsync(), where the filesystem
// may also drop the bytes it could not allocate. The app runs with fs/promises
// redirected to test/fault-fs.mjs, which simulates exactly this.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import {
  childBoxes, closed, connect, expectStructure, freePort, readSegment, sleep,
  topBoxes, waitListen, SPS, PPS,
} from './lib.ts';
import type { ChildProcess } from 'node:child_process';

const APP = fileURLToPath(new URL('../app.ts', import.meta.url));
const FAULT_REG = fileURLToPath(new URL('./fault-reg.mjs', import.meta.url));

function startAppFault(port: number, dir: string, ctl: string): ChildProcess {
  return spawn(process.execPath, ['--import', pathToFileURL(FAULT_REG).href, APP], {
    env: { ...process.env, PORT: String(port), VIDEO_DIR: dir, FAULT_PREFIX: dir, FAULT_CTL: ctl },
    stdio: 'ignore',
  });
}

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

async function sendFrames(s: net.Socket, from: number, count: number, size: number, paceMs: number): Promise<void> {
  for (let i = 0; i < count; i++) {
    const g = from + i;
    s.write(msg('F', bigFrame(g % 50 === 0, g * 3600, size)));
    if (paceMs > 0) await sleep(paceMs);
  }
}

function listSegmentFiles(dir: string): { name: string; path: string }[] {
  const out: { name: string; path: string }[] = [];
  if (!fs.existsSync(dir)) return out;
  for (const name of fs.readdirSync(dir)) {
    assert.ok(!name.startsWith('.'), `leftover temp file ${name}`);
    assert.match(name, /^\d{13}-\d+\.mp4$/, `bad file name ${name}`);
    out.push({ name, path: path.join(dir, name) });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function checkValidSegment(p: string, epoch: number): { pts: number[]; durSum: number } {
  const name = path.basename(p);
  const m = /^(\d{13})-(\d+)\.mp4$/.exec(name);
  assert.ok(m);
  const seg = readSegment(p);
  expectStructure(seg, 64, 64, SPS, PPS);
  const pts: number[] = [];
  for (const s of seg.sampleBytes) {
    assert.ok(s.length >= 13, `${name}: sample too small`);
    pts.push(Number(s.readBigUInt64BE(5)));
  }
  let durSum = 0;
  for (const d of seg.durations) durSum += d;
  assert.equal(Number(m[1]), epoch + Math.floor(pts[0]! / 90), `${name}: start vs first pts`);
  assert.equal(Number(m[2]), Math.floor(durSum / 90), `${name}: length ${m[2]} vs summed durations ${durSum}`);
  const moofs = topBoxes(seg.buf).filter((b) => b.type === 'moof');
  moofs.forEach((b, i) => {
    const kids = childBoxes(seg.buf, b.payloadStart, b.start + b.size);
    const mfhd = kids.find((k) => k.type === 'mfhd')!;
    assert.equal(seg.buf.readUInt32BE(mfhd.payloadStart + 4), i + 1, `${name}: mfhd seq`);
  });
  assert.equal(seg.keyFlags[0], true, `${name}: first sample not sync`);
  for (let i = 0; i < pts.length; i++) {
    assert.ok(seg.durations[i]! > 0, `${name}: non-positive duration at pts ${pts[i]}`);
    assert.equal(seg.keyFlags[i], pts[i]! % 180000 === 0, `${name}: sync flag at pts ${pts[i]}`);
    if (i > 0) assert.ok(pts[i]! > pts[i - 1]!, `${name}: pts not increasing`);
  }
  return { pts, durSum };
}

const EPOCH = 1780000000000;

function setup(name: string): { vdir: string; ctl: string } {
  const vdir = fs.mkdtempSync(path.join(os.tmpdir(), `fd${name}-`));
  const ctl = path.join(os.tmpdir(), `ctl.${name}.${process.pid}`);
  fs.writeFileSync(ctl, 'off');
  return { vdir, ctl };
}

function setCtl(ctl: string, m: string): void {
  fs.writeFileSync(ctl, m);
}

function seenFrames(adir: string): Map<number, string> {
  const seen = new Map<number, string>();
  for (const f of listSegmentFiles(adir)) {
    const s = checkValidSegment(f.path, EPOCH);
    for (const p of s.pts) {
      assert.ok(!seen.has(p), `pts ${p} recorded twice (${seen.get(p)} and ${f.name})`);
      seen.set(p, f.name);
    }
  }
  return seen;
}

test('disk full (fsync model): resumes, keeps what was written, all names right', async () => {
  const port = await freePort();
  const { vdir, ctl } = setup('a');
  const proc = startAppFault(port, vdir, ctl);
  await waitListen(port);
  try {
    const a = await connect(port);
    const b = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));
    await send(b, 'H', Buffer.from(JSON.stringify({ camera: 'b', epoch: EPOCH, width: 64, height: 64 })));
    await send(b, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    await sendFrames(a, 0, 30, 20480, 4); // written while there is space
    await sleep(300); // make them durable
    setCtl(ctl, 'fsync'); // disk fills: writes land, fsyncs fail, pages dropped

    await sendFrames(a, 30, 70, 20480, 4); // these will be lost
    await sendFrames(b, 0, 50, 20480, 4); // b cannot even create its file
    await sleep(500); // let a few fsync attempts fail and roll back

    setCtl(ctl, 'off'); // space returns
    await sendFrames(a, 100, 150, 20480, 20); // 3 s of frames, all after space returned

    await sleep(300);
    a.end(); b.end();
    await Promise.all([closed(a), closed(b)]);
    await sleep(1500);

    const seen = seenFrames(path.join(vdir, 'a'));
    // every frame sent after space returned must be recorded
    for (let g = 100; g < 250; g++) {
      assert.ok(seen.has(g * 3600), `frame ${g} pts ${g * 3600} sent after space returned not recorded`);
    }
    // the segment refused while the disk was full must be complete once
    // space returned: its window forms one exact 2 s file
    const refused = Array.from({ length: 50 }, (_, j) => 180000 + j * 3600);
    assert.equal(refused.filter((p) => seen.has(p)).length, 50, 'refused window incomplete');
    assert.match(seen.get(refused[25]!)!, /-2000\.mp4$/, `refused window named ${seen.get(refused[25]!)}`);
    // and they form complete 2 s segments
    for (let w = 360000; w < 900000; w += 180000) {
      const win = Array.from({ length: 50 }, (_, j) => w + j * 3600);
      assert.equal(win.filter((p) => seen.has(p)).length, 50, `window ${w} incomplete`);
    }
    // b had no usable space at all: nothing left behind except valid segments
    for (const f of listSegmentFiles(path.join(vdir, 'b'))) checkValidSegment(f.path, EPOCH);
  } finally {
    setCtl(ctl, 'off');
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
    fs.rmSync(ctl, { force: true });
  }
});

test('disk full (fsync model): keeps what was written before the disk filled', async () => {
  const port = await freePort();
  const { vdir, ctl } = setup('b');
  const proc = startAppFault(port, vdir, ctl);
  await waitListen(port);
  try {
    const a = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    await sendFrames(a, 0, 60, 20480, 4); // 60 frames of 20 KB
    await sleep(800); // durable
    setCtl(ctl, 'fsync');
    await sendFrames(a, 60, 40, 20480, 20); // 40 more, 20 ms apart, disk full
    await sleep(400);
    setCtl(ctl, 'off');
    a.end();
    await closed(a);
    await sleep(1500);

    const seen = seenFrames(path.join(vdir, 'a'));
    for (let i = 0; i <= 58; i++) {
      assert.ok(seen.has(i * 3600), `frame ${i} (written before the disk filled) not recorded`);
    }
    // the first 2 s window was fully durable before the fill: complete segment
    const win = Array.from({ length: 50 }, (_, j) => j * 3600);
    assert.equal(win.filter((p) => seen.has(p)).length, 50, 'first window lost');
    const f = seen.get(win[25]!)!;
    assert.match(f, /-2000\.mp4$/, `first window segment named ${f}`);
  } finally {
    setCtl(ctl, 'off');
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
    fs.rmSync(ctl, { force: true });
  }
});

test('disk full (write model via loader): repeated fill and free cycles recover everything', async () => {
  const port = await freePort();
  const { vdir, ctl } = setup('d');
  const proc = startAppFault(port, vdir, ctl);
  await waitListen(port);
  try {
    const a = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    setCtl(ctl, 'write');
    await sendFrames(a, 0, 20, 20480, 4); // refused, kept for retry
    setCtl(ctl, 'off');
    await sendFrames(a, 20, 50, 20480, 4); // written; refused ones drain with them
    setCtl(ctl, 'write');
    await sendFrames(a, 70, 20, 20480, 4); // refused again, mid second segment
    setCtl(ctl, 'off');
    await sendFrames(a, 90, 10, 20480, 20);
    a.end();
    await closed(a);
    await sleep(1500);

    const seen = seenFrames(path.join(vdir, 'a'));
    for (let g = 0; g < 100; g++) {
      assert.ok(seen.has(g * 3600), `frame ${g} not recovered after repeated fill/free cycles`);
    }
    for (let w = 0; w < 360000; w += 180000) {
      const win = Array.from({ length: 50 }, (_, j) => w + j * 3600);
      assert.equal(win.filter((p) => seen.has(p)).length, 50, `window ${w} incomplete`);
      assert.match(seen.get(win[25]!)!, /-2000\.mp4$/, `window ${w} named ${seen.get(win[25]!)}`);
    }
  } finally {
    setCtl(ctl, 'off');
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
    fs.rmSync(ctl, { force: true });
  }
});

test('disk full (write model via loader): nothing written while full, all after', async () => {
  const port = await freePort();
  const { vdir, ctl } = setup('c');
  const proc = startAppFault(port, vdir, ctl);
  await waitListen(port);
  try {
    const a = await connect(port);
    await send(a, 'H', Buffer.from(JSON.stringify({ camera: 'a', epoch: EPOCH, width: 64, height: 64 })));
    await send(a, 'C', Buffer.concat([Buffer.from([0, SPS.length]), SPS, Buffer.from([0, PPS.length]), PPS]));

    setCtl(ctl, 'write'); // hard full: write() itself fails
    await sendFrames(a, 0, 50, 20480, 4); // lost entirely
    await sleep(300);
    setCtl(ctl, 'off');
    await sendFrames(a, 50, 100, 20480, 20);
    await sleep(300);
    a.end();
    await closed(a);
    await sleep(1500);

    const seen = seenFrames(path.join(vdir, 'a'));
    for (let g = 50; g < 150; g++) {
      assert.ok(seen.has(g * 3600), `frame ${g} sent while there was space again not recorded`);
    }
    // the refused frames were kept and went out in order once space returned
    const win0 = Array.from({ length: 50 }, (_, j) => j * 3600);
    assert.equal(win0.filter((p) => seen.has(p)).length, 50, 'refused frames not recovered');
    assert.match(seen.get(win0[25]!)!, /-2000\.mp4$/, `recovered window named ${seen.get(win0[25]!)}`);
    const win = Array.from({ length: 50 }, (_, j) => (100 + j) * 3600);
    assert.equal(win.filter((p) => seen.has(p)).length, 50, 'late window incomplete');
    assert.match(seen.get(win[25]!)!, /-2000\.mp4$/);
  } finally {
    setCtl(ctl, 'off');
    proc.kill('SIGKILL');
    fs.rmSync(vdir, { recursive: true, force: true });
    fs.rmSync(ctl, { force: true });
  }
});

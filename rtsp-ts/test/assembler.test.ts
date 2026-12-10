import test from 'node:test';
import assert from 'node:assert/strict';
import { FrameAssembler, type AssembledFrame } from '../src/assembler.ts';
import type { RtpPacket } from '../src/rtp.ts';
import { makeSps, makePps, nalSingle, stapA, fuaParts } from './helpers.ts';

const sps = makeSps({ profile: 66, widthInMbs: 10, heightInMapUnits: 8 });
const pps = makePps();

function pkt(seq: number, ts: number, payload: Buffer, marker = false): RtpPacket {
  return { marker, pt: 96, seq: seq & 0xffff, timestamp: ts, ssrc: 0xabcd, payload };
}

function newAssembler(): { asm: FrameAssembler; frames: AssembledFrame[]; configs: Buffer[] } {
  const frames: AssembledFrame[] = [];
  const configs: Buffer[] = [];
  const asm = new FrameAssembler();
  asm.onFrame = (f) => frames.push(f);
  asm.onConfig = (c) => configs.push(c);
  return { asm, frames, configs };
}

test('single NALs, SPS/PPS taken out, keyflag from NAL 5', () => {
  const { asm, frames, configs } = newAssembler();
  asm.packet(pkt(0, 100, sps));
  asm.packet(pkt(1, 100, pps));
  asm.packet(pkt(2, 100, nalSingle(5, 0x21, 50), true));
  assert.equal(configs.length, 2);
  assert.equal(frames.length, 1);
  assert.equal(frames[0].isKey, true);
  assert.equal(frames[0].lost, false);
  assert.equal(frames[0].nals.length, 1);
  assert.equal(frames[0].nals[0][0] & 0x1f, 5);
});

test('FU-A reassembly', () => {
  const { asm, frames } = newAssembler();
  const idr = nalSingle(5, 0x33, 100);
  const parts = fuaParts(idr, 40);
  assert.ok(parts.length >= 3);
  parts.forEach((p, i) => asm.packet(pkt(i, 200, p, i === parts.length - 1)));
  assert.equal(frames.length, 1);
  assert.equal(frames[0].isKey, true);
  assert.deepEqual(frames[0].nals[0], idr);
});

test('STAP-A split into NALs', () => {
  const { asm, frames, configs } = newAssembler();
  asm.packet(pkt(0, 300, stapA([sps, pps, nalSingle(1, 0x44, 10)]), true));
  assert.equal(configs.length, 2);
  assert.equal(frames.length, 1);
  assert.equal(frames[0].nals.length, 1);
  assert.equal(frames[0].isKey, false);
});

test('a gap loses its frame, the next one, and later P frames until a keyframe', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 100, nalSingle(1, 1, 10), true));
  asm.packet(pkt(1, 200, nalSingle(1, 1, 10), true));
  asm.packet(pkt(3, 300, nalSingle(1, 1, 10), true)); // gap at seq 2
  asm.packet(pkt(4, 400, nalSingle(1, 1, 10), true));
  asm.packet(pkt(5, 500, nalSingle(5, 1, 10), true)); // keyframe, not lost
  asm.packet(pkt(6, 600, nalSingle(1, 1, 10), true));
  assert.equal(frames.length, 6);
  assert.deepEqual(
    frames.map((f) => f.lost),
    [false, false, true, true, false, false],
  );
  assert.equal(frames[4].isKey, true);
});

test('a gap discards the frame in progress', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 100, nalSingle(1, 1, 10))); // in progress, no marker
  asm.packet(pkt(2, 200, nalSingle(1, 1, 10), true)); // gap
  assert.equal(frames.length, 1);
  assert.equal(frames[0].ts, 200);
  assert.equal(frames[0].lost, true);
});

test('a frame completes at a timestamp change even without a marker', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 100, nalSingle(1, 1, 10)));
  asm.packet(pkt(1, 200, nalSingle(1, 1, 10), true));
  assert.deepEqual(frames.map((f) => f.ts), [100, 200]);
});

test('an unknown payload type loses the frame it is in', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 100, Buffer.from([0x60 | 26, 1, 2, 3]), true));
  assert.equal(frames.length, 1);
  assert.equal(frames[0].lost, true);
});

test('a frame with nothing but parameter sets is not a frame', () => {
  const { asm, frames, configs } = newAssembler();
  asm.packet(pkt(0, 100, sps));
  asm.packet(pkt(1, 100, pps, true));
  assert.equal(frames.length, 0);
  assert.equal(configs.length, 2);
  // the chain is unaffected: the next complete frame passes
  asm.packet(pkt(2, 200, nalSingle(1, 1, 10), true));
  assert.equal(frames.length, 1);
  assert.equal(frames[0].lost, false);
});

test('late and duplicate packets are ignored', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 100, nalSingle(1, 1, 10), true));
  asm.packet(pkt(1, 200, nalSingle(1, 1, 10), true));
  asm.packet(pkt(1, 200, nalSingle(1, 1, 10), true)); // duplicate
  assert.equal(frames.length, 2);
  assert.deepEqual(frames.map((f) => f.lost), [false, false]);
});

test('timestamps unwrap across 32-bit wrap', () => {
  const { asm, frames } = newAssembler();
  asm.packet(pkt(0, 0xffff_ff00, nalSingle(1, 1, 10), true));
  asm.packet(pkt(1, 0x0000_0100, nalSingle(1, 1, 10), true));
  assert.equal(frames[0].ts, 0xffff_ff00);
  assert.equal(frames[1].ts, 0x1_0000_0000 + 0x100);
});

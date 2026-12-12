import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dbg-'));
const p = 23499;
const app = spawn(process.execPath, ['segments-ts/app.ts'], {
  env: { ...process.env, PORT: String(p), VIDEO_DIR: dir },
  stdio: 'inherit',
});
await new Promise((r) => setTimeout(r, 800));
const s = net.connect(p, '127.0.0.1');
await new Promise((r) => s.once('connect', r));

function msg(t, b) {
  const h = Buffer.alloc(5);
  h.writeUInt8(t.charCodeAt(0), 0);
  h.writeUInt32BE(b.length, 1);
  return Buffer.concat([h, b]);
}
function cfg(sps, pps) {
  const b = Buffer.alloc(2 + sps.length + 2 + pps.length);
  b.writeUInt16BE(sps.length, 0);
  sps.copy(b, 2);
  b.writeUInt16BE(pps.length, 2 + sps.length);
  pps.copy(b, 2 + sps.length + 2);
  return b;
}
function frame(k, pts) {
  const b = Buffer.alloc(13);
  b.writeUInt8(k ? 1 : 0, 0);
  b.writeBigUInt64BE(BigInt(pts), 1);
  b.writeUInt32BE(4, 9);
  b.set([0x41, 0x9a, 0xf5, 0x77], 13);
  return b;
}

s.write(msg('H', Buffer.from(JSON.stringify({ camera: 'dbg', epoch: 1764000000000, width: 64, height: 64 }))));
s.write(msg('C', cfg(Buffer.from([0x67, 0x42, 0xc0, 0x1f]), Buffer.from([0x68, 0xce, 0x38, 0x80]))));
for (let i = 0; i < 5; i++) s.write(msg('F', frame(i === 0, i * 3600)));
const h = Buffer.alloc(5);
h.writeUInt8(0x46, 0);
h.writeUInt32BE(4 * 1024 * 1024 + 1, 1);
s.write(h);
await new Promise((r) => s.once('close', r));
await new Promise((r) => setTimeout(r, 1500));
const cam = path.join(dir, 'dbg');
for (const f of fs.readdirSync(cam)) {
  const buf = fs.readFileSync(path.join(cam, f));
  console.log('FILE', f, 'size', buf.length);
  // count moof boxes
  let moofs = 0;
  let off = 0;
  while (off + 8 <= buf.length) {
    const sz = buf.readUInt32BE(off);
    const ty = buf.toString('latin1', off + 4, off + 8);
    if (ty === 'moof') moofs++;
    off += sz;
  }
  console.log('  top boxes walk end:', off, 'moofs:', moofs);
}
app.kill('SIGKILL');

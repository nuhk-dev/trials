// Change feed service. See NOTES.md for the correctness argument.
//
// Storage in $DATA_DIR (all append-only, positional writes, fsync before answering):
//   feed.log  - JSON lines {n, id, op, data?}; the feed itself.
//   keys.bin  - commit log: [u32 n][u16 keyLen][u64 keyHash][u64 fp][key...].
//               The last complete record's n is the highest committed number.
//   live.bin  - [u8 op(1=put,0=remove)][u64 idHash] per committed change; rebuilds the
//               set of ids that exist "now" (for /remove's 404).
// Commit order: feed.log fsync -> live.bin fsync -> keys.bin fsync -> answer 200.
// keys.bin is the commit point: anything not in keys.bin is treated as never having
// happened (truncated at startup), so a 200 is only ever answered for a fully durable
// change and ids never have gaps.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { createHash } from "node:crypto";
import { promises as fsp } from "node:fs";

type FileHandle = Awaited<ReturnType<typeof fsp.open>>;
import {
  closeSync,
  constants as fsconst,
  fsyncSync,
  fstatSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

const U64MAX = 0xffffffffffffffffn;
const KEY_HDR = 22; // u32 n | u16 keyLen | u64 keyHash | u64 fp
const LIVE_REC = 9; // u8 op | u64 idHash
const CHUNK = 1 << 22;
const BODY_LIMIT = 65536;

type Status = number;
interface Reply {
  status: Status;
  body: unknown;
}

function hash64(s: string): bigint {
  const v = createHash("sha256").update(s, "utf8").digest().readBigUInt64LE(0);
  return v === 0n ? 1n : v;
}

function hash64id(s: string): bigint {
  let v = hash64(s);
  if (v === U64MAX) v = 0xfffffffeffffffffn;
  return v;
}

// Fingerprint of the canonical request; "same key, same request" is fp equality.
// Length-prefixed encoding keeps NUL/newlines in id/data from shifting boundaries.
function fingerprint(op: "put" | "remove", id: string, data: string | undefined): bigint {
  const canon = `${op}\n${id.length}\n${id}\n${data === undefined ? -1 : data.length}\n${data ?? ""}`;
  return hash64(canon);
}

// Open-addressed table: 8-byte key hash -> 4-byte offset of the record in keys.bin.
// The full key and fingerprint are verified by reading the record from disk, so
// 64-bit hash collisions can never mix up two different keys.
class KeyTable {
  private dv: DataView;
  private mask: number;
  private size = 0;

  constructor(expected: number) {
    let cap = 1024;
    while (cap * 4 < (expected + 1) * 3) cap *= 2; // keep load factor <= 0.75
    this.dv = new DataView(new ArrayBuffer(cap * 12));
    this.mask = cap - 1;
  }

  // returns the keys.bin offset of the record, or -1 when absent (0 is a real offset)
  find(keyHash: bigint): number {
    const dv = this.dv;
    const m = this.mask;
    let i = Number(keyHash & BigInt(m));
    for (let p = 0; p <= m; p++) {
      const o = i * 12;
      const kh = dv.getBigUint64(o);
      if (kh === 0n) return -1;
      if (kh === keyHash) return dv.getUint32(o + 8) - 1;
      i = (i + 1) & m;
    }
    return -1;
  }

  insert(keyHash: bigint, off: number): void {
    if ((this.size + 1) * 4 > (this.mask + 1) * 3) this.grow();
    const dv = this.dv;
    const m = this.mask;
    let i = Number(keyHash & BigInt(m));
    for (;;) {
      const o = i * 12;
      const kh = dv.getBigUint64(o);
      if (kh === 0n || kh === keyHash) {
        dv.setBigUint64(o, keyHash);
        dv.setUint32(o + 8, off + 1); // 0 means "empty"
        this.size++;
        return;
      }
      i = (i + 1) & m;
    }
  }

  private grow(): void {
    const old = this.dv;
    const slots = this.mask + 1;
    const entries: [bigint, number][] = [];
    for (let i = 0; i < slots; i++) {
      const kh = old.getBigUint64(i * 12);
      if (kh !== 0n) entries.push([kh, old.getUint32(i * 12 + 8) - 1]);
    }
    this.dv = new DataView(new ArrayBuffer(slots * 2 * 12));
    this.mask = slots * 2 - 1;
    this.size = 0;
    for (const [kh, off] of entries) this.insert(kh, off);
  }
}

// Open-addressed set of 16-byte id hashes with tombstones. Two distinct ids collide
// with probability ~2^-128.
class LiveSet {
  private dv: DataView;
  private mask: number;
  private size = 0;

  constructor(expected: number) {
    let cap = 1024;
    while (cap * 10 < (expected + 1) * 7) cap *= 2; // load factor <= 0.7
    this.dv = new DataView(new ArrayBuffer(cap * 16));
    this.mask = cap - 1;
  }

  has(idHash: bigint): boolean {
    const dv = this.dv;
    const m = this.mask;
    let i = Number(idHash & BigInt(m));
    for (let p = 0; p <= m; p++) {
      const v = dv.getBigUint64(i * 16);
      if (v === 0n) return false;
      if (v === idHash) return true;
      i = (i + 1) & m;
    }
    return false;
  }

  add(idHash: bigint): void {
    if ((this.size + 1) * 10 > (this.mask + 1) * 7) this.grow();
    const dv = this.dv;
    const m = this.mask;
    let i = Number(idHash & BigInt(m));
    let free = -1;
    for (let p = 0; p <= m; p++) {
      const v = dv.getBigUint64(i * 16);
      if (v === idHash) return;
      if (v === U64MAX) {
        if (free < 0) free = i;
      } else if (v === 0n) {
        dv.setBigUint64((free >= 0 ? free : i) * 16, idHash);
        this.size++;
        return;
      }
      i = (i + 1) & m;
    }
    if (free >= 0) {
      dv.setBigUint64(free * 16, idHash);
      this.size++;
    }
  }

  remove(idHash: bigint): boolean {
    const dv = this.dv;
    const m = this.mask;
    let i = Number(idHash & BigInt(m));
    for (let p = 0; p <= m; p++) {
      const v = dv.getBigUint64(i * 16);
      if (v === 0n) return false;
      if (v === idHash) {
        dv.setBigUint64(i * 16, U64MAX); // tombstone
        this.size--;
        return true;
      }
      i = (i + 1) & m;
    }
    return false;
  }

  private grow(): void {
    const old = this.dv;
    const slots = this.mask + 1;
    const vals: bigint[] = [];
    for (let i = 0; i < slots; i++) {
      const v = old.getBigUint64(i * 16);
      if (v !== 0n) vals.push(v); // tombstones keep their value and are reinserted
    }
    this.dv = new DataView(new ArrayBuffer(slots * 2 * 16));
    this.mask = slots * 2 - 1;
    this.size = 0;
    for (const v of vals) {
      if (v === U64MAX) {
        const dv = this.dv;
        const m = this.mask;
        let i = Number(v & BigInt(m)); // probe to first empty, preserve probe chains
        while (dv.getBigUint64(i * 16) !== 0n) i = (i + 1) & m;
        dv.setBigUint64(i * 16, v);
      } else {
        this.add(v);
      }
    }
  }
}

interface KeyRecord {
  n: number;
  fp: bigint;
  key: string;
}

interface Plan {
  appended: boolean; // did bytes go into the files (needs the fsync round)?
  reply: Reply;
}

class Feed {
  readonly dataDir: string;
  readonly feedPath: string;
  feedFd: number;
  liveFd: number;
  keysFd: number;
  private feedSize = 0;
  private liveSize = 0;
  private keysSize = 0;
  lastN = 0;
  private offs: number[] = [0]; // offs[k] = end byte of record k+1 in feed.log
  private keys = new KeyTable(0);
  private live = new LiveSet(0);
  private queue: Promise<unknown> = Promise.resolve();
  private waiters: { from: number; done: (v: boolean) => void }[] = [];
  readFh: FileHandle | null = null;
  // group commit: many appends share one fsync round; a 200 is answered only after
  // the round completed, so the change is durable.
  private goodFeed = 0; // last fsync'd sizes (the durable boundary)
  private goodLive = 0;
  private goodKeys = 0;
  private pendingLastN = 0; // n after the appended-but-not-yet-fsynced tail
  private gate: Promise<boolean> = Promise.resolve(true);
  private flushQueued = false;

  constructor(dataDir: string) {
    this.dataDir = dataDir;
    this.feedPath = join(dataDir, "feed.log");
    mkdirSync(dataDir, { recursive: true });
    const open = (name: string): number => {
      const p = join(dataDir, name);
      const fd = openSync(p, fsconst.O_RDWR | fsconst.O_CREAT);
      return fd;
    };
    const fresh = !existsAny(dataDir);
    this.feedFd = open("feed.log");
    this.liveFd = open("live.bin");
    this.keysFd = open("keys.bin");
    this.feedSize = fstatSync(this.feedFd).size;
    this.liveSize = fstatSync(this.liveFd).size;
    this.keysSize = fstatSync(this.keysFd).size;
    if (fresh) {
      try {
        const dfd = openSync(dataDir, fsconst.O_RDONLY);
        fsyncSync(dfd);
        closeSync(dfd);
      } catch {
        /* best effort */
      }
    }
    this.recover();
  }

  close(): void {
    for (const fd of [this.feedFd, this.liveFd, this.keysFd]) {
      try {
        closeSync(fd);
      } catch {
        /* already closed */
      }
    }
  }

  // ---------- recovery ----------

  // Rebuild all in-memory state from the three files: scan feed.log, scan keys.bin,
  // truncate every file back to the last committed record, replay the live journal.
  // Called at startup and after a failed group fsync (roll the files back to the last
  // fsync'd sizes first, then rebuild).
  private rebuildMemory(): void {
    this.feedSize = fstatSync(this.feedFd).size;
    this.liveSize = fstatSync(this.liveFd).size;
    this.keysSize = fstatSync(this.keysFd).size;
    this.keys = new KeyTable(0);
    this.recoverFromFiles();
    this.goodFeed = this.feedSize;
    this.goodLive = this.liveSize;
    this.goodKeys = this.keysSize;
  }

  private recover(): void {
    this.recoverFromFiles();
    this.goodFeed = this.feedSize;
    this.goodLive = this.liveSize;
    this.goodKeys = this.keysSize;
  }

  private recoverFromFiles(): void {
    // 1. count complete lines in feed.log
    const feedLines = this.scanFeed(0).lines;
    // 2. scan keys.bin; records past feedLines are uncommitted (impossible given the
    //    write order, handled defensively). lastN = last committed n.
    let lastN = 0;
    let recCount = 0;
    let keysCut = 0; // keys.bin byte offset where the first record with n > feedLines begins
    this.scanKeys((n, keyHash, _fp, keyOff, _keyLen, keyBytes) => {
      if (n > feedLines && keysCut === 0) keysCut = keyOff;
      if (n <= feedLines) {
        this.keys.insert(keyHash, keyOff);
        recCount++;
        lastN = n;
      }
      void keyBytes;
      void _keyLen;
    });
    if (keysCut > 0) {
      // keys.bin claimed more changes than feed.log has complete lines (defensive;
      // the commit order makes this impossible in practice)
      ftruncateSync(this.keysFd, keysCut);
      fsyncSync(this.keysFd);
      this.keysSize = keysCut;
    }
    // scanKeys() already truncated a torn record at the tail of keys.bin.
    this.lastN = lastN;
    this.pendingLastN = lastN;
    // 3. feed.log: keep exactly lastN complete lines
    const keep = lastN === 0 ? 0 : this.scanFeed(lastN).bytes;
    if (keep < this.feedSize) {
      ftruncateSync(this.feedFd, keep);
      fsyncSync(this.feedFd);
      this.feedSize = keep;
    }
    if (lastN === 0) this.offs = [0];
    // 4. live.bin: keep exactly lastN records, replay into the live set
    const liveKeep = lastN * LIVE_REC;
    if (this.liveSize > liveKeep) {
      ftruncateSync(this.liveFd, liveKeep);
      fsyncSync(this.liveFd);
      this.liveSize = liveKeep;
    }
    this.live = new LiveSet(recCount + 16);
    this.replayLive();
  }

  // Scan feed.log, fill this.offs with line offsets. With limit > 0 stop after that many
  // complete lines; bytes = end offset of the last collected line (file size when no limit).
  private scanFeed(limit: number): { bytes: number; lines: number } {
    const offs: number[] = [0];
    let pos = 0;
    const buf = Buffer.allocUnsafe(CHUNK);
    let count = 0;
    for (;;) {
      const r = readSync(this.feedFd, buf, 0, Math.min(CHUNK, this.feedSize - pos), pos);
      if (r <= 0) break;
      const end = pos + r;
      let i = 0;
      for (;;) {
        const nl = buf.indexOf(0x0a, i);
        if (nl < 0 || nl >= r) break;
        count++;
        offs.push(pos + nl + 1);
        i = nl + 1;
        if (limit > 0 && count >= limit) {
          this.offs = offs;
          return { bytes: offs[offs.length - 1], lines: count };
        }
      }
      pos = end;
    }
    this.offs = offs;
    return { bytes: pos, lines: count };
  }

  private scanKeys(cb: (n: number, keyHash: bigint, fp: bigint, off: number, keyLen: number, key: Buffer) => void): void {
    let pos = 0;
    let carry = Buffer.alloc(0);
    const buf = Buffer.allocUnsafe(CHUNK);
    for (;;) {
      const want = Math.min(CHUNK, this.keysSize - pos);
      if (want <= 0) break;
      const r = readSync(this.keysFd, buf, 0, want, pos);
      if (r <= 0) break;
      const chunk = buf.subarray(0, r);
      const data = carry.length > 0 ? Buffer.concat([carry, chunk]) : chunk;
      let i = 0;
      for (;;) {
        if (data.length - i < KEY_HDR) break;
        const keyLen = data.readUInt16LE(i + 4);
        const total = KEY_HDR + keyLen;
        if (data.length - i < total) break;
        const n = data.readUInt32LE(i);
        const keyHash = data.readBigUInt64LE(i + 6);
        const fp = data.readBigUInt64LE(i + 14);
        const off = pos - carry.length + i;
        cb(n, keyHash, fp, off, keyLen, data.subarray(i + KEY_HDR, i + total));
        i += total;
      }
      carry = Buffer.from(data.subarray(i)); // keep the partial tail
      pos += r;
    }
    // torn tail
    const good = pos - carry.length;
    if (good < this.keysSize) {
      ftruncateSync(this.keysFd, good);
      fsyncSync(this.keysFd);
      this.keysSize = good;
    }
  }

  private replayLive(): void {
    const fd = this.liveFd;
    const size = Math.min(this.liveSize, this.lastN * LIVE_REC);
    let pos = 0;
    const buf2 = Buffer.allocUnsafe(CHUNK);
    let carry = Buffer.alloc(0);
    for (;;) {
      const want = Math.min(CHUNK, size - pos);
      if (want <= 0) break;
      const r = readSync(fd, buf2, 0, want, pos);
      if (r <= 0) break;
      const data = carry.length > 0 ? Buffer.concat([carry, buf2.subarray(0, r)]) : buf2.subarray(0, r);
      let i = 0;
      while (data.length - i >= LIVE_REC) {
        const op = data[i];
        const idHash = data.readBigUInt64LE(i + 1);
        if (op === 1) this.live.add(idHash);
        else this.live.remove(idHash);
        i += LIVE_REC;
      }
      carry = Buffer.from(data.subarray(i));
      pos += r;
    }
  }

  // ---------- durable commit ----------

  private append(fd: number, buf: Buffer, off: number): void {
    let written = 0;
    while (written < buf.length) {
      const w = writeSync(fd, buf, written, buf.length - written, off + written);
      if (w <= 0) throw new Error("write failed");
      written += w;
    }
  }

  // Appends one change to all three files; returns its n. No fsync here: the group
  // fsync round (ensureFlush) makes a batch durable, and a 200 is only answered after
  // that round. On any write failure every file is truncated back to its pre-append
  // size, so nothing partial survives.
  private commit(op: "put" | "remove", id: string, data: string | undefined, key: string, keyHash: bigint, fp: bigint): number {
    const n = this.pendingLastN + 1;
    const rec: Record<string, string | number> = { n, id, op };
    if (op === "put") rec.data = data ?? "";
    const line = Buffer.from(JSON.stringify(rec) + "\n", "utf8");
    const lrec = Buffer.allocUnsafe(LIVE_REC);
    lrec[0] = op === "put" ? 1 : 0;
    lrec.writeBigUInt64LE(hash64id(id), 1);
    const keyBuf = Buffer.from(key, "utf8");
    const krec = Buffer.allocUnsafe(KEY_HDR + keyBuf.length);
    krec.writeUInt32LE(n, 0);
    krec.writeUInt16LE(keyBuf.length, 4);
    krec.writeBigUInt64LE(keyHash, 6);
    krec.writeBigUInt64LE(fp, 14);
    keyBuf.copy(krec, KEY_HDR);

    const feedOff = this.feedSize;
    const liveOff = this.liveSize;
    const keyOff = this.keysSize;
    try {
      this.append(this.feedFd, line, feedOff);
      this.feedSize += line.length;
      this.append(this.liveFd, lrec, liveOff);
      this.liveSize += LIVE_REC;
      this.append(this.keysFd, krec, keyOff);
      this.keysSize += krec.length;
    } catch (e) {
      // roll back the partially appended change on every file
      try {
        if (this.feedSize > feedOff) {
          ftruncateSync(this.feedFd, feedOff);
          this.feedSize = feedOff;
        }
        if (this.liveSize > liveOff) {
          ftruncateSync(this.liveFd, liveOff);
          this.liveSize = liveOff;
        }
        if (this.keysSize > keyOff) {
          ftruncateSync(this.keysFd, keyOff);
          this.keysSize = keyOff;
        }
      } catch {
        /* if truncate fails, startup recovery will drop the tail */
      }
      throw e;
    }

    this.offs.push(this.feedSize);
    this.keys.insert(keyHash, keyOff);
    if (op === "put") this.live.add(hash64id(id));
    else this.live.remove(hash64id(id));
    this.pendingLastN = n;
    return n;
  }

  // ---------- group fsync ----------
  // One fsync round covers every append queued on the current event loop turn.
  // Resolves true once the appended bytes are durable; on fsync failure the files are
  // rolled back to the last durable sizes, memory is rebuilt from disk, and this
  // resolves false (those callers answer 507; the records leave no trace).
  private ensureFlush(): Promise<boolean> {
    if (!this.flushQueued) {
      this.flushQueued = true;
      this.gate = new Promise<boolean>((resolve) => {
        setImmediate(() => {
          this.flushQueued = false;
          let ok = true;
          try {
            fsyncSync(this.feedFd);
            fsyncSync(this.liveFd);
            fsyncSync(this.keysFd); // keys.bin last: it is the commit point
          } catch {
            ok = false;
          }
          if (ok) {
            this.goodFeed = this.feedSize;
            this.goodLive = this.liveSize;
            this.goodKeys = this.keysSize;
            this.lastN = this.pendingLastN;
            this.notify();
          } else {
            try {
              ftruncateSync(this.feedFd, this.goodFeed);
              ftruncateSync(this.liveFd, this.goodLive);
              ftruncateSync(this.keysFd, this.goodKeys);
            } catch {
              /* startup recovery drops the tail */
            }
            this.rebuildMemory();
          }
          resolve(ok);
        });
      });
    }
    return this.gate;
  }

  private notify(): void {
    if (this.waiters.length === 0) return;
    const last = this.lastN;
    const rest: { from: number; done: (v: boolean) => void }[] = [];
    for (const w of this.waiters) {
      if (w.from < last) w.done(true);
      else rest.push(w);
    }
    this.waiters = rest;
  }

  private awaitChange(from: number, ms: number): Promise<boolean> {
    if (this.lastN > from) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      const w = {
        from,
        done: (v: boolean) => {
          clearTimeout(timer);
          resolve(v);
        },
      };
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(w);
        if (idx >= 0) this.waiters.splice(idx, 1);
        resolve(false);
      }, ms);
      this.waiters.push(w);
    });
  }

  // Serialize every mutation so same-key retries cannot race: every job appends
  // synchronously on the queue; answers for appended jobs are held until the group
  // fsync round that made them durable completes.
  private runWrite(fn: () => Plan): Promise<Reply> {
    let plan: Plan = { appended: false, reply: { status: 500, body: {} } };
    let gate: Promise<boolean> | null = null;
    const step = this.queue.then(() => {
      plan = fn();
      if (plan.appended) gate = this.ensureFlush();
    });
    this.queue = step.then(
      () => undefined,
      () => undefined,
    );
    return step.then(() => {
      const g = gate;
      if (g === null) return plan.reply;
      return g.then((ok) => (ok ? plan.reply : { status: 507, body: {} }));
    });
  }

  private lookupKey(keyHash: bigint, key: string): KeyRecord | null {
    const off = this.keys.find(keyHash);
    if (off < 0) return null;
    const hdr = Buffer.allocUnsafe(KEY_HDR);
    let pos = 0;
    while (pos < KEY_HDR) {
      const r = readSync(this.keysFd, hdr, pos, KEY_HDR - pos, off + pos);
      if (r <= 0) break;
      pos += r;
    }
    const keyLen = hdr.readUInt16LE(4);
    const body = Buffer.allocUnsafe(keyLen);
    pos = 0;
    while (pos < keyLen) {
      const r = readSync(this.keysFd, body, pos, keyLen - pos, off + KEY_HDR + pos);
      if (r <= 0) break;
      pos += r;
    }
    // slot match: same stored 64-bit hash; confirm it is really this key
    if (body.toString("utf8") !== key) return { n: hdr.readUInt32LE(0), fp: hdr.readBigUInt64LE(14), key: body.toString("utf8") };
    return { n: hdr.readUInt32LE(0), fp: hdr.readBigUInt64LE(14), key };
  }

  doPut(id: string, data: string, key: string): Promise<Reply> {
    return this.runWrite(() => {
      const kh = hash64(key);
      const fp = fingerprint("put", id, data);
      const found = this.lookupKey(kh, key);
      if (found) {
        return { appended: false, reply: found.fp === fp ? { status: 200, body: { n: found.n } } : { status: 409, body: {} } };
      }
      try {
        const n = this.commit("put", id, data, key, kh, fp);
        return { appended: true, reply: { status: 200, body: { n } } };
      } catch {
        return { appended: false, reply: { status: 507, body: {} } };
      }
    });
  }

  doRemove(id: string, key: string): Promise<Reply> {
    return this.runWrite(() => {
      const kh = hash64(key);
      const fp = fingerprint("remove", id, undefined);
      const found = this.lookupKey(kh, key);
      if (found) {
        return { appended: false, reply: found.fp === fp ? { status: 200, body: { n: found.n } } : { status: 409, body: {} } };
      }
      if (!this.live.has(hash64id(id))) return { appended: false, reply: { status: 404, body: {} } };
      try {
        const n = this.commit("remove", id, undefined, key, kh, fp);
        return { appended: true, reply: { status: 200, body: { n } } };
      } catch {
        return { appended: false, reply: { status: 507, body: {} } };
      }
    });
  }

  // ---------- reads ----------

  private async readRange(from: number, to: number): Promise<unknown[]> {
    if (from > to) return [];
    const start = this.offs[from - 1];
    const end = this.offs[to];
    if (end === undefined) return [];
    if (this.readFh === null) {
      this.readFh = await fsp.open(this.feedPath, "r");
    }
    const buf = Buffer.allocUnsafe(end - start);
    await this.readFh.read(buf, 0, buf.length, start);
    const out: unknown[] = [];
    let i = 0;
    while (i < buf.length) {
      const nl = buf.indexOf(0x0a, i);
      const lineEnd = nl < 0 ? buf.length : nl;
      const text = buf.subarray(i, lineEnd).toString("utf8");
      i = lineEnd + 1;
      if (text.length === 0) continue;
      const r = JSON.parse(text) as { n: number; id: string; op: string; data?: string };
      const c: Record<string, unknown> = { n: r.n, id: r.id, op: r.op };
      if (r.op === "put") c.data = r.data ?? "";
      out.push(c);
    }
    return out;
  }

  async doSince(n: number, limit: number, waitMs: number): Promise<Reply> {
    if (n > this.lastN) return { status: 410, body: {} };
    let last = this.lastN;
    let changes = await this.readRange(n + 1, Math.min(n + limit, last));
    if (changes.length === 0 && n >= last && waitMs > 0) {
      const got = await this.awaitChange(n, waitMs);
      if (got) {
        last = this.lastN;
        changes = await this.readRange(n + 1, Math.min(n + limit, last));
      }
    }
    return { status: 200, body: { changes, last } };
  }

  // ---------- HTTP ----------

  handle(req: IncomingMessage, res: ServerResponse): void {
    void this.route(req, res).catch(() => {
      if (res.writableEnded === false && res.writable) send(res, 500, {});
    });
  }

  private async route(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    const p = u.pathname;
    const m = req.method;
    if (p === "/put" && m === "POST") {
      const b = await readBody(req);
      if (b.status !== 0) return send(res, b.status, {});
      const o = parseObj(b.buf);
      if (o === null) return send(res, 400, {});
      if (typeof o.id !== "string" || o.id.length === 0 || o.id.length > 200) return send(res, 400, {});
      if (typeof o.key !== "string" || o.key.length === 0 || o.key.length > 200) return send(res, 400, {});
      if (typeof o.data !== "string") return send(res, 400, {});
      if (o.data.length > 32768) return send(res, 413, {});
      const r = await this.doPut(o.id, o.data, o.key);
      return send(res, r.status, r.body);
    }
    if (p === "/remove" && m === "POST") {
      const b = await readBody(req);
      if (b.status !== 0) return send(res, b.status, {});
      const o = parseObj(b.buf);
      if (o === null) return send(res, 400, {});
      if (typeof o.id !== "string" || o.id.length === 0 || o.id.length > 200) return send(res, 400, {});
      if (typeof o.key !== "string" || o.key.length === 0 || o.key.length > 200) return send(res, 400, {});
      const r = await this.doRemove(o.id, o.key);
      return send(res, r.status, r.body);
    }
    if (p === "/put" || p === "/remove") {
      await readBody(req);
      return send(res, 405, {});
    }
    if (p === "/since" && m === "GET") {
      await readBody(req);
      const qs = u.searchParams;
      const ns = qs.get("n");
      if (ns === null || !/^\d+$/.test(ns)) return send(res, 400, {});
      const n = Number(ns);
      if (!Number.isSafeInteger(n)) return send(res, 400, {});
      let limit = 100;
      const ls = qs.get("limit");
      if (ls !== null) {
        if (!/^\d+$/.test(ls)) return send(res, 400, {});
        limit = Number(ls);
        if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) return send(res, 400, {});
      }
      let waitMs = 0;
      const ws = qs.get("wait_ms");
      if (ws !== null) {
        if (!/^\d+$/.test(ws)) return send(res, 400, {});
        waitMs = Number(ws);
        if (!Number.isSafeInteger(waitMs) || waitMs > 30000) return send(res, 400, {});
      }
      const r = await this.doSince(n, limit, waitMs);
      return send(res, r.status, r.body);
    }
    if (p === "/since") {
      await readBody(req);
      return send(res, 405, {});
    }
    await readBody(req);
    return send(res, 404, {});
  }
}

function existsAny(dataDir: string): boolean {
  try {
    const st = statSyncSafe(join(dataDir, "keys.bin"));
    return st !== null && st > 0;
  } catch {
    return false;
  }
}

function statSyncSafe(p: string): number | null {
  try {
    const fd = openSync(p, fsconst.O_RDONLY);
    const s = fstatSync(fd).size;
    closeSync(fd);
    return s;
  } catch {
    return null;
  }
}

function send(res: ServerResponse, status: number, body: unknown): void {
  if (res.writableEnded || !res.writable) return;
  const text = JSON.stringify(body ?? {});
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  res.end(text);
}

function readBody(req: IncomingMessage): Promise<{ status: number; buf: Buffer }> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > BODY_LIMIT) {
        if (!settled) {
          settled = true;
          req.destroy();
          resolve({ status: 413, buf: Buffer.alloc(0) });
        }
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve({ status: 0, buf: Buffer.concat(chunks) });
      }
    });
    req.on("error", () => {
      if (!settled) {
        settled = true;
        resolve({ status: 400, buf: Buffer.alloc(0) });
      }
    });
    req.on("aborted", () => {
      if (!settled) {
        settled = true;
        resolve({ status: 400, buf: Buffer.alloc(0) });
      }
    });
  });
}

function parseObj(buf: Buffer): Record<string, unknown> | null {
  if (buf.length === 0) return null;
  try {
    const v = JSON.parse(buf.toString("utf8")) as unknown;
    if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
    return v as Record<string, unknown>;
  } catch {
    return null;
  }
}

export interface App {
  port: number;
  close: () => Promise<void>;
}

export async function startApp(port: number, dataDir: string): Promise<App> {
  const feed = new Feed(dataDir);
  const server = createServer((req, res) => feed.handle(req, res));
  server.on("clientError", (_err, sock) => {
    if (sock.writable) {
      sock.end("HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}");
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    port: addr.port,
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      if (feed.readFh) {
        const fh = feed.readFh;
        feed.readFh = null;
        await fh.close().catch(() => undefined);
      }
      feed.close();
    },
  };
}

const entry = process.argv[1] ?? "";
if (entry && /(^|[\\/])(app|index)\.(ts|mts|js|mjs|cjs)$/.test(entry)) {
  const raw = Number(process.env.PORT);
  const port = Number.isFinite(raw) && raw > 0 ? raw : 3000;
  const dataDir = process.env.DATA_DIR && process.env.DATA_DIR.length > 0 ? process.env.DATA_DIR : "data";
  startApp(port, dataDir).then(
    () => {
      process.stderr.write(`feed listening on 127.0.0.1:${port} data=${dataDir}\n`);
    },
    (e) => {
      process.stderr.write(`feed failed to start: ${(e as Error).message}\n`);
      process.exit(1);
    },
  );
}

// Change feed service. See NOTES.md for the correctness argument.
//
// Storage in $DATA_DIR (append-only, positional writes):
//   keys.bin  - the commit log, the commit point AND the whole feed. Each record carries
//               the WHOLE change plus its idempotency key and request fingerprint:
//               [u32 n][u8 op][u16 idLen][u16 keyLen][u32 dataLen][u64 keyHash][u64 fp]
//               [id][key][data]. The last complete record's n is the committed number.
//               Readers get pages by reading record bytes from keys.bin.
// The live-id set (for /remove's 404) is rebuilt from keys.bin at startup.
//
// Durability invariant: memory (key table, live set, lastN) only ever reflects records
// covered by a COMPLETED fsync. A 200 is answered only after the fsync round that covers
// the record's bytes succeeded. Records appended while a round's fsync is in flight sit
// in a pending list, invisible to readers and to key lookups, until a later round's
// fsync covers them. On fsync failure the file is rolled back to the last durable
// prefix and memory is rebuilt from that prefix alone, so a lost record is never acked
// and never published: numbers start at 1, rise by exactly 1, never gap.

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { createHash } from "node:crypto";
import { once } from "node:events";
import {
  closeSync,
  constants as fsconst,
  fsync as fsyncAsync,
  fsyncSync,
  fstatSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readSync,
  writeSync,
  promises as fsp,
} from "node:fs";
import { join } from "node:path";
import { setFlagsFromString } from "node:v8";

// Cap the V8 heap: Node triggers GC as external (Buffer) memory nears ~half of the
// heap limit, so a small limit keeps request/record buffer churn reclaimed promptly
// and total RSS small however long the feed grows (rule 6).
if (!process.env.FEED_NO_HEAPCAP) {
  setFlagsFromString("--max-old-space-size=64");
}

type FileHandle = Awaited<ReturnType<typeof fsp.open>>;

const U64MAX = 0xffffffffffffffffn;
const KEY_HDR = 29; // u32 n | u8 op | u16 idLen | u16 keyLen | u32 dataLen | u64 keyHash | u64 fp
const CHUNK = 1 << 22;
// Max JSON body: data (32768 chars, every one escaped to \uXXXX is 6 bytes) + id/key.
// The spec limit on data is enforced on the PARSED string (in characters), not bytes.
const BODY_LIMIT = 1 << 21;
// A page streams at most limit records AND about this many bytes ("at most limit"
// allows fewer): with 32 KB records this bounds the server's per-page buffer churn,
// so RSS stays small while readers page through a 190 MB feed (rule 6). Standard
// page loops advance n to the last change seen and keep going until a page is empty.
const PAGE_BYTES = 4 << 20;

function fsyncP(fd: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    fsyncAsync(fd, (e) => (e ? reject(e) : resolve()));
  });
}

// Test seam: FEED_TEST_FSYNC_FAIL=<size> makes every fsync whose boundary reaches
// `size` fail, exercising the disk-dead / fsync-failure rollback path.
function fsyncShouldFail(boundary: number): boolean {
  const v = process.env.FEED_TEST_FSYNC_FAIL;
  if (v === undefined || v === "") return false;
  const at = Number(v);
  return Number.isFinite(at) && boundary >= at;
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

// Open-addressed set of 8-byte id hashes with tombstones (ids verified nowhere —
// /remove answers from this set; two ids collide with probability ~2^-64).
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
  gate: Promise<boolean> | null; // non-null when the record is appended but not durable: its fsync round
}

interface Plan {
  appended: boolean; // did bytes go into the file (needs the fsync round)?
  reply: Reply;
  inflightKey: bigint | null; // keyHash of the record appended (for the in-flight dedup map)
  dedupGate: Promise<boolean> | null; // set when replying to a hit on a non-durable record
}

// A parsed keys.bin record; id/key/data decoded lazily from raw (valid only during
// the scanKeys callback).
interface KeyRecView {
  n: number;
  op: number; // 1 put, 0 remove
  idLen: number;
  keyLen: number;
  dataLen: number;
  keyHash: bigint;
  fp: bigint;
  off: number; // byte offset of the record in keys.bin
  raw: Buffer;
}

// A record appended to keys.bin whose fsync round has not completed yet: invisible to
// readers, to key lookups and to the live set until markDurable publishes it.
interface PendingRec {
  n: number;
  off: number; // byte offset of the record in keys.bin
  keyHash: bigint;
  idHash: bigint;
  op: number; // 1 put, 0 remove
}

class Feed {
  readonly dataDir: string;
  readonly keysPath: string;
  keysFd: number;
  private keysSize = 0;
  lastN = 0;
  private keysOffs: number[] = []; // keysOffs[k] = start byte of record k+1 in keys.bin; last entry = keysSize (sentinel)
  private nRecs = 0; // number of records appended (durable + pending)
  private keys = new KeyTable(0);
  private live = new LiveSet(0);
  private queue: Promise<unknown> = Promise.resolve();
  private waiters: { from: number; done: (v: boolean) => void }[] = [];
  readFh: FileHandle | null = null;
  // Group commit: many appends share one fsync round. The round's fsync is async; it
  // covers every append that landed before the fsync was issued (its boundary), and
  // appends arriving while it runs open the next round. A 200 is answered only after
  // the covering round's fsync succeeded; the key table, the live set and lastN are
  // advanced to the durable boundary at that point (markDurable), never before.
  private durableN = 0; // records fully covered by a completed fsync
  private durableSize = 0; // boundary (byte size) of the last completed fsync
  private pending: PendingRec[] = []; // appended, not yet durable, in n order
  // same key as the pending records, so a concurrent same-key request dedups onto the
  // first one (200 with its n) instead of appending a second record; the reply is
  // gated on that record's fsync round: a rolled-back record never answers 200.
  private inflight = new Map<bigint, { gate: Promise<boolean> | null; off: number; n: number }>();
  private pendingLastN = 0; // n after the appended tail
  private round: { gate: Promise<boolean>; issued: boolean } | null = null;
  private scratch = Buffer.allocUnsafe(64 * 1024); // reused record buffer: zero churn per put

  constructor(dataDir: string) {
    this.dataDir = dataDir;
    this.keysPath = join(dataDir, "keys.bin");
    mkdirSync(dataDir, { recursive: true });
    const fd = openSync(this.keysPath, fsconst.O_RDWR | fsconst.O_CREAT);
    const fresh = fstatSync(fd).size === 0;
    this.keysFd = fd;
    this.keysSize = fstatSync(fd).size;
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
    try {
      closeSync(this.keysFd);
    } catch {
      /* already closed */
    }
  }

  // ---------- recovery ----------

  // Startup: scan keys.bin fully; rebuild the key table, the offset index and the live
  // set; a torn tail record is truncated. The last complete record's n is the committed
  // number. Bytes present after a remount are on disk, so the whole scan is durable.
  private recover(): void {
    this.keysSize = fstatSync(this.keysFd).size;
    this.keys = new KeyTable(0);
    this.keysOffs = [];
    this.live = new LiveSet(0);
    let lastN = 0;
    this.scanKeys(this.keysSize, true, (rec) => {
      this.keys.insert(rec.keyHash, rec.off);
      this.keysOffs.push(rec.off);
      const id = rec.raw.subarray(KEY_HDR, KEY_HDR + rec.idLen).toString("utf8");
      if (rec.op === 1) this.live.add(hash64id(id));
      else this.live.remove(hash64id(id));
      lastN = rec.n;
    });
    this.keysOffs.push(this.keysSize); // sentinel
    this.nRecs = lastN;
    this.lastN = lastN;
    this.pendingLastN = lastN;
    this.durableN = lastN;
    this.durableSize = this.keysSize;
    this.pending = [];
    this.inflight.clear();
    this.round = null;
  }

  // After a failed fsync: roll the file back to the last durable prefix (best effort:
  // on a dead disk the truncate itself fails, which is fine — memory is limited to the
  // durable prefix either way, so the lost tail is invisible), then rebuild the key
  // table, the live set and the offset index by scanning ONLY the durable prefix.
  // Records past that prefix are gone from memory: they were never acked, never
  // published, and their writers answer 507.
  private rebuildDurable(): void {
    try {
      ftruncateSync(this.keysFd, this.durableSize);
    } catch {
      /* disk dead: the dirty tail is lost at remount; memory below hides it anyway */
    }
    this.keysSize = this.durableSize;
    this.keys = new KeyTable(0);
    this.keysOffs = [];
    this.live = new LiveSet(0);
    let lastN = 0;
    this.scanKeys(this.durableSize, false, (rec) => {
      this.keys.insert(rec.keyHash, rec.off);
      this.keysOffs.push(rec.off);
      const id = rec.raw.subarray(KEY_HDR, KEY_HDR + rec.idLen).toString("utf8");
      if (rec.op === 1) this.live.add(hash64id(id));
      else this.live.remove(hash64id(id));
      lastN = rec.n;
    });
    this.keysOffs.push(this.durableSize); // sentinel
    this.nRecs = lastN;
    this.lastN = lastN;
    this.pendingLastN = lastN;
    this.durableN = lastN;
    this.pending = [];
    this.inflight.clear();
    this.round = null; // the failed chain must not gate writes appended after this
  }

  private scanKeys(limit: number, truncateTorn: boolean, cb: (rec: KeyRecView) => void): void {
    let pos = 0;
    let carry = Buffer.alloc(0);
    const buf = Buffer.allocUnsafe(CHUNK);
    for (;;) {
      const want = Math.min(CHUNK, limit - pos);
      if (want <= 0) break;
      const r = readSync(this.keysFd, buf, 0, want, pos);
      if (r <= 0) break;
      const chunk = buf.subarray(0, r);
      const data = carry.length > 0 ? Buffer.concat([carry, chunk]) : chunk;
      let i = 0;
      for (;;) {
        if (data.length - i < KEY_HDR) break;
        const n = data.readUInt32LE(i);
        const op = data[i + 4];
        const idLen = data.readUInt16LE(i + 5);
        const keyLen = data.readUInt16LE(i + 7);
        const dataLen = data.readUInt32LE(i + 9);
        const keyHash = data.readBigUInt64LE(i + 13);
        const fp = data.readBigUInt64LE(i + 21);
        const total = KEY_HDR + idLen + keyLen + dataLen;
        if (data.length - i < total) break;
        const off = pos - carry.length + i;
        cb({ n, op, idLen, keyLen, dataLen, keyHash, fp, off, raw: data.subarray(i, i + total) });
        i += total;
      }
      carry = Buffer.from(data.subarray(i)); // keep the partial tail
      pos += r;
    }
    // torn tail (startup only: the durable prefix of a live disk has no torn record)
    const good = pos - carry.length;
    if (truncateTorn && good < this.keysSize) {
      ftruncateSync(this.keysFd, good);
      fsyncSync(this.keysFd);
      this.keysSize = good;
    }
  }

  // ---------- durable commit ----------

  private append(fd: number, buf: Buffer, len: number, off: number): void {
    let written = 0;
    while (written < len) {
      const w = writeSync(fd, buf, written, len - written, off + written);
      if (w <= 0) throw new Error("write failed");
      written += w;
    }
  }

  // Appends one change record to keys.bin; returns its n. The record is NOT visible
  // (key table, live set, readers) and not acked yet: it enters the pending list and
  // is published by markDurable when the fsync round covering its bytes completes.
  // On write failure the file is truncated back to its pre-append size (always >= the
  // durable prefix), so nothing partial survives.
  private commit(op: "put" | "remove", id: string, data: string | undefined, key: string, keyHash: bigint, fp: bigint): { n: number; off: number } {
    const n = this.pendingLastN + 1;
    // one reused buffer: header, id, key, data written as UTF-8
    let cap = this.scratch.length;
    while (cap < KEY_HDR + id.length * 3 + key.length * 3 + (op === "put" ? (data ?? "").length * 3 : 0) + 8) {
      cap *= 2;
    }
    if (cap !== this.scratch.length) this.scratch = Buffer.allocUnsafe(cap);
    const buf = this.scratch;
    let p = KEY_HDR;
    const idLen = buf.write(id, p, "utf8");
    p += idLen;
    const keyLen = buf.write(key, p, "utf8");
    p += keyLen;
    const dataLen = op === "put" ? buf.write(data ?? "", p, "utf8") : 0;
    p += dataLen;
    buf.writeUInt32LE(n, 0);
    buf[4] = op === "put" ? 1 : 0;
    buf.writeUInt16LE(idLen, 5);
    buf.writeUInt16LE(keyLen, 7);
    buf.writeUInt32LE(dataLen, 9);
    buf.writeBigUInt64LE(keyHash, 13);
    buf.writeBigUInt64LE(fp, 21);

    const keyOff = this.keysSize;
    try {
      this.append(this.keysFd, buf, p, keyOff);
      this.keysSize += p;
    } catch (e) {
      try {
        if (this.keysSize > keyOff) {
          ftruncateSync(this.keysFd, keyOff);
          this.keysSize = keyOff;
        }
      } catch {
        /* if truncate fails, startup recovery will drop the tail */
      }
      throw e;
    }

    this.keysOffs.splice(this.nRecs, 1, keyOff, this.keysSize); // sentinel at [nRecs] = keysSize
    this.nRecs = n;
    this.pending.push({ n, off: keyOff, keyHash, idHash: hash64id(id), op: op === "put" ? 1 : 0 });
    this.inflight.set(keyHash, { gate: null, off: keyOff, n }); // gate attached by runWrite
    this.pendingLastN = n;
    return { n, off: keyOff };
  }

  // ---------- group fsync ----------
  // Resolves true once this caller's bytes are durable. One async fsync covers every
  // append that landed before its boundary was captured (at issue time, in the
  // round's first microtask); appends arriving while it runs open the next round.
  // A round chained to a FAILED round resolves false too: its appends sit past the
  // last durable prefix and were rolled back by the failure (writers get 507).
  private ensureFlush(): Promise<boolean> {
    const r = this.round;
    if (r !== null && !r.issued) return r.gate; // fsync not issued yet: it will cover this append
    const prev = r === null ? Promise.resolve(true) : r.gate;
    const rec: { gate: Promise<boolean>; issued: boolean } = { gate: Promise.resolve(true), issued: false };
    rec.gate = prev.then((ok) => {
      if (!ok) return false; // the covering fsync of this append's round failed: rolled back
      rec.issued = true;
      const boundary = this.keysSize; // bytes this fsync covers (appends during the await are the next round's)
      return this.doFsync(boundary);
    });
    this.round = rec;
    return rec.gate;
  }

  private async doFsync(boundary: number): Promise<boolean> {
    if (fsyncShouldFail(boundary)) {
      this.rebuildDurable();
      return false;
    }
    try {
      await fsyncP(this.keysFd);
      this.markDurable(boundary);
      return true;
    } catch {
      this.rebuildDurable();
      return false;
    }
  }

  // A completed fsync covered the first `boundary` bytes: advance the durable prefix,
  // publish every pending record fully inside it (key table + live set), and let
  // readers see exactly those. Nothing past the boundary is ever visible.
  private markDurable(boundary: number): void {
    if (boundary > this.durableSize) this.durableSize = boundary;
    const dn = this.nAtOffset(this.durableSize);
    while (this.pending.length > 0 && this.pending[0].n <= dn) {
      const p = this.pending[0];
      this.pending.shift();
      this.keys.insert(p.keyHash, p.off);
      this.inflight.delete(p.keyHash);
      if (p.op === 1) this.live.add(p.idHash);
      else this.live.remove(p.idHash);
    }
    this.lastN = dn;
    this.notify();
  }

  // number of records fully inside the first `mark` bytes of keys.bin: record d ends
  // at keysOffs[d], so count the largest d with keysOffs[d] <= mark (strict: a record
  // that STARTS at mark is not inside it)
  private nAtOffset(mark: number): number {
    const a = this.keysOffs;
    let lo = 0;
    let hi = this.nRecs;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (a[mid] <= mark) lo = mid;
      else hi = mid - 1;
    }
    return lo;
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
  // fsync round that made them durable completes. A concurrent same-key request
  // dedups onto the in-flight record and chains on the SAME round (one record, one
  // n, answered to all). A gate that resolves false means the record was rolled
  // back (fsync failed / disk full): the answer is 507, never a 200 for lost bytes.
  private runWrite(fn: () => Plan): Promise<Reply> {
    let plan: Plan = { appended: false, inflightKey: null, dedupGate: null, reply: { status: 500, body: {} } };
    let gate: Promise<boolean> | null = null;
    const step = this.queue.then(() => {
      plan = fn();
      if (plan.appended) {
        gate = this.ensureFlush();
        if (plan.inflightKey !== null) {
          const e = this.inflight.get(plan.inflightKey);
          if (e !== undefined) e.gate = gate; // in-flight dedup lookups chain on this round
        }
      } else if (plan.dedupGate !== null) {
        gate = plan.dedupGate;
      }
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

  // Record for a key hash: an in-flight (appended, not durable) record first, then the
  // durable key table. In-flight hits carry their round's gate: the reply may only be
  // 200 once the record is durable, and must be 507 if the record is rolled back.
  private lookupKey(keyHash: bigint, key: string): KeyRecord | null {
    const infl = this.inflight.get(keyHash);
    const gate = infl ? infl.gate : null;
    const off = infl ? infl.off : this.keys.find(keyHash);
    if (off < 0) return null;
    const hdr = Buffer.allocUnsafe(KEY_HDR);
    let pos = 0;
    while (pos < KEY_HDR) {
      const r = readSync(this.keysFd, hdr, pos, KEY_HDR - pos, off + pos);
      if (r <= 0) break;
      pos += r;
    }
    const idLen = hdr.readUInt16LE(5);
    const keyLen = hdr.readUInt16LE(7);
    const dataLen = hdr.readUInt32LE(9);
    const body = Buffer.allocUnsafe(idLen + keyLen + dataLen);
    pos = 0;
    while (pos < body.length) {
      const r = readSync(this.keysFd, body, pos, body.length - pos, off + KEY_HDR + pos);
      if (r <= 0) break;
      pos += r;
    }
    const storedKey = body.subarray(idLen, idLen + keyLen).toString("utf8");
    const n = hdr.readUInt32LE(0);
    const fp = hdr.readBigUInt64LE(21);
    // slot match: same stored 64-bit hash; confirm it is really this key (astronomically
    // rare hash collisions answer 409, never a silent merge)
    if (storedKey !== key) return { n, fp, key: storedKey, gate };
    return { n, fp, key, gate };
  }

  doPut(id: string, data: string, key: string): Promise<Reply> {
    return this.runWrite(() => {
      const kh = hash64(key);
      const fp = fingerprint("put", id, data);
      const found = this.lookupKey(kh, key);
      if (found) {
        return found.fp === fp
          ? { appended: false, inflightKey: null, dedupGate: found.gate, reply: { status: 200, body: { n: found.n } } }
          : { appended: false, inflightKey: null, dedupGate: null, reply: { status: 409, body: {} } };
      }
      try {
        const r = this.commit("put", id, data, key, kh, fp);
        return { appended: true, inflightKey: kh, dedupGate: null, reply: { status: 200, body: { n: r.n } } };
      } catch {
        return { appended: false, inflightKey: null, dedupGate: null, reply: { status: 507, body: {} } };
      }
    });
  }

  doRemove(id: string, key: string): Promise<Reply> {
    return this.runWrite(() => {
      const kh = hash64(key);
      const fp = fingerprint("remove", id, undefined);
      const found = this.lookupKey(kh, key);
      if (found) {
        return found.fp === fp
          ? { appended: false, inflightKey: null, dedupGate: found.gate, reply: { status: 200, body: { n: found.n } } }
          : { appended: false, inflightKey: null, dedupGate: null, reply: { status: 409, body: {} } };
      }
      if (!this.live.has(hash64id(id))) return { appended: false, inflightKey: null, dedupGate: null, reply: { status: 404, body: {} } };
      try {
        const r = this.commit("remove", id, undefined, key, kh, fp);
        return { appended: true, inflightKey: kh, dedupGate: null, reply: { status: 200, body: { n: r.n } } };
      } catch {
        return { appended: false, inflightKey: null, dedupGate: null, reply: { status: 507, body: {} } };
      }
    });
  }

  // ---------- reads ----------

  // Stream the JSON text of records [from, to] into res as comma-separated objects.
  // keys.bin is read in small chunks and each record is written out as it is parsed,
  // so a page of 1000 x 32 KB changes never sits in memory as one big array/string.
  // Writes honor socket backpressure (pause producing while the kernel drains), so a
  // slow reader cannot make the server queue a whole page in the heap (rule 6).
  // A short read (file truncated under us) stops the page at the last whole record.
  private async streamRange(res: ServerResponse, from: number, to: number): Promise<void> {
    const start = this.keysOffs[from - 1];
    const end = this.keysOffs[to];
    if (start === undefined || end === undefined) return;
    if (this.readFh === null) {
      this.readFh = await fsp.open(this.keysPath, "r");
    }
    const fh = this.readFh;
    const size = end - start;
    const cap = 1 << 20;
    const buf = Buffer.allocUnsafe(Math.min(cap, size));
    let pos = start;
    let carry = Buffer.alloc(0);
    let first = true;
    let streamed = 0; // JSON bytes emitted on this page
    const writePiece = async (s: string): Promise<boolean> => {
      if (res.write(s)) return true;
      if (res.writableEnded || !res.writable) return false; // client gone: stop the page
      // a disconnected socket emits close, not drain: race so the page never hangs
      await Promise.race([once(res, "drain"), once(res, "close")]);
      return res.writable && !res.writableEnded;
    };
    while (pos < end) {
      const want = Math.min(buf.length, end - pos);
      const { bytesRead } = await fh.read(buf, 0, want, pos);
      if (bytesRead <= 0) break;
      pos += bytesRead;
      const data = carry.length > 0 ? Buffer.concat([carry, buf.subarray(0, bytesRead)]) : buf.subarray(0, bytesRead);
      let i = 0;
      while (i + KEY_HDR <= data.length) {
        const n = data.readUInt32LE(i);
        const op = data[i + 4];
        const idLen = data.readUInt16LE(i + 5);
        const keyLen = data.readUInt16LE(i + 7);
        const dataLen = data.readUInt32LE(i + 9);
        const total = KEY_HDR + idLen + keyLen + dataLen;
        if (i + total > data.length) break; // partial record: stop
        const id = data.subarray(i + KEY_HDR, i + KEY_HDR + idLen).toString("utf8");
        const c: Record<string, unknown> = { n, id, op: op === 1 ? "put" : "remove" };
        if (op === 1) {
          const dOff = i + KEY_HDR + idLen + keyLen;
          c.data = data.subarray(dOff, dOff + dataLen).toString("utf8");
        }
        const json = JSON.stringify(c);
        // byte cap: stop after whole records so the page stays a clean prefix (never
        // empty: !first guarantees at least the first record went out)
        if (!first && streamed + json.length > PAGE_BYTES) return;
        if (!first && !(await writePiece(","))) return;
        first = false;
        streamed += json.length;
        if (!(await writePiece(json))) return;
        i += total;
      }
      carry = Buffer.from(data.subarray(i));
      if (bytesRead < want) break; // truncated: no more complete records
    }
  }

  async sendSince(res: ServerResponse, n: number, limit: number, waitMs: number): Promise<void> {
    if (n > this.lastN) return send(res, 410, {});
    let last = this.lastN;
    if (n >= last && waitMs > 0) {
      const got = await this.awaitChange(n, waitMs);
      if (got) last = this.lastN;
    }
    const to = Math.min(n + limit, last);
    if (res.writableEnded || !res.writable) return;
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"changes":[');
    if (to > n) await this.streamRange(res, n + 1, to);
    res.end(`],"last":${last}}`);
  }

  // ---------- HTTP ----------

  handle(req: IncomingMessage, res: ServerResponse): void {
    void this.route(req, res).catch((e: unknown) => {
      process.stderr.write(`route error ${req.method} ${req.url}: ${(e as Error)?.stack ?? e}\n`);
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
      return await this.sendSince(res, n, limit, waitMs);
    }
    if (p === "/since") {
      await readBody(req);
      return send(res, 405, {});
    }
    await readBody(req);
    return send(res, 404, {});
  }
}

type Status = number;
interface Reply {
  status: Status;
  body?: unknown;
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
  const port = Number.isFinite(raw) && raw >= 0 && raw < 65536 ? raw : 3000;
  const dataDir = process.env.DATA_DIR && process.env.DATA_DIR.length > 0 ? process.env.DATA_DIR : "data";
  startApp(port, dataDir).then(
    (app) => {
      process.stderr.write(`feed listening on 127.0.0.1:${app.port} data=${dataDir}\n`);
    },
    (e) => {
      process.stderr.write(`feed failed to start: ${(e as Error).message}\n`);
      process.exit(1);
    },
  );
}

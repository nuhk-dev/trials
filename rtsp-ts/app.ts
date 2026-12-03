// RTSP client: pulls H.264 from IP cameras (RTSP 1.0, RTP/RTCP interleaved over TCP)
// and forwards every complete, unbroken frame to a recorder over TCP.
// Plain Node 24 with type stripping: no enums, no namespaces, no parameter properties.

import net from 'node:net';
import fs from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';

// ---------------------------------------------------------------- types

type CameraConf = { camera: string; url: string; username: string; password: string };
type SinkTarget = { host: string; port: number };
type Headers = Map<string, string[]>;
type RtspResponse = { status: number; reason: string; headers: Headers; body: Buffer };
type PendingReq = {
  method: string;
  url: string;
  headers: [string, string][];
  resolve: (r: RtspResponse) => void;
  reject: (e: Error) => void;
  withAuth: boolean;
  authRetried: boolean;
  staleRetried: boolean;
};
type Challenge = { scheme: string; params: Record<string, string> };
type AuthState = {
  basic: boolean;
  realm: string;
  nonce: string;
  opaque: string | undefined;
  algorithm: string | undefined;
  qop: boolean;
  nc: number;
};
type StreamConfig = { sps: Buffer | null; pps: Buffer | null; width: number; height: number };
type Frame = { ts: number; nals: Buffer[]; broken: boolean };
type SdpInfo = {
  pt: number;
  control: string | undefined;
  sessionControl: string | undefined;
  sprop: Buffer[];
};

const EMPTY = Buffer.alloc(0);
const MAX_QUEUE = 8 * 1024 * 1024;
const NO_RTP_MS = 5000;
const SINK_RETRY_MS = 1000;
const SINK_CLOSE_MS = 900;
const TWO32 = 4294967296;
const NTP_UNIX_OFFSET = 2208988800;

function log(...args: unknown[]): void {
  console.error(new Date().toISOString(), ...args);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function hget(h: Headers, name: string): string | undefined {
  const v = h.get(name.toLowerCase());
  return v && v.length > 0 ? v[0] : undefined;
}

function md5(s: string): string {
  return createHash('md5').update(s, 'utf8').digest('hex');
}

// ---------------------------------------------------------------- URLs (RFC 3986)

type UriParts = {
  scheme: string | undefined;
  authority: string | undefined;
  path: string;
  query: string | undefined;
  fragment: string | undefined;
};

const URI_RE = /^(?:([^:/?#]+):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/s;

function parseUri(s: string): UriParts {
  const m = URI_RE.exec(s);
  if (!m) return { scheme: undefined, authority: undefined, path: s, query: undefined, fragment: undefined };
  return { scheme: m[1], authority: m[2], path: m[3] ?? '', query: m[4], fragment: m[5] };
}

function removeDotSegments(input: string): string {
  let inp = input;
  let out = '';
  const dropLast = (): void => {
    const i = out.lastIndexOf('/');
    out = i < 0 ? '' : out.slice(0, i);
  };
  while (inp.length > 0) {
    if (inp.startsWith('../')) inp = inp.slice(3);
    else if (inp.startsWith('./')) inp = inp.slice(2);
    else if (inp.startsWith('/./')) inp = inp.slice(2);
    else if (inp === '/.') inp = '/';
    else if (inp.startsWith('/../')) {
      inp = inp.slice(3);
      dropLast();
    } else if (inp === '/..') {
      inp = '/';
      dropLast();
    } else if (inp === '.' || inp === '..') inp = '';
    else {
      const start = inp.startsWith('/') ? 1 : 0;
      const idx = inp.indexOf('/', start);
      if (idx < 0) {
        out += inp;
        inp = '';
      } else {
        out += inp.slice(0, idx);
        inp = inp.slice(idx);
      }
    }
  }
  return out;
}

function resolveUri(base: string, ref: string): string {
  const R = parseUri(ref);
  const B = parseUri(base);
  let scheme: string | undefined;
  let authority: string | undefined;
  let path: string;
  let query: string | undefined;
  if (R.scheme !== undefined) {
    scheme = R.scheme;
    authority = R.authority;
    path = removeDotSegments(R.path);
    query = R.query;
  } else {
    if (R.authority !== undefined) {
      authority = R.authority;
      path = removeDotSegments(R.path);
      query = R.query;
    } else {
      if (R.path === '') {
        path = B.path;
        query = R.query !== undefined ? R.query : B.query;
      } else {
        if (R.path.startsWith('/')) {
          path = removeDotSegments(R.path);
        } else {
          let merged: string;
          if (B.authority !== undefined && B.path === '') merged = '/' + R.path;
          else merged = B.path.slice(0, B.path.lastIndexOf('/') + 1) + R.path;
          path = removeDotSegments(merged);
        }
        query = R.query;
      }
      authority = B.authority;
    }
    scheme = B.scheme;
  }
  let res = '';
  if (scheme !== undefined) res += scheme + ':';
  if (authority !== undefined) res += '//' + authority;
  res += path;
  if (query !== undefined) res += '?' + query;
  if (R.fragment !== undefined) res += '#' + R.fragment;
  return res;
}

function resolveControl(base: string, control: string): string {
  const c = control.trim();
  if (c === '*' || c === '') return base;
  return resolveUri(base, c);
}

function rtspHostPort(url: string): SinkTarget {
  const m = /^rtsps?:\/\/(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]*)(?::(\d*))?/i.exec(url);
  if (!m || !m[1]) throw new Error('bad camera url: ' + url);
  let host = m[1];
  if (host.startsWith('[')) host = host.slice(1, -1);
  const port = m[2] ? parseInt(m[2], 10) : 554;
  if (!(port > 0 && port < 65536)) throw new Error('bad camera port: ' + url);
  return { host, port };
}

function parseHostPort(s: string): SinkTarget {
  const i = s.lastIndexOf(':');
  if (i <= 0) throw new Error('SINK must be host:port');
  let host = s.slice(0, i).trim();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const port = parseInt(s.slice(i + 1), 10);
  if (!(port > 0 && port < 65536)) throw new Error('bad SINK port');
  return { host, port };
}

// ---------------------------------------------------------------- SDP

function parseSdp(text: string): SdpInfo | null {
  type Media = { type: string; rtpmaps: Map<number, string>; fmtp: Map<number, string>; control: string | undefined };
  const medias: Media[] = [];
  let sessionControl: string | undefined;
  let cur: Media | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.length < 2 || line[1] !== '=') continue;
    if (line.startsWith('m=')) {
      const parts = line.slice(2).trim().split(/\s+/);
      cur = { type: (parts[0] ?? '').toLowerCase(), rtpmaps: new Map(), fmtp: new Map(), control: undefined };
      medias.push(cur);
      continue;
    }
    if (!line.startsWith('a=')) continue;
    const a = line.slice(2);
    const ci = a.indexOf(':');
    const name = (ci < 0 ? a : a.slice(0, ci)).trim().toLowerCase();
    const value = ci < 0 ? '' : a.slice(ci + 1).trim();
    if (name === 'control') {
      if (cur) {
        if (cur.control === undefined) cur.control = value;
      } else if (sessionControl === undefined) sessionControl = value;
    } else if (name === 'rtpmap' && cur) {
      const m = /^(\d+)\s+(.+)$/.exec(value);
      if (m && !cur.rtpmaps.has(parseInt(m[1], 10))) cur.rtpmaps.set(parseInt(m[1], 10), m[2].trim());
    } else if (name === 'fmtp' && cur) {
      const m = /^(\d+)\s*(.*)$/.exec(value);
      if (m && !cur.fmtp.has(parseInt(m[1], 10))) cur.fmtp.set(parseInt(m[1], 10), m[2]);
    }
  }
  for (const med of medias) {
    if (med.type !== 'video') continue;
    for (const [pt, enc] of med.rtpmaps) {
      if (!/^H264\/90000$/i.test(enc)) continue;
      const sprop: Buffer[] = [];
      const fmtp = med.fmtp.get(pt);
      if (fmtp) {
        for (const p of fmtp.split(';')) {
          const eq = p.indexOf('=');
          if (eq < 0) continue;
          if (p.slice(0, eq).trim().toLowerCase() !== 'sprop-parameter-sets') continue;
          for (const b64 of p.slice(eq + 1).trim().split(',')) {
            const t = b64.trim();
            if (!t) continue;
            const nal = Buffer.from(t, 'base64');
            if (nal.length > 0) sprop.push(nal);
          }
        }
      }
      return { pt, control: med.control, sessionControl, sprop };
    }
  }
  return null;
}

// ---------------------------------------------------------------- SPS

class BitReader {
  buf: Buffer;
  pos = 0;
  constructor(buf: Buffer) {
    this.buf = buf;
  }
  bit(): number {
    const byte = this.pos >> 3;
    if (byte >= this.buf.length) throw new Error('SPS truncated');
    const v = (this.buf[byte] >> (7 - (this.pos & 7))) & 1;
    this.pos++;
    return v;
  }
  u(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 2 + this.bit();
    return v;
  }
  ue(): number {
    let zeros = 0;
    while (this.bit() === 0) {
      zeros++;
      if (zeros > 31) throw new Error('SPS bad exp-golomb');
    }
    return 2 ** zeros - 1 + this.u(zeros);
  }
  se(): number {
    const k = this.ue();
    return k % 2 === 1 ? (k + 1) / 2 : -(k / 2);
  }
}

const HIGH_PROFILES = new Set([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135]);

function parseSpsDims(nal: Buffer): { width: number; height: number } | null {
  try {
    if (nal.length < 4 || (nal[0] & 0x1f) !== 7) return null;
    const rbsp = Buffer.allocUnsafe(nal.length);
    let n = 0;
    let zeros = 0;
    for (let i = 1; i < nal.length; i++) {
      const b = nal[i];
      if (zeros >= 2 && b === 3) {
        zeros = 0;
        continue;
      }
      rbsp[n++] = b;
      zeros = b === 0 ? zeros + 1 : 0;
    }
    const r = new BitReader(rbsp.subarray(0, n));
    const profile = r.u(8);
    r.u(8); // constraint flags
    r.u(8); // level
    r.ue(); // seq_parameter_set_id
    let chroma = 1;
    let separate = 0;
    if (HIGH_PROFILES.has(profile)) {
      chroma = r.ue();
      if (chroma === 3) separate = r.u(1);
      r.ue(); // bit_depth_luma_minus8
      r.ue(); // bit_depth_chroma_minus8
      r.u(1); // qpprime_y_zero_transform_bypass_flag
      if (r.u(1)) {
        const count = chroma !== 3 ? 8 : 12;
        for (let i = 0; i < count; i++) {
          if (!r.u(1)) continue;
          const size = i < 6 ? 16 : 64;
          let last = 8;
          let next = 8;
          for (let j = 0; j < size; j++) {
            if (next !== 0) {
              const delta = r.se();
              next = (last + delta + 256) % 256;
            }
            last = next === 0 ? last : next;
          }
        }
      }
    }
    r.ue(); // log2_max_frame_num_minus4
    const pocType = r.ue();
    if (pocType === 0) {
      r.ue();
    } else if (pocType === 1) {
      r.u(1);
      r.se();
      r.se();
      const k = r.ue();
      for (let i = 0; i < k; i++) r.se();
    }
    r.ue(); // max_num_ref_frames
    r.u(1); // gaps_in_frame_num_value_allowed_flag
    const wMbs = r.ue() + 1;
    const hMap = r.ue() + 1;
    const frameMbsOnly = r.u(1);
    if (!frameMbsOnly) r.u(1); // mb_adaptive_frame_field_flag
    r.u(1); // direct_8x8_inference_flag
    let cl = 0;
    let cr = 0;
    let ct = 0;
    let cb = 0;
    if (r.u(1)) {
      cl = r.ue();
      cr = r.ue();
      ct = r.ue();
      cb = r.ue();
    }
    let width = wMbs * 16;
    let height = (2 - frameMbsOnly) * hMap * 16;
    const chromaArrayType = separate ? 0 : chroma;
    let cropX: number;
    let cropY: number;
    if (chromaArrayType === 0) {
      cropX = 1;
      cropY = 2 - frameMbsOnly;
    } else {
      const subW = chroma === 3 ? 1 : 2;
      const subH = chroma === 1 ? 2 : 1;
      cropX = subW;
      cropY = subH * (2 - frameMbsOnly);
    }
    width -= (cl + cr) * cropX;
    height -= (ct + cb) * cropY;
    if (!(width > 0 && height > 0)) return null;
    return { width, height };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- RTP depacketizer (RFC 6184)

class Depacketizer {
  onFrame: (f: Frame) => void;
  lastSeq = -1;
  cur: Frame | null = null;
  frag: Buffer[] | null = null;

  constructor(onFrame: (f: Frame) => void) {
    this.onFrame = onFrame;
  }

  push(seq: number, ts: number, marker: boolean, payload: Buffer): void {
    let gap = false;
    if (this.lastSeq >= 0) {
      const d = (seq - this.lastSeq) & 0xffff;
      if (d === 0) return; // duplicate
      if (d >= 0x8000 && 0x10000 - d < 1000) return; // late / reordered: already accounted as lost
      if (d !== 1) gap = true;
    }
    this.lastSeq = seq;
    if (gap) {
      if (this.cur) {
        this.cur.broken = true;
        this.finish();
      }
      this.cur = { ts, nals: [], broken: true };
    } else if (this.cur && this.cur.ts !== ts) {
      this.finish();
    }
    if (!this.cur) this.cur = { ts, nals: [], broken: false };
    this.parse(this.cur, payload);
    if (marker) this.finish();
  }

  finish(): void {
    const f = this.cur;
    this.cur = null;
    if (!f) return;
    if (this.frag) {
      f.broken = true;
      this.frag = null;
    }
    this.onFrame(f);
  }

  parse(f: Frame, p: Buffer): void {
    if (p.length === 0) return;
    const t = p[0] & 0x1f;
    if (t >= 1 && t <= 23) {
      if (this.frag) {
        f.broken = true;
        this.frag = null;
      }
      f.nals.push(p);
    } else if (t === 24) {
      if (this.frag) {
        f.broken = true;
        this.frag = null;
      }
      let o = 1;
      while (o < p.length) {
        if (o + 2 > p.length) {
          f.broken = true;
          break;
        }
        const n = p.readUInt16BE(o);
        o += 2;
        if (n === 0 || o + n > p.length) {
          f.broken = true;
          break;
        }
        f.nals.push(p.subarray(o, o + n));
        o += n;
      }
    } else if (t === 28) {
      if (p.length < 2) {
        f.broken = true;
        this.frag = null;
        return;
      }
      const fi = p[0];
      const fh = p[1];
      const start = (fh & 0x80) !== 0;
      const end = (fh & 0x40) !== 0;
      if (start) {
        if (this.frag) f.broken = true;
        this.frag = [Buffer.from([(fi & 0xe0) | (fh & 0x1f)]), p.subarray(2)];
      } else {
        if (!this.frag) {
          f.broken = true;
          return;
        }
        this.frag.push(p.subarray(2));
      }
      if (end) {
        f.nals.push(Buffer.concat(this.frag));
        this.frag = null;
      }
    } else {
      f.broken = true;
      this.frag = null;
    }
  }
}

// ---------------------------------------------------------------- recorder messages

function buildH(camera: string, epoch: number, width: number, height: number): Buffer {
  const body = Buffer.from(JSON.stringify({ camera, epoch, width, height }), 'utf8');
  const b = Buffer.allocUnsafe(5 + body.length);
  b[0] = 0x48; // 'H'
  b.writeUInt32BE(body.length, 1);
  body.copy(b, 5);
  return b;
}

function buildC(sps: Buffer, pps: Buffer): Buffer {
  const len = 2 + sps.length + 2 + pps.length;
  const b = Buffer.allocUnsafe(5 + len);
  b[0] = 0x43; // 'C'
  b.writeUInt32BE(len, 1);
  b.writeUInt16BE(sps.length, 5);
  sps.copy(b, 7);
  b.writeUInt16BE(pps.length, 7 + sps.length);
  pps.copy(b, 9 + sps.length);
  return b;
}

function buildF(key: boolean, pts: number, nals: Buffer[]): Buffer {
  let len = 9;
  for (const n of nals) len += 4 + n.length;
  const b = Buffer.allocUnsafe(5 + len);
  b[0] = 0x46; // 'F'
  b.writeUInt32BE(len, 1);
  b[5] = key ? 1 : 0;
  b.writeBigUInt64BE(BigInt(pts), 6);
  let o = 14;
  for (const n of nals) {
    b.writeUInt32BE(n.length, o);
    o += 4;
    n.copy(b, o);
    o += n.length;
  }
  return b;
}

function retire(s: net.Socket, ms: number): void {
  const t = setTimeout(() => s.destroy(), ms);
  s.once('close', () => clearTimeout(t));
  try {
    s.end();
  } catch {
    s.destroy();
  }
}

// One instance per camera session: at most one live recorder connection at a time.
class SinkOut {
  camera: string;
  target: SinkTarget;
  epoch = 0;
  sock: net.Socket | null = null;
  width = 0;
  height = 0;
  sentSps: Buffer | null = null;
  sentPps: Buffer | null = null;
  needKey = true;
  nextAttempt = 0;
  passed = false;
  closed = false;

  constructor(camera: string, target: SinkTarget) {
    this.camera = camera;
    this.target = target;
  }

  // A frame was lost or dropped: nothing more goes out until a keyframe.
  lost(): void {
    this.needKey = true;
  }

  frame(key: boolean, pts: number, nals: Buffer[], cfg: StreamConfig): void {
    if (this.closed) return;
    if (this.needKey && !key) return;
    const sps = cfg.sps;
    const pps = cfg.pps;
    if (!sps || !pps) {
      this.needKey = true;
      return;
    }
    if (this.sock && (this.width !== cfg.width || this.height !== cfg.height)) {
      const old = this.sock;
      this.sock = null;
      retire(old, 5000);
      this.nextAttempt = 0;
      this.needKey = true;
      if (!key) return;
    }
    if (!this.sock) {
      if (!key || Date.now() < this.nextAttempt) {
        this.needKey = true;
        return;
      }
      this.open(cfg.width, cfg.height);
    }
    const s = this.sock;
    if (!s) return;
    const needC = !this.sentSps || !this.sentPps || !this.sentSps.equals(sps) || !this.sentPps.equals(pps);
    const c = needC ? buildC(sps, pps) : null;
    const f = buildF(key, pts, nals);
    const total = (c ? c.length : 0) + f.length;
    if (s.writableLength + total > MAX_QUEUE) {
      this.needKey = true;
      return;
    }
    if (c) {
      s.write(c);
      this.sentSps = sps;
      this.sentPps = pps;
    }
    s.write(f);
    if (key) this.needKey = false;
    this.passed = true;
  }

  open(width: number, height: number): void {
    const s = net.connect({ host: this.target.host, port: this.target.port });
    s.setNoDelay(true);
    this.sock = s;
    this.width = width;
    this.height = height;
    this.sentSps = null;
    this.sentPps = null;
    this.needKey = true;
    const ct = setTimeout(() => {
      if (s.connecting) s.destroy();
    }, 3000);
    s.on('connect', () => clearTimeout(ct));
    s.on('error', (e: Error) => {
      if (this.sock === s) log(this.camera, 'recorder connection error:', e.message);
    });
    s.on('data', () => {});
    s.on('close', () => {
      clearTimeout(ct);
      if (this.sock === s) {
        this.sock = null;
        this.needKey = true;
        this.nextAttempt = Date.now() + SINK_RETRY_MS;
      }
    });
    s.write(buildH(this.camera, this.epoch, width, height));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const s = this.sock;
    this.sock = null;
    if (s) retire(s, SINK_CLOSE_MS);
  }
}

// ---------------------------------------------------------------- auth (RFC 2617)

function parseChallenges(values: string[]): Challenge[] {
  const out: Challenge[] = [];
  const isWs = (c: string): boolean => c === ' ' || c === '\t';
  for (const v of values) {
    const n = v.length;
    let i = 0;
    let cur: Challenge | null = null;
    while (i < n) {
      while (i < n && (isWs(v[i]) || v[i] === ',')) i++;
      if (i >= n) break;
      let j = i;
      while (j < n && !isWs(v[j]) && v[j] !== ',' && v[j] !== '=') j++;
      const tok = v.slice(i, j);
      if (tok === '') {
        i++;
        continue;
      }
      i = j;
      let k = i;
      while (k < n && isWs(v[k])) k++;
      if (k < n && v[k] === '=' && cur) {
        i = k + 1;
        while (i < n && isWs(v[i])) i++;
        let val = '';
        if (i < n && v[i] === '"') {
          i++;
          while (i < n && v[i] !== '"') {
            if (v[i] === '\\' && i + 1 < n) i++;
            val += v[i];
            i++;
          }
          i++;
        } else {
          let e = i;
          while (e < n && v[e] !== ',') e++;
          val = v.slice(i, e).trim();
          i = e;
        }
        cur.params[tok.toLowerCase()] = val;
      } else {
        cur = { scheme: tok.toLowerCase(), params: {} };
        out.push(cur);
      }
    }
  }
  return out;
}

function authFromChallenge(ch: Challenge): AuthState {
  if (ch.scheme === 'basic') {
    return { basic: true, realm: ch.params.realm ?? '', nonce: '', opaque: undefined, algorithm: undefined, qop: false, nc: 0 };
  }
  const qopList = (ch.params.qop ?? '').split(',').map((s) => s.trim().toLowerCase());
  return {
    basic: false,
    realm: ch.params.realm ?? '',
    nonce: ch.params.nonce ?? '',
    opaque: ch.params.opaque,
    algorithm: ch.params.algorithm,
    qop: qopList.includes('auth'),
    nc: 0,
  };
}

function quote(s: string): string {
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

// ---------------------------------------------------------------- camera session

class CameraSession {
  cam: CameraConf;
  out: SinkOut;
  depack: Depacketizer;
  sock: net.Socket | null = null;
  buf: Buffer = EMPTY;
  cseq = 0;
  pending = new Map<number, PendingReq>();
  ended = false;
  done: ((passed: boolean) => void) | null = null;
  watchdog: ReturnType<typeof setInterval> | null = null;
  keepalive: ReturnType<typeof setInterval> | null = null;
  auth: AuthState | null = null;
  sessionId = '';
  timeoutSec = 60;
  aggregate = '';
  pt = -1;
  rtpCh = 0;
  rtcpCh = 1;
  ssrc = -1;
  lastRtpAt = 0;
  cfg: StreamConfig = { sps: null, pps: null, width: 0, height: 0 };
  srKnown = false;
  srExt = 0;
  lastExt = 0;

  constructor(cam: CameraConf, sink: SinkTarget) {
    this.cam = cam;
    this.out = new SinkOut(cam.camera, sink);
    this.depack = new Depacketizer((f: Frame) => this.onFrame(f));
  }

  // Resolves when the session is over, with whether it passed on any frame.
  run(): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      this.done = resolve;
      let target: SinkTarget;
      try {
        target = rtspHostPort(this.cam.url);
      } catch (e) {
        setImmediate(() => this.fail(String(e)));
        return;
      }
      this.lastRtpAt = Date.now();
      const s = net.connect({ host: target.host, port: target.port });
      this.sock = s;
      s.setNoDelay(true);
      s.on('connect', () => {
        this.setup().catch((e: unknown) => this.fail('setup: ' + (e instanceof Error ? e.message : String(e))));
      });
      s.on('data', (d: Buffer) => {
        try {
          this.onData(d);
        } catch (e) {
          this.fail('internal error: ' + (e instanceof Error ? e.stack : String(e)));
        }
      });
      s.on('error', (e: Error) => this.fail('camera connection error: ' + e.message));
      s.on('close', () => this.fail('camera connection closed'));
      this.watchdog = setInterval(() => {
        if (Date.now() - this.lastRtpAt > NO_RTP_MS) this.fail('no RTP packet for 5 s');
      }, 200);
    });
  }

  fail(reason: string): void {
    if (this.ended) return;
    this.ended = true;
    log(this.cam.camera, 'session over:', reason);
    if (this.watchdog) clearInterval(this.watchdog);
    if (this.keepalive) clearInterval(this.keepalive);
    this.watchdog = null;
    this.keepalive = null;
    if (this.sock) this.sock.destroy();
    const err = new Error(reason);
    const pend = [...this.pending.values()];
    this.pending.clear();
    for (const p of pend) p.reject(err);
    this.out.close();
    const d = this.done;
    this.done = null;
    if (d) d(this.out.passed);
  }

  // ------------------------------------------------------------ RTSP requests

  request(method: string, url: string, headers: [string, string][]): Promise<RtspResponse> {
    return new Promise<RtspResponse>((resolve, reject) => {
      if (this.ended || !this.sock) {
        reject(new Error('session ended'));
        return;
      }
      const p: PendingReq = { method, url, headers, resolve, reject, withAuth: false, authRetried: false, staleRetried: false };
      this.send(p);
    });
  }

  send(p: PendingReq): void {
    if (this.ended || !this.sock) {
      p.reject(new Error('session ended'));
      return;
    }
    const cseq = ++this.cseq;
    this.pending.set(cseq, p);
    let s = `${p.method} ${p.url} RTSP/1.0\r\nCSeq: ${cseq}\r\nUser-Agent: rtsp-ts\r\n`;
    p.withAuth = this.auth !== null;
    if (this.auth) s += `Authorization: ${this.authHeader(p.method, p.url)}\r\n`;
    for (const [k, v] of p.headers) s += `${k}: ${v}\r\n`;
    s += '\r\n';
    this.sock.write(s);
  }

  authHeader(method: string, uri: string): string {
    const a = this.auth!;
    const user = this.cam.username;
    const pass = this.cam.password;
    if (a.basic) return 'Basic ' + Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
    const ha1 = md5(`${user}:${a.realm}:${pass}`);
    const ha2 = md5(`${method}:${uri}`);
    let h = `Digest username=${quote(user)}, realm=${quote(a.realm)}, nonce=${quote(a.nonce)}, uri=${quote(uri)}`;
    if (a.qop) {
      a.nc++;
      const nc = a.nc.toString(16).padStart(8, '0');
      const cnonce = randomBytes(8).toString('hex');
      const resp = md5(`${ha1}:${a.nonce}:${nc}:${cnonce}:auth:${ha2}`);
      h += `, response=${quote(resp)}`;
      if (a.algorithm !== undefined) h += `, algorithm=${a.algorithm}`;
      if (a.opaque !== undefined) h += `, opaque=${quote(a.opaque)}`;
      h += `, qop=auth, nc=${nc}, cnonce=${quote(cnonce)}`;
    } else {
      const resp = md5(`${ha1}:${a.nonce}:${ha2}`);
      h += `, response=${quote(resp)}`;
      if (a.algorithm !== undefined) h += `, algorithm=${a.algorithm}`;
      if (a.opaque !== undefined) h += `, opaque=${quote(a.opaque)}`;
    }
    return h;
  }

  onResponse(res: RtspResponse): void {
    const cseq = parseInt(hget(res.headers, 'cseq') ?? '', 10);
    const p = this.pending.get(cseq);
    if (!p) return; // not ours (or already handled)
    this.pending.delete(cseq);
    if (res.status === 401) {
      const chs = parseChallenges(res.headers.get('www-authenticate') ?? []);
      const digest = chs.find((c) => c.scheme === 'digest');
      const basic = chs.find((c) => c.scheme === 'basic');
      const chosen = digest ?? basic;
      if (chosen && !p.withAuth && !p.authRetried) {
        p.authRetried = true;
        this.auth = authFromChallenge(chosen);
        this.send(p);
        return;
      }
      if (digest && p.withAuth && !p.staleRetried && (digest.params.stale ?? '').toLowerCase() === 'true') {
        p.staleRetried = true;
        this.auth = authFromChallenge(digest);
        this.send(p);
        return;
      }
      const msg = `${p.method} answered 401 that cannot be answered`;
      p.reject(new Error(msg));
      this.fail(msg);
      return;
    }
    if (res.status < 200 || res.status > 299) {
      const msg = `${p.method} answered ${res.status} ${res.reason}`;
      p.reject(new Error(msg));
      this.fail(msg);
      return;
    }
    p.resolve(res);
  }

  onCameraRequest(cseq: string | undefined): void {
    if (!this.sock || this.ended) return;
    let s = 'RTSP/1.0 501 Not Implemented\r\n';
    if (cseq !== undefined) s += `CSeq: ${cseq}\r\n`;
    s += '\r\n';
    this.sock.write(s);
  }

  async setup(): Promise<void> {
    const url = this.cam.url;
    const d = await this.request('DESCRIBE', url, [['Accept', 'application/sdp']]);
    const cb = hget(d.headers, 'content-base') ?? hget(d.headers, 'content-location');
    const base = cb && cb.trim() ? resolveUri(url, cb.trim()) : url;
    const sdp = parseSdp(d.body.toString('utf8'));
    if (!sdp) throw new Error('no video media with H264/90000 in SDP');
    this.pt = sdp.pt;
    for (const ps of sdp.sprop) this.applyParamSet(ps);
    const control = sdp.control !== undefined ? resolveControl(base, sdp.control) : base;
    this.aggregate = sdp.sessionControl !== undefined ? resolveControl(base, sdp.sessionControl) : url;

    const s = await this.request('SETUP', control, [['Transport', 'RTP/AVP/TCP;unicast;interleaved=0-1']]);
    const tr = hget(s.headers, 'transport');
    if (tr) {
      const m = /interleaved\s*=\s*(\d+)(?:\s*-\s*(\d+))?/i.exec(tr);
      if (m) {
        this.rtpCh = parseInt(m[1], 10);
        this.rtcpCh = m[2] !== undefined ? parseInt(m[2], 10) : this.rtpCh + 1;
      }
    }
    const sess = hget(s.headers, 'session');
    if (sess) {
      const parts = sess.split(';');
      this.sessionId = parts[0].trim();
      for (const part of parts.slice(1)) {
        const m = /^\s*timeout\s*=\s*(\d+)\s*$/i.exec(part);
        if (m) {
          const t = parseInt(m[1], 10);
          if (t > 0) this.timeoutSec = t;
        }
      }
    }
    const sessHdr: [string, string][] = this.sessionId ? [['Session', this.sessionId]] : [];

    await this.request('PLAY', this.aggregate, [...sessHdr, ['Range', 'npt=0.000-']]);
    if (this.ended) return;
    // Strictly less than a third of the timeout between PLAY / keepalives.
    const every = Math.max(200, (this.timeoutSec * 1000) / 4);
    this.keepalive = setInterval(() => {
      this.request('GET_PARAMETER', this.aggregate, sessHdr).catch(() => {});
    }, every);
    log(this.cam.camera, 'playing');
  }

  // ------------------------------------------------------------ stream parsing

  onData(chunk: Buffer): void {
    if (this.ended) return;
    const b = this.buf.length > 0 ? Buffer.concat([this.buf, chunk]) : chunk;
    let off = 0;
    while (off < b.length && !this.ended) {
      const c = b[off];
      if (c === 0x24) {
        if (b.length - off < 4) break;
        const len = b.readUInt16BE(off + 2);
        if (b.length - off < 4 + len) break;
        const ch = b[off + 1];
        const pkt = b.subarray(off + 4, off + 4 + len);
        off += 4 + len;
        if (ch === this.rtpCh) this.onRtp(pkt);
        else if (ch === this.rtcpCh) this.onRtcp(pkt);
        continue;
      }
      if (c === 0x0d || c === 0x0a) {
        off++;
        continue;
      }
      // RTSP message (response or request): text.
      const lim = Math.min(b.length, off + 4);
      for (let i = off; i < lim; i++) {
        if (b[i] < 0x20 || b[i] > 0x7e) {
          this.fail('unreadable data from camera');
          return;
        }
      }
      const hdrEnd = b.indexOf('\r\n\r\n', off, 'latin1');
      if (hdrEnd < 0) {
        if (b.length - off > 65536) {
          this.fail('unreadable data from camera (header too long)');
          return;
        }
        break;
      }
      const head = b.toString('latin1', off, hdrEnd);
      const lines = head.split('\r\n');
      const first = lines[0];
      const headers: Headers = new Map();
      let lastKey = '';
      for (let i = 1; i < lines.length; i++) {
        const l = lines[i];
        if ((l.startsWith(' ') || l.startsWith('\t')) && lastKey) {
          const arr = headers.get(lastKey)!;
          arr[arr.length - 1] += ' ' + l.trim();
          continue;
        }
        const ci = l.indexOf(':');
        if (ci <= 0) continue;
        const k = l.slice(0, ci).trim().toLowerCase();
        const v = l.slice(ci + 1).trim();
        const arr = headers.get(k);
        if (arr) arr.push(v);
        else headers.set(k, [v]);
        lastKey = k;
      }
      let cl = 0;
      const clS = hget(headers, 'content-length');
      if (clS !== undefined) {
        if (!/^\d+$/.test(clS)) {
          this.fail('unreadable Content-Length');
          return;
        }
        cl = parseInt(clS, 10);
        if (cl > 4 * 1024 * 1024) {
          this.fail('Content-Length too large');
          return;
        }
      }
      if (b.length < hdrEnd + 4 + cl) break;
      const body = Buffer.from(b.subarray(hdrEnd + 4, hdrEnd + 4 + cl));
      off = hdrEnd + 4 + cl;
      if (first.startsWith('RTSP/')) {
        const m = /^RTSP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(first);
        if (!m) {
          this.fail('unreadable status line');
          return;
        }
        this.onResponse({ status: parseInt(m[1], 10), reason: m[2] ?? '', headers, body });
      } else {
        const m = /^([A-Za-z_][A-Za-z0-9_-]*)\s+(\S+)\s+RTSP\/\d+\.\d+$/.exec(first);
        if (!m) {
          this.fail('unreadable message from camera');
          return;
        }
        this.onCameraRequest(hget(headers, 'cseq'));
      }
    }
    if (this.ended) {
      this.buf = EMPTY;
      return;
    }
    this.buf = off >= b.length ? EMPTY : b.subarray(off);
  }

  onRtp(pkt: Buffer): void {
    if (pkt.length < 12) return;
    if (pkt[0] >> 6 !== 2) return;
    this.lastRtpAt = Date.now();
    const padding = (pkt[0] & 0x20) !== 0;
    const ext = (pkt[0] & 0x10) !== 0;
    const cc = pkt[0] & 0x0f;
    const marker = (pkt[1] & 0x80) !== 0;
    const pt = pkt[1] & 0x7f;
    if (pt !== this.pt) return;
    const seq = pkt.readUInt16BE(2);
    const ts = pkt.readUInt32BE(4);
    const ssrc = pkt.readUInt32BE(8);
    let off = 12 + 4 * cc;
    let end = pkt.length;
    if (ext) {
      if (off + 4 > end) return;
      off += 4 + 4 * pkt.readUInt16BE(off + 2);
    }
    if (padding) {
      const padLen = pkt[end - 1];
      if (padLen === 0) return;
      end -= padLen;
    }
    if (off > end) return;
    if (this.ssrc < 0) this.ssrc = ssrc;
    else if (ssrc !== this.ssrc) return;
    this.depack.push(seq, ts, marker, pkt.subarray(off, end));
  }

  onRtcp(pkt: Buffer): void {
    let off = 0;
    while (off + 4 <= pkt.length) {
      if (pkt[off] >> 6 !== 2) return;
      const type = pkt[off + 1];
      const len = (pkt.readUInt16BE(off + 2) + 1) * 4;
      if (off + len > pkt.length) return;
      if (type === 200 && len >= 28 && !this.srKnown) {
        const ntpSec = pkt.readUInt32BE(off + 8);
        const ntpFrac = pkt.readUInt32BE(off + 12);
        const rtpTs = pkt.readUInt32BE(off + 16);
        this.srKnown = true;
        this.srExt = rtpTs;
        this.lastExt = rtpTs;
        this.out.epoch = (ntpSec - NTP_UNIX_OFFSET) * 1000 + Math.floor((ntpFrac * 1000) / TWO32);
      }
      off += len;
    }
  }

  unwrap(ts: number): number {
    const low = ((this.lastExt % TWO32) + TWO32) % TWO32;
    const d = (ts - low) | 0;
    const ext = this.lastExt + d;
    this.lastExt = ext;
    return ext;
  }

  applyParamSet(nal: Buffer): void {
    if (nal.length === 0) return;
    const t = nal[0] & 0x1f;
    if (t === 7) {
      const dims = parseSpsDims(nal);
      if (!dims) return;
      this.cfg = { sps: Buffer.from(nal), pps: this.cfg.pps, width: dims.width, height: dims.height };
    } else if (t === 8) {
      this.cfg = { sps: this.cfg.sps, pps: Buffer.from(nal), width: this.cfg.width, height: this.cfg.height };
    }
  }

  onFrame(f: Frame): void {
    if (this.ended) return;
    if (f.broken) {
      this.out.lost();
      return;
    }
    const rest: Buffer[] = [];
    let key = false;
    for (const nal of f.nals) {
      const t = nal[0] & 0x1f;
      if (t === 7 || t === 8) {
        this.applyParamSet(nal);
        continue;
      }
      rest.push(nal);
      if (t === 5) key = true;
    }
    if (rest.length === 0) return; // only parameter sets: not a frame
    if (!this.srKnown) {
      this.out.lost();
      return;
    }
    const pts = this.unwrap(f.ts) - this.srExt;
    if (pts < 0) {
      this.out.lost();
      return;
    }
    this.out.frame(key, pts, rest, this.cfg);
  }
}

// ---------------------------------------------------------------- main

async function runCamera(cam: CameraConf, sink: SinkTarget): Promise<void> {
  let delay = 1000;
  for (;;) {
    let passed = false;
    try {
      passed = await new CameraSession(cam, sink).run();
    } catch (e) {
      log(cam.camera, 'session error:', e instanceof Error ? e.message : String(e));
    }
    if (passed) delay = 1000;
    await sleep(delay);
    delay = Math.min(delay * 2, 30000);
  }
}

function loadCameras(path: string): CameraConf[] {
  const raw = JSON.parse(fs.readFileSync(path, 'utf8')) as unknown;
  if (!Array.isArray(raw)) throw new Error('CAMERAS must be a JSON list');
  const seen = new Set<string>();
  const out: CameraConf[] = [];
  for (const e of raw as Record<string, unknown>[]) {
    if (!e || typeof e !== 'object') throw new Error('bad camera entry');
    const camera = String(e.camera ?? '');
    if (!/^[a-z0-9-]{1,40}$/.test(camera)) throw new Error('bad camera name: ' + camera);
    if (seen.has(camera)) throw new Error('duplicate camera: ' + camera);
    seen.add(camera);
    out.push({
      camera,
      url: String(e.url ?? ''),
      username: e.username == null ? '' : String(e.username),
      password: e.password == null ? '' : String(e.password),
    });
  }
  return out;
}

function main(): void {
  const camerasPath = process.env.CAMERAS;
  const sinkStr = process.env.SINK;
  if (!camerasPath || !sinkStr) {
    log('CAMERAS and SINK must be set');
    process.exit(2);
  }
  const cameras = loadCameras(camerasPath);
  const sink = parseHostPort(sinkStr);
  process.on('uncaughtException', (e) => log('uncaught:', e instanceof Error ? e.stack : String(e)));
  process.on('unhandledRejection', (e) => log('unhandled rejection:', e instanceof Error ? e.stack : String(e)));
  setInterval(() => {}, 1 << 30); // run until killed
  for (const cam of cameras) {
    runCamera(cam, sink).catch((e: unknown) => log(cam.camera, 'camera loop failed:', String(e)));
  }
  log(`started ${cameras.length} camera(s), recorder at ${sinkStr}`);
}

main();

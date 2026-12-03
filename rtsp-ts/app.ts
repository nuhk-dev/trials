// RTSP (RFC 2326) H.264 client: pulls video over interleaved TCP and forwards
// complete, unbroken access units to a recorder over a simple framed TCP protocol.
// Written for Node 24 type stripping: no enums, namespaces or parameter properties.

import net from 'node:net';
import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';

type Camera = { camera: string; url: string; username: string; password: string };

const MAX_PENDING = 8 * 1024 * 1024;
const NO_RTP_MS = 5000;
const SINK_CLOSE_MS = 900;
const EMPTY = Buffer.alloc(0);

function log(cam: string, msg: string): void {
  process.stderr.write(`${new Date().toISOString()} [${cam}] ${msg}\n`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function md5(s: string): string {
  return createHash('md5').update(s, 'utf8').digest('hex');
}

// ---------------------------------------------------------------------------
// URI handling (RFC 3986)

type Uri = {
  scheme: string | undefined;
  authority: string | undefined;
  path: string;
  query: string | undefined;
  fragment: string | undefined;
};

const URI_RE = /^(([^:/?#]+):)?(\/\/([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?$/s;

function parseUri(s: string): Uri {
  const m = URI_RE.exec(s);
  if (!m) return { scheme: undefined, authority: undefined, path: s, query: undefined, fragment: undefined };
  return { scheme: m[2], authority: m[4], path: m[5] ?? '', query: m[7], fragment: m[9] };
}

function removeDotSegments(path: string): string {
  let input = path;
  let out = '';
  while (input.length > 0) {
    if (input.startsWith('../')) input = input.slice(3);
    else if (input.startsWith('./')) input = input.slice(2);
    else if (input.startsWith('/./')) input = input.slice(2);
    else if (input === '/.') input = '/';
    else if (input.startsWith('/../')) {
      input = input.slice(3);
      out = out.slice(0, Math.max(0, out.lastIndexOf('/')));
    } else if (input === '/..') {
      input = '/';
      out = out.slice(0, Math.max(0, out.lastIndexOf('/')));
    } else if (input === '.' || input === '..') input = '';
    else {
      let i = input.indexOf('/', input.startsWith('/') ? 1 : 0);
      if (i < 0) i = input.length;
      out += input.slice(0, i);
      input = input.slice(i);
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
  let out = '';
  if (scheme !== undefined) out += scheme + ':';
  if (authority !== undefined) out += '//' + authority;
  out += path;
  if (query !== undefined) out += '?' + query;
  if (R.fragment !== undefined) out += '#' + R.fragment;
  return out;
}

// A control attribute: absolute URL, "*" (the base) or relative to the base.
function resolveControl(base: string, control: string): string {
  const c = control.trim();
  if (c === '*' || c === '') return base;
  return resolveUri(base, c);
}

function rtspHostPort(url: string): { host: string; port: number } {
  const u = parseUri(url);
  if (u.scheme === undefined || u.scheme.toLowerCase() !== 'rtsp' || u.authority === undefined) {
    throw new Error(`bad RTSP URL ${url}`);
  }
  let a = u.authority;
  const at = a.lastIndexOf('@');
  if (at >= 0) a = a.slice(at + 1);
  let host = a;
  let port = 554;
  if (a.startsWith('[')) {
    const e = a.indexOf(']');
    if (e < 0) throw new Error(`bad RTSP URL ${url}`);
    host = a.slice(1, e);
    const rest = a.slice(e + 1);
    if (rest.startsWith(':') && rest.length > 1) port = Number(rest.slice(1));
  } else {
    const c = a.lastIndexOf(':');
    if (c >= 0) {
      host = a.slice(0, c);
      if (c + 1 < a.length) port = Number(a.slice(c + 1));
    }
  }
  if (host === '' || !Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`bad RTSP URL ${url}`);
  }
  return { host, port };
}

function parseHostPort(s: string): { host: string; port: number } {
  const c = s.lastIndexOf(':');
  if (c < 0) throw new Error(`bad host:port ${s}`);
  let host = s.slice(0, c);
  const port = Number(s.slice(c + 1));
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host === '') host = '127.0.0.1';
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`bad host:port ${s}`);
  return { host, port };
}

// ---------------------------------------------------------------------------
// SPS parsing (ITU-T H.264 7.3.2.1.1) for the cropped frame size

class BitReader {
  data: Buffer;
  pos = 0;
  constructor(data: Buffer) {
    this.data = data;
  }
  u1(): number {
    const byte = this.pos >> 3;
    if (byte >= this.data.length) throw new Error('SPS truncated');
    const v = (this.data[byte] >> (7 - (this.pos & 7))) & 1;
    this.pos++;
    return v;
  }
  u(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 2 + this.u1();
    return v;
  }
  ue(): number {
    let zeros = 0;
    while (this.u1() === 0) {
      zeros++;
      if (zeros > 31) throw new Error('bad exp-golomb');
    }
    return 2 ** zeros - 1 + this.u(zeros);
  }
  se(): number {
    const k = this.ue();
    return k & 1 ? (k + 1) / 2 : -(k / 2);
  }
}

const HIGH_PROFILES = new Set([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135]);

function spsDims(sps: Buffer): { w: number; h: number } | null {
  try {
    // Strip the NAL header and emulation prevention bytes.
    const rbsp = Buffer.allocUnsafe(sps.length);
    let n = 0;
    let zeros = 0;
    for (let i = 1; i < sps.length; i++) {
      const b = sps[i];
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
    let chromaFormatIdc = 1;
    let separateColourPlane = 0;
    if (HIGH_PROFILES.has(profile)) {
      chromaFormatIdc = r.ue();
      if (chromaFormatIdc === 3) separateColourPlane = r.u1();
      r.ue(); // bit_depth_luma_minus8
      r.ue(); // bit_depth_chroma_minus8
      r.u1(); // qpprime_y_zero_transform_bypass_flag
      if (r.u1()) {
        const count = chromaFormatIdc !== 3 ? 8 : 12;
        for (let i = 0; i < count; i++) {
          if (r.u1()) {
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
    }
    r.ue(); // log2_max_frame_num_minus4
    const pocType = r.ue();
    if (pocType === 0) {
      r.ue();
    } else if (pocType === 1) {
      r.u1();
      r.se();
      r.se();
      const cycle = r.ue();
      for (let i = 0; i < cycle; i++) r.se();
    }
    r.ue(); // max_num_ref_frames
    r.u1(); // gaps_in_frame_num_value_allowed_flag
    const widthMbs = r.ue() + 1;
    const heightMapUnits = r.ue() + 1;
    const frameMbsOnly = r.u1();
    if (!frameMbsOnly) r.u1(); // mb_adaptive_frame_field_flag
    r.u1(); // direct_8x8_inference_flag
    let cl = 0;
    let cr = 0;
    let ct = 0;
    let cb = 0;
    if (r.u1()) {
      cl = r.ue();
      cr = r.ue();
      ct = r.ue();
      cb = r.ue();
    }
    const chromaArrayType = separateColourPlane ? 0 : chromaFormatIdc;
    let cropX: number;
    let cropY: number;
    if (chromaArrayType === 0) {
      cropX = 1;
      cropY = 2 - frameMbsOnly;
    } else {
      const subW = chromaArrayType === 3 ? 1 : 2;
      const subH = chromaArrayType === 1 ? 2 : 1;
      cropX = subW;
      cropY = subH * (2 - frameMbsOnly);
    }
    const w = widthMbs * 16 - cropX * (cl + cr);
    const h = (2 - frameMbsOnly) * heightMapUnits * 16 - cropY * (ct + cb);
    if (w <= 0 || h <= 0) return null;
    return { w, h };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Authentication (RFC 2617)

type Challenge = { scheme: string; params: Map<string, string> };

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
      i = j;
      let k = i;
      while (k < n && isWs(v[k])) k++;
      if (k < n && v[k] === '=') {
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
        if (cur) cur.params.set(tok.toLowerCase(), val);
      } else if (tok.length > 0) {
        cur = { scheme: tok.toLowerCase(), params: new Map() };
        out.push(cur);
      } else {
        i++;
      }
    }
  }
  return out;
}

type Auth = {
  scheme: string; // 'basic' or 'digest'
  realm: string;
  nonce: string;
  opaque: string | undefined;
  algorithm: string | undefined;
  qop: boolean;
  stale: boolean;
  nc: number;
};

function chooseAuth(values: string[]): Auth | null {
  const chs = parseChallenges(values);
  const digest = chs.find((c) => c.scheme === 'digest' && c.params.has('nonce'));
  if (digest) {
    const qop = (digest.params.get('qop') ?? '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .includes('auth');
    return {
      scheme: 'digest',
      realm: digest.params.get('realm') ?? '',
      nonce: digest.params.get('nonce') ?? '',
      opaque: digest.params.get('opaque'),
      algorithm: digest.params.get('algorithm'),
      qop,
      stale: (digest.params.get('stale') ?? '').toLowerCase() === 'true',
      nc: 0,
    };
  }
  const basic = chs.find((c) => c.scheme === 'basic');
  if (basic) {
    return {
      scheme: 'basic',
      realm: basic.params.get('realm') ?? '',
      nonce: '',
      opaque: undefined,
      algorithm: undefined,
      qop: false,
      stale: false,
      nc: 0,
    };
  }
  return null;
}

function authorization(auth: Auth, user: string, pass: string, method: string, uri: string): string {
  if (auth.scheme === 'basic') {
    return 'Basic ' + Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
  }
  const ha1 = md5(`${user}:${auth.realm}:${pass}`);
  const ha2 = md5(`${method}:${uri}`);
  let h = `Digest username="${user}", realm="${auth.realm}", nonce="${auth.nonce}", uri="${uri}"`;
  if (auth.qop) {
    auth.nc++;
    const nc = auth.nc.toString(16).padStart(8, '0');
    const cnonce = randomBytes(8).toString('hex');
    const response = md5(`${ha1}:${auth.nonce}:${nc}:${cnonce}:auth:${ha2}`);
    h += `, response="${response}", qop=auth, nc=${nc}, cnonce="${cnonce}"`;
  } else {
    const response = md5(`${ha1}:${auth.nonce}:${ha2}`);
    h += `, response="${response}"`;
  }
  if (auth.opaque !== undefined) h += `, opaque="${auth.opaque}"`;
  if (auth.algorithm !== undefined) h += `, algorithm=${auth.algorithm}`;
  return h;
}

// ---------------------------------------------------------------------------
// SDP

type SdpInfo = {
  sessionControl: string | undefined;
  mediaControl: string | undefined;
  pt: number;
  sprop: Buffer[];
};

function parseSdp(text: string): SdpInfo | null {
  const lines = text.split(/\r?\n/);
  let sessionControl: string | undefined;
  type Media = { kind: string; attrs: string[] };
  const medias: Media[] = [];
  let cur: Media | null = null;
  for (const raw of lines) {
    const line = raw.trim();
    if (line.startsWith('m=')) {
      const kind = line.slice(2).split(/\s+/)[0] ?? '';
      cur = { kind, attrs: [] };
      medias.push(cur);
    } else if (line.startsWith('a=')) {
      if (cur) cur.attrs.push(line.slice(2));
      else if (line.startsWith('a=control:')) sessionControl = line.slice('a=control:'.length).trim();
    }
  }
  for (const m of medias) {
    if (m.kind !== 'video') continue;
    let pt = -1;
    for (const a of m.attrs) {
      const r = /^rtpmap:\s*(\d+)\s+H264\/90000(\/.*)?\s*$/i.exec(a);
      if (r) {
        pt = Number(r[1]);
        break;
      }
    }
    if (pt < 0) continue;
    let mediaControl: string | undefined;
    const sprop: Buffer[] = [];
    for (const a of m.attrs) {
      if (a.startsWith('control:') && mediaControl === undefined) {
        mediaControl = a.slice('control:'.length).trim();
      } else if (a.startsWith('fmtp:')) {
        const f = /^fmtp:\s*(\d+)\s+(.*)$/.exec(a);
        if (!f || Number(f[1]) !== pt) continue;
        for (const part of f[2].split(';')) {
          const eq = part.indexOf('=');
          if (eq < 0) continue;
          const key = part.slice(0, eq).trim().toLowerCase();
          if (key !== 'sprop-parameter-sets') continue;
          for (const b64 of part.slice(eq + 1).trim().split(',')) {
            const s = b64.trim();
            if (s === '') continue;
            const nal = Buffer.from(s, 'base64');
            if (nal.length > 0) sprop.push(nal);
          }
        }
      }
    }
    return { sessionControl, mediaControl, pt, sprop };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Recorder connection: one per camera session (plus reconnects / size changes)

let SINK_HOST = '127.0.0.1';
let SINK_PORT = 0;

function msgHeader(type: string, len: number): Buffer {
  const b = Buffer.allocUnsafe(5);
  b[0] = type.charCodeAt(0);
  b.writeUInt32BE(len, 1);
  return b;
}

class Sink {
  camera: string;
  epoch = 0;
  w = 0;
  h = 0;
  sock: net.Socket | null = null;
  lastSps: Buffer | null = null;
  lastPps: Buffer | null = null;
  waitKey = true;
  down = false;
  closed = false;
  retry: ReturnType<typeof setTimeout> | null = null;

  constructor(camera: string) {
    this.camera = camera;
  }

  open(): void {
    const s = net.connect({ host: SINK_HOST, port: SINK_PORT });
    s.setNoDelay(true);
    s.on('error', (e) => log(this.camera, `recorder: ${e.message}`));
    s.on('data', () => {});
    s.on('close', () => {
      if (this.sock === s) {
        this.sock = null;
        this.failed();
      }
    });
    this.sock = s;
    this.lastSps = null;
    this.lastPps = null;
    this.waitKey = true;
    const body = Buffer.from(
      JSON.stringify({ camera: this.camera, epoch: this.epoch, width: this.w, height: this.h }),
      'utf8',
    );
    s.write(Buffer.concat([msgHeader('H', body.length), body]));
  }

  failed(): void {
    if (this.closed || this.down) return;
    this.down = true;
    this.retry = setTimeout(() => {
      this.retry = null;
      this.down = false;
      if (!this.closed && !this.sock && this.w > 0) this.open();
    }, 1000);
  }

  retire(s: net.Socket): void {
    s.end();
    const t = setTimeout(() => s.destroy(), SINK_CLOSE_MS);
    s.once('close', () => clearTimeout(t));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.retry) {
      clearTimeout(this.retry);
      this.retry = null;
    }
    if (this.sock) {
      const s = this.sock;
      this.sock = null;
      this.retire(s);
    }
  }

  // Returns true when the frame was handed to the connection.
  push(nals: Buffer[], key: boolean, pts: number, sps: Buffer, pps: Buffer, w: number, h: number, epoch: number): boolean {
    if (this.closed) return false;
    this.epoch = epoch;
    if (this.sock && (this.w !== w || this.h !== h)) {
      const old = this.sock;
      this.sock = null;
      this.retire(old);
    }
    if (!this.sock) {
      this.w = w;
      this.h = h;
      if (this.down || !key) return false;
      this.open();
    }
    const s = this.sock as net.Socket;
    if (s.destroyed || s.writableEnded) {
      this.sock = null;
      this.failed();
      return false;
    }
    if (this.waitKey && !key) return false;
    const needC = !(this.lastSps && this.lastPps && this.lastSps.equals(sps) && this.lastPps.equals(pps));
    let fBody = 9;
    for (const n of nals) fBody += 4 + n.length;
    const cBody = 4 + sps.length + pps.length;
    const total = 5 + fBody + (needC ? 5 + cBody : 0);
    if (s.writableLength + total > MAX_PENDING) {
      this.waitKey = true;
      return false;
    }
    const out = Buffer.allocUnsafe(total);
    let o = 0;
    if (needC) {
      out[o] = 0x43; // 'C'
      out.writeUInt32BE(cBody, o + 1);
      o += 5;
      out.writeUInt16BE(sps.length, o);
      o += 2;
      sps.copy(out, o);
      o += sps.length;
      out.writeUInt16BE(pps.length, o);
      o += 2;
      pps.copy(out, o);
      o += pps.length;
      this.lastSps = sps;
      this.lastPps = pps;
    }
    out[o] = 0x46; // 'F'
    out.writeUInt32BE(fBody, o + 1);
    o += 5;
    out[o] = key ? 1 : 0;
    o += 1;
    out.writeBigUInt64BE(BigInt(pts), o);
    o += 8;
    for (const n of nals) {
      out.writeUInt32BE(n.length, o);
      o += 4;
      n.copy(out, o);
      o += n.length;
    }
    s.write(out);
    this.waitKey = false;
    return true;
  }
}

// ---------------------------------------------------------------------------
// RTSP session

type Resp = { status: number; headers: Map<string, string[]>; body: Buffer };

type Req = {
  method: string;
  url: string;
  headers: [string, string][];
  resolve: (r: Resp) => void;
  reject: (e: Error) => void;
  authed: boolean;
  staleRetried: boolean;
};

type Frame = { ts: number; ext: number; nals: Buffer[]; broken: boolean; fu: Buffer[] | null };

function header(h: Map<string, string[]>, name: string): string | undefined {
  const v = h.get(name);
  return v && v.length > 0 ? v[0] : undefined;
}

function isLetter(b: number): boolean {
  return (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
}

class Session {
  cam: Camera;
  sink: Sink;
  sock: net.Socket | null = null;
  buf: Buffer = EMPTY;
  ended = false;
  passed = false;
  done: (passed: boolean) => void = () => {};

  cseq = 0;
  pending = new Map<number, Req>();
  auth: Auth | null = null;

  sessionId = '';
  timeoutSec = 60;
  aggregate = '';
  rtpCh = -1;
  rtcpCh = -1;
  pt = -1;

  watchdog: ReturnType<typeof setInterval> | null = null;
  kaTimer: ReturnType<typeof setTimeout> | null = null;
  lastRtp = Date.now();

  // Depacketizer state
  ssrc: number | null = null;
  expSeq: number | null = null;
  cur: Frame | null = null;
  needKey = false;
  sps: Buffer | null = null;
  pps: Buffer | null = null;
  dimSps: Buffer | null = null;
  dims: { w: number; h: number } | null = null;

  // Timing
  last32 = 0;
  lastExt: number | null = null;
  srExt: number | null = null;
  epoch = 0;

  constructor(cam: Camera) {
    this.cam = cam;
    this.sink = new Sink(cam.camera);
  }

  run(): Promise<boolean> {
    return new Promise<boolean>((resolve) => {
      this.done = resolve;
      this.start().catch((e: unknown) => this.end(e instanceof Error ? e.message : String(e)));
    });
  }

  async start(): Promise<void> {
    const url = this.cam.url;
    const { host, port } = rtspHostPort(url);
    this.lastRtp = Date.now();
    this.watchdog = setInterval(() => {
      if (Date.now() - this.lastRtp > NO_RTP_MS) this.end('no RTP for 5 seconds');
    }, 200);
    const sock = net.connect({ host, port });
    this.sock = sock;
    sock.setNoDelay(true);
    sock.on('data', (d: Buffer) => this.onData(d));
    sock.on('error', (e) => this.end(`camera connection: ${e.message}`));
    sock.on('close', () => this.end('camera connection closed'));

    const desc = await this.request('DESCRIBE', url, [['Accept', 'application/sdp']]);
    const sdp = parseSdp(desc.body.toString('utf8'));
    if (!sdp) throw new Error('no H264/90000 video media in SDP');
    let base = url;
    const cb = header(desc.headers, 'content-base') ?? header(desc.headers, 'content-location');
    if (cb !== undefined && cb.trim() !== '') base = resolveUri(url, cb.trim());
    this.aggregate = sdp.sessionControl !== undefined ? resolveControl(base, sdp.sessionControl) : url;
    const control = sdp.mediaControl !== undefined ? resolveControl(base, sdp.mediaControl) : this.aggregate;
    this.pt = sdp.pt;
    for (const nal of sdp.sprop) {
      const t = nal[0] & 0x1f;
      if (t === 7) this.sps = nal;
      else if (t === 8) this.pps = nal;
    }

    const setup = await this.request('SETUP', control, [['Transport', 'RTP/AVP/TCP;unicast;interleaved=0-1']]);
    const transport = (setup.headers.get('transport') ?? []).join(',');
    const il = /interleaved\s*=\s*(\d+)(?:\s*-\s*(\d+))?/i.exec(transport);
    if (il) {
      this.rtpCh = Number(il[1]);
      this.rtcpCh = il[2] !== undefined ? Number(il[2]) : this.rtpCh + 1;
    } else {
      this.rtpCh = 0;
      this.rtcpCh = 1;
    }
    const sess = header(setup.headers, 'session');
    if (sess === undefined) throw new Error('SETUP reply has no Session');
    const parts = sess.split(';');
    this.sessionId = parts[0].trim();
    for (const p of parts.slice(1)) {
      const m = /^\s*timeout\s*=\s*(\d+)\s*$/i.exec(p);
      if (m && Number(m[1]) > 0) this.timeoutSec = Number(m[1]);
    }

    const play = this.request('PLAY', this.aggregate, [
      ['Session', this.sessionId],
      ['Range', 'npt=0.000-'],
    ]);
    this.scheduleKeepalive();
    await play;
    log(this.cam.camera, 'playing');
  }

  scheduleKeepalive(): void {
    if (this.ended) return;
    const ms = Math.max(250, Math.floor((this.timeoutSec * 1000) / 3 * 0.75));
    this.kaTimer = setTimeout(() => {
      this.kaTimer = null;
      if (this.ended) return;
      this.request('GET_PARAMETER', this.aggregate, [['Session', this.sessionId]]).catch(() => {});
      this.scheduleKeepalive();
    }, ms);
  }

  end(reason: string): void {
    if (this.ended) return;
    this.ended = true;
    if (this.watchdog) clearInterval(this.watchdog);
    if (this.kaTimer) clearTimeout(this.kaTimer);
    this.watchdog = null;
    this.kaTimer = null;
    const pend = [...this.pending.values()];
    this.pending.clear();
    for (const r of pend) r.reject(new Error('session ended'));
    if (this.sock) this.sock.destroy();
    this.cur = null;
    this.buf = EMPTY;
    this.sink.close();
    log(this.cam.camera, `session over: ${reason}`);
    this.done(this.passed);
  }

  // ---- requests

  request(method: string, url: string, headers: [string, string][]): Promise<Resp> {
    return new Promise<Resp>((resolve, reject) => {
      if (this.ended) {
        reject(new Error('session ended'));
        return;
      }
      this.send({ method, url, headers, resolve, reject, authed: false, staleRetried: false });
    });
  }

  send(r: Req): void {
    const sock = this.sock;
    if (!sock || this.ended) {
      r.reject(new Error('session ended'));
      return;
    }
    const cseq = ++this.cseq;
    r.authed = this.auth !== null;
    let s = `${r.method} ${r.url} RTSP/1.0\r\nCSeq: ${cseq}\r\n`;
    if (this.auth) {
      s += `Authorization: ${authorization(this.auth, this.cam.username ?? '', this.cam.password ?? '', r.method, r.url)}\r\n`;
    }
    for (const [k, v] of r.headers) s += `${k}: ${v}\r\n`;
    s += 'User-Agent: nuhk-rtsp/1.0\r\n\r\n';
    this.pending.set(cseq, r);
    sock.write(s);
  }

  // ---- input

  onData(chunk: Buffer): void {
    if (this.ended) return;
    this.buf = this.buf.length > 0 ? Buffer.concat([this.buf, chunk]) : chunk;
    const buf = this.buf;
    let off = 0;
    try {
      while (off < buf.length && !this.ended) {
        const b = buf[off];
        if (b === 0x24) {
          if (buf.length - off < 4) break;
          const n = buf.readUInt16BE(off + 2);
          if (buf.length - off < 4 + n) break;
          const ch = buf[off + 1];
          const pkt = buf.subarray(off + 4, off + 4 + n);
          off += 4 + n;
          this.onInterleaved(ch, pkt);
        } else if (b === 0x0d || b === 0x0a) {
          off++;
        } else {
          if (!isLetter(b)) throw new Error('unreadable data from camera');
          const e1 = buf.indexOf('\r\n\r\n', off, 'latin1');
          const e2 = buf.indexOf('\n\n', off, 'latin1');
          let hdrEnd: number;
          let bodyStart: number;
          if (e1 >= 0 && (e2 < 0 || e1 < e2)) {
            hdrEnd = e1;
            bodyStart = e1 + 4;
          } else if (e2 >= 0) {
            hdrEnd = e2;
            bodyStart = e2 + 2;
          } else {
            if (buf.length - off > 65536) throw new Error('unreadable data from camera');
            // Check what we have so far is plausible text.
            for (let i = off; i < buf.length; i++) {
              const c = buf[i];
              if (c < 0x09 || (c > 0x0d && c < 0x20) || c > 0x7e) throw new Error('unreadable data from camera');
            }
            break;
          }
          const text = buf.toString('latin1', off, hdrEnd);
          for (let i = 0; i < text.length; i++) {
            const c = text.charCodeAt(i);
            if (c < 0x09 || (c > 0x0d && c < 0x20) || c > 0x7e) throw new Error('unreadable data from camera');
          }
          const lines = text.split(/\r?\n/);
          const start = lines[0];
          const headers = new Map<string, string[]>();
          let lastName = '';
          for (let i = 1; i < lines.length; i++) {
            const line = lines[i];
            if (line === '') continue;
            if ((line[0] === ' ' || line[0] === '\t') && lastName !== '') {
              const arr = headers.get(lastName) as string[];
              arr[arr.length - 1] += ' ' + line.trim();
              continue;
            }
            const c = line.indexOf(':');
            if (c <= 0) throw new Error('unreadable header from camera');
            const name = line.slice(0, c).trim().toLowerCase();
            const value = line.slice(c + 1).trim();
            const arr = headers.get(name);
            if (arr) arr.push(value);
            else headers.set(name, [value]);
            lastName = name;
          }
          const clRaw = header(headers, 'content-length');
          let cl = 0;
          if (clRaw !== undefined) {
            if (!/^\d+$/.test(clRaw)) throw new Error('bad Content-Length');
            cl = Number(clRaw);
            if (cl > 4 * 1024 * 1024) throw new Error('Content-Length too large');
          }
          if (buf.length - bodyStart < cl) break;
          const body = buf.subarray(bodyStart, bodyStart + cl);
          off = bodyStart + cl;
          this.onMessage(start, headers, body);
        }
      }
    } catch (e) {
      this.end(e instanceof Error ? e.message : String(e));
      return;
    }
    if (this.ended) return;
    this.buf = off >= buf.length ? EMPTY : buf.subarray(off);
  }

  onMessage(start: string, headers: Map<string, string[]>, body: Buffer): void {
    if (start.startsWith('RTSP/')) {
      const m = /^RTSP\/\d+\.\d+\s+(\d{3})(\s.*)?$/.exec(start);
      if (!m) throw new Error('unreadable status line');
      this.onResponse(Number(m[1]), headers, body);
      return;
    }
    const m = /^[A-Za-z_-]+\s+\S+\s+RTSP\/\d+\.\d+\s*$/.exec(start);
    if (!m) throw new Error('unreadable request line');
    const cseq = header(headers, 'cseq');
    let s = 'RTSP/1.0 501 Not Implemented\r\n';
    if (cseq !== undefined) s += `CSeq: ${cseq}\r\n`;
    if (this.sessionId !== '') s += `Session: ${this.sessionId}\r\n`;
    s += '\r\n';
    if (this.sock) this.sock.write(s);
  }

  onResponse(status: number, headers: Map<string, string[]>, body: Buffer): void {
    const cseqRaw = header(headers, 'cseq');
    if (cseqRaw === undefined) return;
    const cseq = Number(cseqRaw.trim());
    const r = this.pending.get(cseq);
    if (!r) return;
    this.pending.delete(cseq);
    if (status === 401) {
      const chosen = chooseAuth(headers.get('www-authenticate') ?? []);
      if (chosen) {
        if (!r.authed) {
          this.auth = chosen;
          this.send(r);
          return;
        }
        if (chosen.scheme === 'digest' && chosen.stale && !r.staleRetried) {
          r.staleRetried = true;
          this.auth = chosen;
          this.send(r);
          return;
        }
      }
      const reason = `${r.method}: 401 not answerable`;
      r.reject(new Error(reason));
      this.end(reason);
      return;
    }
    if (status < 200 || status > 299) {
      const reason = `${r.method}: status ${status}`;
      r.reject(new Error(reason));
      this.end(reason);
      return;
    }
    r.resolve({ status, headers, body });
  }

  onInterleaved(ch: number, pkt: Buffer): void {
    if (ch === this.rtpCh) this.onRtp(pkt);
    else if (ch === this.rtcpCh) this.onRtcp(pkt);
  }

  unwrap(ts32: number): number {
    if (this.lastExt === null) {
      this.lastExt = ts32;
      this.last32 = ts32;
      return ts32;
    }
    const diff = (ts32 - this.last32) | 0;
    this.lastExt += diff;
    this.last32 = ts32;
    return this.lastExt;
  }

  onRtcp(pkt: Buffer): void {
    let off = 0;
    while (off + 4 <= pkt.length) {
      if (pkt[off] >> 6 !== 2) return;
      const pt = pkt[off + 1];
      const len = (pkt.readUInt16BE(off + 2) + 1) * 4;
      if (off + len > pkt.length) return;
      if (pt === 200 && len >= 28 && this.srExt === null) {
        const ssrc = pkt.readUInt32BE(off + 4);
        if (this.ssrc === null || ssrc === this.ssrc) {
          const msw = pkt.readUInt32BE(off + 8);
          const lsw = pkt.readUInt32BE(off + 12);
          const rtpTs = pkt.readUInt32BE(off + 16);
          this.epoch = msw * 1000 + Math.floor((lsw * 1000) / 4294967296) - 2208988800000;
          this.srExt = this.unwrap(rtpTs);
        }
      }
      off += len;
    }
  }

  onRtp(pkt: Buffer): void {
    if (pkt.length < 12 || pkt[0] >> 6 !== 2) return; // not a usable RTP packet
    const b0 = pkt[0];
    const cc = b0 & 0x0f;
    let off = 12 + cc * 4;
    let end = pkt.length;
    if (b0 & 0x10) {
      if (off + 4 > end) return;
      off += 4 + pkt.readUInt16BE(off + 2) * 4;
    }
    if (b0 & 0x20) {
      const pad = pkt[end - 1];
      end -= pad;
    }
    if (off > end) return;
    this.lastRtp = Date.now();
    const pt = pkt[1] & 0x7f;
    if (pt !== this.pt) return;
    const ssrc = pkt.readUInt32BE(8);
    if (this.ssrc === null) this.ssrc = ssrc;
    else if (ssrc !== this.ssrc) return;
    const marker = (pkt[1] & 0x80) !== 0;
    const seq = pkt.readUInt16BE(2);
    const ts = pkt.readUInt32BE(4);
    this.depacketize(seq, ts, marker, pkt.subarray(off, end));
  }

  // ---- H.264 depacketization (RFC 6184)

  depacketize(seq: number, ts: number, marker: boolean, payload: Buffer): void {
    let gap = false;
    if (this.expSeq !== null) {
      const d = (seq - this.expSeq) & 0xffff;
      if (d >= 0x8000) return; // duplicate or late packet
      if (d !== 0) gap = true;
    }
    this.expSeq = (seq + 1) & 0xffff;
    if (gap && this.cur) {
      // The frame in progress was not complete: lost.
      this.cur = null;
      this.needKey = true;
    }
    if (this.cur && this.cur.ts !== ts) {
      const f = this.cur;
      this.cur = null;
      this.complete(f);
    }
    if (!this.cur) {
      this.cur = { ts, ext: this.unwrap(ts), nals: [], broken: false, fu: null };
    }
    const f = this.cur;
    if (gap) this.breakFrame(f);
    if (!f.broken) this.addPayload(f, payload);
    if (marker) {
      this.cur = null;
      this.complete(f);
    }
  }

  breakFrame(f: Frame): void {
    f.broken = true;
    f.nals = [];
    f.fu = null;
  }

  addPayload(f: Frame, p: Buffer): void {
    if (p.length < 1) {
      this.breakFrame(f);
      return;
    }
    const t = p[0] & 0x1f;
    if (t >= 1 && t <= 23) {
      if (f.fu) {
        this.breakFrame(f);
        return;
      }
      f.nals.push(p);
    } else if (t === 24) {
      if (f.fu) {
        this.breakFrame(f);
        return;
      }
      let off = 1;
      const add: Buffer[] = [];
      while (off < p.length) {
        if (off + 2 > p.length) {
          this.breakFrame(f);
          return;
        }
        const n = p.readUInt16BE(off);
        off += 2;
        if (off + n > p.length) {
          this.breakFrame(f);
          return;
        }
        if (n > 0) add.push(p.subarray(off, off + n));
        off += n;
      }
      for (const n of add) f.nals.push(n);
    } else if (t === 28) {
      if (p.length < 2) {
        this.breakFrame(f);
        return;
      }
      const fh = p[1];
      const s = (fh & 0x80) !== 0;
      const e = (fh & 0x40) !== 0;
      if (s) {
        if (f.fu) {
          this.breakFrame(f);
          return;
        }
        f.fu = [Buffer.from([(p[0] & 0xe0) | (fh & 0x1f)])];
      } else if (!f.fu) {
        this.breakFrame(f);
        return;
      }
      f.fu.push(p.subarray(2));
      if (e) {
        f.nals.push(Buffer.concat(f.fu));
        f.fu = null;
      }
    } else {
      this.breakFrame(f);
    }
  }

  complete(f: Frame): void {
    if (f.fu) this.breakFrame(f);
    if (f.broken) {
      this.needKey = true;
      return;
    }
    const rest: Buffer[] = [];
    let key = false;
    for (const nal of f.nals) {
      const t = nal[0] & 0x1f;
      if (t === 7) {
        if (!this.sps || !this.sps.equals(nal)) this.sps = Buffer.from(nal);
      } else if (t === 8) {
        if (!this.pps || !this.pps.equals(nal)) this.pps = Buffer.from(nal);
      } else {
        rest.push(nal);
        if (t === 5) key = true;
      }
    }
    if (rest.length === 0) return;
    if (this.needKey) {
      if (!key) return;
      this.needKey = false;
    }
    this.emit(f.ext, rest, key);
  }

  emit(ext: number, nals: Buffer[], key: boolean): void {
    if (this.srExt === null) return;
    const pts = ext - this.srExt;
    if (pts < 0) return;
    if (!this.sps || !this.pps) return;
    if (this.dimSps !== this.sps) {
      this.dimSps = this.sps;
      this.dims = spsDims(this.sps);
    }
    if (!this.dims) return;
    if (this.sink.push(nals, key, pts, this.sps, this.pps, this.dims.w, this.dims.h, this.epoch)) {
      this.passed = true;
    }
  }
}

// ---------------------------------------------------------------------------
// Main

async function runCamera(cam: Camera): Promise<void> {
  let fails = 0;
  for (;;) {
    let passed = false;
    try {
      passed = await new Session(cam).run();
    } catch (e) {
      log(cam.camera, `session error: ${e instanceof Error ? e.message : String(e)}`);
    }
    if (passed) fails = 0;
    const delay = Math.min(1000 * 2 ** fails, 30000);
    if (fails < 10) fails++;
    await sleep(delay);
  }
}

function main(): void {
  process.on('uncaughtException', (e) => {
    process.stderr.write(`uncaught: ${e instanceof Error ? e.stack : String(e)}\n`);
  });
  process.on('unhandledRejection', (e) => {
    process.stderr.write(`unhandled rejection: ${e instanceof Error ? e.stack : String(e)}\n`);
  });

  const camerasPath = process.env.CAMERAS;
  const sinkAddr = process.env.SINK;
  if (!camerasPath || !sinkAddr) {
    process.stderr.write('CAMERAS and SINK must be set\n');
    process.exit(2);
  }
  const sink = parseHostPort(sinkAddr);
  SINK_HOST = sink.host;
  SINK_PORT = sink.port;
  const cams = JSON.parse(readFileSync(camerasPath, 'utf8')) as Camera[];
  if (!Array.isArray(cams)) {
    process.stderr.write('CAMERAS must hold a JSON list\n');
    process.exit(2);
  }
  for (const c of cams) {
    const cam: Camera = {
      camera: String(c.camera),
      url: String(c.url),
      username: c.username ? String(c.username) : '',
      password: c.password ? String(c.password) : '',
    };
    void runCamera(cam);
  }
}

main();

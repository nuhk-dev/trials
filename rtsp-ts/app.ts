// RTSP (RFC 2326) client: pulls H.264 over interleaved RTP/TCP from IP cameras
// and passes every complete, unbroken frame on to a recorder over TCP.
// Runs with `node app.ts` (Node 24 type stripping: erasable TypeScript only).

import * as net from 'node:net';
import * as fs from 'node:fs';
import * as crypto from 'node:crypto';

// ---------------------------------------------------------------- constants

const SINK_LIMIT = 8 * 1024 * 1024; // bytes waiting to be sent to the recorder
const RTP_SILENCE_MS = 5000; // no RTP for this long ends the session
const HANDSHAKE_MS = 10000; // DESCRIBE/SETUP/PLAY must finish within this
const SINK_RETRY_MS = 1000;
const SINK_CONNECT_MS = 5000;
const SINK_CLOSE_MS = 1000;
const MAX_HEADER = 65536;
const MAX_BODY = 1024 * 1024;
const NTP_UNIX_OFFSET = 2208988800;
const TWO32 = 4294967296;
const EMPTY = Buffer.alloc(0);

// ---------------------------------------------------------------- types

type Camera = { camera: string; url: string; username: string; password: string };

type Resp = { status: number; headers: Map<string, string[]>; body: Buffer };

type Pending = { resolve: (r: Resp) => void; reject: (e: Error) => void };

type Challenge = { scheme: string; params: Map<string, string> };

type AuthState =
  | { kind: 'basic' }
  | {
      kind: 'digest';
      realm: string;
      nonce: string;
      opaque: string | undefined;
      algorithm: string | undefined;
      qop: boolean;
      nc: number;
    };

type Frame = {
  ts: number;
  nals: Buffer[];
  lost: boolean;
  fu: Buffer[] | null;
};

type Media = { type: string; attrs: string[] };

// ---------------------------------------------------------------- helpers

function log(...a: unknown[]): void {
  console.error(new Date().toISOString(), ...a);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function md5(s: string): string {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function header(h: Map<string, string[]>, name: string): string | undefined {
  const v = h.get(name);
  return v && v.length > 0 ? v[0] : undefined;
}

function quote(s: string): string {
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

// ---------------------------------------------------------------- RFC 3986 resolution

type Uri = {
  scheme: string | undefined;
  authority: string | undefined;
  path: string;
  query: string | undefined;
};

function parseUri(s: string): Uri {
  const m = /^(?:([^:/?#]+):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/s.exec(s);
  if (!m) return { scheme: undefined, authority: undefined, path: s, query: undefined };
  return { scheme: m[1], authority: m[2], path: m[3] ?? '', query: m[4] };
}

function removeDotSegments(path: string): string {
  let input = path;
  const out: string[] = [];
  while (input.length > 0) {
    if (input.startsWith('../')) input = input.slice(3);
    else if (input.startsWith('./')) input = input.slice(2);
    else if (input.startsWith('/./')) input = input.slice(2);
    else if (input === '/.') input = '/';
    else if (input.startsWith('/../')) {
      input = input.slice(3);
      out.pop();
    } else if (input === '/..') {
      input = '/';
      out.pop();
    } else if (input === '.' || input === '..') input = '';
    else {
      const start = input.startsWith('/') ? 1 : 0;
      let i = input.indexOf('/', start);
      if (i < 0) i = input.length;
      out.push(input.slice(0, i));
      input = input.slice(i);
    }
  }
  return out.join('');
}

function mergePaths(base: Uri, ref: string): string {
  if (base.authority !== undefined && base.path === '') return '/' + ref;
  const i = base.path.lastIndexOf('/');
  return i < 0 ? ref : base.path.slice(0, i + 1) + ref;
}

function resolveUri(baseStr: string, refStr: string): string {
  const B = parseUri(baseStr);
  const R = parseUri(refStr);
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
        if (R.path.startsWith('/')) path = removeDotSegments(R.path);
        else path = removeDotSegments(mergePaths(B, R.path));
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
  return out;
}

function resolveControl(base: string, control: string): string {
  const c = control.trim();
  if (c === '*' || c === '') return base;
  return resolveUri(base, c);
}

// ---------------------------------------------------------------- SDP

function parseSdp(text: string): { session: string[]; media: Media[] } {
  const session: string[] = [];
  const media: Media[] = [];
  let cur: Media | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('m=')) {
      const parts = line.slice(2).trim().split(/\s+/);
      cur = { type: (parts[0] ?? '').toLowerCase(), attrs: [] };
      media.push(cur);
    } else if (line.startsWith('a=')) {
      (cur ? cur.attrs : session).push(line.slice(2));
    }
  }
  return { session, media };
}

function sdpAttr(attrs: string[], name: string): string | undefined {
  const prefix = name + ':';
  for (const a of attrs) {
    if (a.toLowerCase().startsWith(prefix)) return a.slice(prefix.length);
  }
  return undefined;
}

// ---------------------------------------------------------------- authentication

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
      let k = j;
      while (k < n && isWs(v[k])) k++;
      if (cur && k < n && v[k] === '=' && tok.length > 0) {
        k++;
        while (k < n && isWs(v[k])) k++;
        let val = '';
        if (k < n && v[k] === '"') {
          k++;
          while (k < n && v[k] !== '"') {
            if (v[k] === '\\' && k + 1 < n) k++;
            val += v[k];
            k++;
          }
          k++; // closing quote
        } else {
          let e = k;
          while (e < n && v[e] !== ',') e++;
          val = v.slice(k, e).trim();
          k = e;
        }
        cur.params.set(tok.toLowerCase(), val);
        i = k;
      } else if (tok.length > 0) {
        cur = { scheme: tok.toLowerCase(), params: new Map() };
        out.push(cur);
        i = j;
      } else {
        i = j + 1; // stray '='
      }
    }
  }
  return out;
}

function isMd5Digest(c: Challenge): boolean {
  if (c.scheme !== 'digest') return false;
  const alg = c.params.get('algorithm');
  return alg === undefined || alg.toUpperCase() === 'MD5';
}

function digestFrom(c: Challenge): AuthState {
  const qop = (c.params.get('qop') ?? '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .includes('auth');
  return {
    kind: 'digest',
    realm: c.params.get('realm') ?? '',
    nonce: c.params.get('nonce') ?? '',
    opaque: c.params.get('opaque'),
    algorithm: c.params.get('algorithm'),
    qop,
    nc: 0,
  };
}

function chooseAuth(chs: Challenge[]): AuthState | null {
  const d = chs.find(isMd5Digest);
  if (d) return digestFrom(d);
  if (chs.some((c) => c.scheme === 'basic')) return { kind: 'basic' };
  return null;
}

// ---------------------------------------------------------------- H.264 SPS

class Bits {
  d: Buffer;
  pos = 0;
  constructor(d: Buffer) {
    this.d = d;
  }
  u1(): number {
    const byte = this.pos >> 3;
    if (byte >= this.d.length) throw new Error('SPS truncated');
    const v = (this.d[byte] >> (7 - (this.pos & 7))) & 1;
    this.pos++;
    return v;
  }
  u(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 2 + this.u1();
    return v;
  }
  ue(): number {
    let z = 0;
    while (this.u1() === 0) {
      z++;
      if (z > 31) throw new Error('bad exp-golomb');
    }
    return 2 ** z - 1 + this.u(z);
  }
  se(): number {
    const k = this.ue();
    return k % 2 === 1 ? (k + 1) / 2 : -(k / 2);
  }
}

function unescapeRbsp(nal: Buffer): Buffer {
  const out = Buffer.allocUnsafe(nal.length);
  let o = 0;
  let zeros = 0;
  for (let i = 1; i < nal.length; i++) {
    const b = nal[i];
    if (zeros >= 2 && b === 3) {
      zeros = 0;
      continue;
    }
    out[o++] = b;
    zeros = b === 0 ? zeros + 1 : 0;
  }
  return out.subarray(0, o);
}

function skipScalingList(r: Bits, size: number): void {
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

function spsSize(sps: Buffer): { width: number; height: number } | null {
  try {
    const r = new Bits(unescapeRbsp(sps));
    const profile = r.u(8);
    r.u(8); // constraint flags
    r.u(8); // level
    r.ue(); // seq_parameter_set_id
    let chroma = 1;
    let separate = 0;
    if ([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135].includes(profile)) {
      chroma = r.ue();
      if (chroma === 3) separate = r.u1();
      r.ue(); // bit_depth_luma_minus8
      r.ue(); // bit_depth_chroma_minus8
      r.u1(); // qpprime_y_zero_transform_bypass_flag
      if (r.u1()) {
        const count = chroma === 3 ? 12 : 8;
        for (let i = 0; i < count; i++) {
          if (r.u1()) skipScalingList(r, i < 6 ? 16 : 64);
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
      const n = r.ue();
      for (let i = 0; i < n; i++) r.se();
    }
    r.ue(); // max_num_ref_frames
    r.u1(); // gaps_in_frame_num_value_allowed_flag
    const wMbs = r.ue() + 1;
    const hMapUnits = r.ue() + 1;
    const frameMbsOnly = r.u1();
    if (!frameMbsOnly) r.u1(); // mb_adaptive_frame_field_flag
    r.u1(); // direct_8x8_inference_flag
    let width = wMbs * 16;
    let height = (2 - frameMbsOnly) * hMapUnits * 16;
    if (r.u1()) {
      const left = r.ue();
      const right = r.ue();
      const top = r.ue();
      const bottom = r.ue();
      const arrayType = separate ? 0 : chroma;
      let cropX: number;
      let cropY: number;
      if (arrayType === 0) {
        cropX = 1;
        cropY = 2 - frameMbsOnly;
      } else {
        const subW = chroma === 3 ? 1 : 2;
        const subH = chroma === 1 ? 2 : 1;
        cropX = subW;
        cropY = subH * (2 - frameMbsOnly);
      }
      width -= (left + right) * cropX;
      height -= (top + bottom) * cropY;
    }
    if (width <= 0 || height <= 0) return null;
    return { width, height };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- recorder connection

function msg(type: number, body: Buffer): Buffer {
  const m = Buffer.allocUnsafe(5 + body.length);
  m[0] = type;
  m.writeUInt32BE(body.length, 1);
  body.copy(m, 5);
  return m;
}

function configMsg(sps: Buffer, pps: Buffer): Buffer {
  const total = 5 + 2 + sps.length + 2 + pps.length;
  const m = Buffer.allocUnsafe(total);
  m[0] = 0x43; // 'C'
  m.writeUInt32BE(total - 5, 1);
  let o = 5;
  m.writeUInt16BE(sps.length, o);
  o += 2;
  sps.copy(m, o);
  o += sps.length;
  m.writeUInt16BE(pps.length, o);
  o += 2;
  pps.copy(m, o);
  return m;
}

function frameMsg(key: boolean, pts: number, nals: Buffer[]): Buffer {
  let total = 5 + 1 + 8;
  for (const n of nals) total += 4 + n.length;
  const m = Buffer.allocUnsafe(total);
  m[0] = 0x46; // 'F'
  m.writeUInt32BE(total - 5, 1);
  m[5] = key ? 1 : 0;
  m.writeBigUInt64BE(BigInt(pts), 6);
  let o = 14;
  for (const n of nals) {
    m.writeUInt32BE(n.length, o);
    o += 4;
    n.copy(m, o);
    o += n.length;
  }
  return m;
}

function retireSocket(s: net.Socket): void {
  // Flush what is queued, then close; never take longer than SINK_CLOSE_MS.
  const t = setTimeout(() => s.destroy(), SINK_CLOSE_MS);
  s.once('close', () => clearTimeout(t));
  s.end();
}

// One per camera session. Owns at most one live recorder connection.
class Sink {
  camera: string;
  host: string;
  port: number;
  epoch: number;
  sock: net.Socket | null = null;
  started = false; // H has been sent on sock
  dropping = false; // over the limit: drop until a keyframe that fits
  width = -1;
  height = -1;
  lastSps: Buffer | null = null;
  lastPps: Buffer | null = null;
  retryTimer: ReturnType<typeof setTimeout> | null = null;
  closed = false;

  constructor(camera: string, host: string, port: number, epoch: number) {
    this.camera = camera;
    this.host = host;
    this.port = port;
    this.epoch = epoch;
  }

  open(): void {
    const s = net.connect({ host: this.host, port: this.port });
    this.sock = s;
    this.started = false;
    this.dropping = false;
    this.lastSps = null;
    this.lastPps = null;
    let connected = false;
    const ct = setTimeout(() => {
      if (!connected) s.destroy();
    }, SINK_CONNECT_MS);
    s.once('connect', () => {
      connected = true;
      clearTimeout(ct);
      s.setNoDelay(true);
    });
    s.on('error', (e) => {
      if (this.sock === s) log(this.camera, 'recorder:', e.message);
    });
    s.on('close', () => {
      clearTimeout(ct);
      if (this.sock === s) this.failed();
    });
    s.resume(); // discard anything the recorder sends; lets us see its close
  }

  failed(): void {
    this.sock = null;
    this.started = false;
    if (this.closed || this.retryTimer) return;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      if (!this.closed && !this.sock) this.open();
    }, SINK_RETRY_MS);
  }

  // Returns true when the frame was handed to the recorder connection.
  sendFrame(
    key: boolean,
    pts: number,
    nals: Buffer[],
    sps: Buffer,
    pps: Buffer,
    width: number,
    height: number,
  ): boolean {
    if (this.closed) return false;
    if (this.sock && this.started && (width !== this.width || height !== this.height)) {
      const old = this.sock;
      this.sock = null;
      this.started = false;
      retireSocket(old);
      this.open();
    }
    if (!this.sock) {
      if (this.retryTimer || !key) return false;
      this.open();
    }
    const s = this.sock;
    if (!s) return false;
    if (!this.started) {
      if (!key) return false;
      const h = msg(
        0x48, // 'H'
        Buffer.from(
          JSON.stringify({ camera: this.camera, epoch: this.epoch, width, height }),
          'utf8',
        ),
      );
      const c = configMsg(sps, pps);
      const f = frameMsg(true, pts, nals);
      if (s.writableLength + h.length + c.length + f.length > SINK_LIMIT) return false;
      s.write(h);
      s.write(c);
      s.write(f);
      this.started = true;
      this.dropping = false;
      this.width = width;
      this.height = height;
      this.lastSps = sps;
      this.lastPps = pps;
      return true;
    }
    if (this.dropping && !key) return false;
    const needC =
      !this.lastSps || !this.lastPps || !this.lastSps.equals(sps) || !this.lastPps.equals(pps);
    const c = needC ? configMsg(sps, pps) : null;
    const f = frameMsg(key, pts, nals);
    const size = f.length + (c ? c.length : 0);
    if (s.writableLength + size > SINK_LIMIT) {
      this.dropping = true;
      return false;
    }
    if (c) {
      s.write(c);
      this.lastSps = sps;
      this.lastPps = pps;
    }
    s.write(f);
    this.dropping = false;
    return true;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    const s = this.sock;
    this.sock = null;
    if (s) retireSocket(s);
  }
}

// ---------------------------------------------------------------- camera session

class Session {
  cam: Camera;
  sinkHost: string;
  sinkPort: number;
  sock: net.Socket | null = null;
  buf: Buffer = EMPTY;
  cseq = 0;
  pending = new Map<number, Pending>();
  ended = false;
  passed = false;
  doneResolve: () => void = () => {};
  done: Promise<void>;
  watchdog: ReturnType<typeof setInterval> | null = null;
  keepaliveTimer: ReturnType<typeof setTimeout> | null = null;
  keepaliveMs = 15000;
  auth: AuthState | null = null;
  sessionId: string | null = null;
  aggregate = '';
  rtpCh = 0;
  rtcpCh = 1;
  playing = false;
  startedAt = Date.now();
  lastRtpAt = 0;
  playAt = 0;
  // video
  pt = -1;
  ssrc: number | null = null;
  lastSeq: number | null = null;
  cur: Frame | null = null;
  lostChain = false;
  sps: Buffer | null = null;
  pps: Buffer | null = null;
  sizeOf: Buffer | null = null;
  size: { width: number; height: number } | null = null;
  // timing
  srExt: number | null = null;
  haveRef = false;
  refExt = 0;
  epoch = 0;
  sink: Sink | null = null;

  constructor(cam: Camera, sinkHost: string, sinkPort: number) {
    this.cam = cam;
    this.sinkHost = sinkHost;
    this.sinkPort = sinkPort;
    this.done = new Promise((r) => {
      this.doneResolve = r;
    });
  }

  // Resolves when the session is over; true if it passed on a frame.
  async run(): Promise<boolean> {
    let host: string;
    let port: number;
    try {
      const u = new URL(this.cam.url);
      host = u.hostname.replace(/^\[(.*)\]$/, '$1');
      port = u.port ? Number(u.port) : 554;
      if (!host || !(port > 0 && port < 65536)) throw new Error('bad host/port');
    } catch (e) {
      log(this.cam.camera, 'bad url:', errMsg(e));
      return false;
    }
    const s = net.connect({ host, port });
    this.sock = s;
    s.setNoDelay(true);
    s.on('data', (d: Buffer) => {
      try {
        this.onData(d);
      } catch (e) {
        this.end('error: ' + errMsg(e));
      }
    });
    s.on('error', (e) => this.end('camera socket: ' + e.message));
    s.on('close', () => this.end('camera closed the connection'));
    this.watchdog = setInterval(() => this.checkAlive(), 250);
    this.handshake().catch((e) => this.end(errMsg(e)));
    await this.done;
    return this.passed;
  }

  end(reason: string): void {
    if (this.ended) return;
    this.ended = true;
    log(this.cam.camera, 'session over:', reason);
    if (this.watchdog) clearInterval(this.watchdog);
    if (this.keepaliveTimer) clearTimeout(this.keepaliveTimer);
    this.watchdog = null;
    this.keepaliveTimer = null;
    if (this.sock) this.sock.destroy();
    const err = new Error('session over');
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
    this.cur = null;
    this.buf = EMPTY;
    if (this.sink) this.sink.close();
    this.doneResolve();
  }

  checkAlive(): void {
    if (this.ended) return;
    const now = Date.now();
    if (!this.playing) {
      if (now - this.startedAt > HANDSHAKE_MS) this.end('handshake timed out');
      return;
    }
    if (now - Math.max(this.lastRtpAt, this.playAt) > RTP_SILENCE_MS) {
      this.end('no RTP for 5 seconds');
    }
  }

  // ------------------------------------------------ RTSP requests

  authHeader(method: string, uri: string): string {
    const a = this.auth;
    if (!a) return '';
    const user = this.cam.username ?? '';
    const pass = this.cam.password ?? '';
    if (a.kind === 'basic') {
      return 'Basic ' + Buffer.from(user + ':' + pass, 'utf8').toString('base64');
    }
    const ha1 = md5(`${user}:${a.realm}:${pass}`);
    const ha2 = md5(`${method}:${uri}`);
    let h =
      `Digest username=${quote(user)}, realm=${quote(a.realm)}, nonce=${quote(a.nonce)}, ` +
      `uri=${quote(uri)}`;
    let response: string;
    let tail = '';
    if (a.qop) {
      a.nc++;
      const nc = a.nc.toString(16).padStart(8, '0');
      const cnonce = crypto.randomBytes(8).toString('hex');
      response = md5(`${ha1}:${a.nonce}:${nc}:${cnonce}:auth:${ha2}`);
      tail = `, qop=auth, nc=${nc}, cnonce=${quote(cnonce)}`;
    } else {
      response = md5(`${ha1}:${a.nonce}:${ha2}`);
    }
    h += `, response=${quote(response)}`;
    if (a.algorithm !== undefined) h += `, algorithm=${a.algorithm}`;
    if (a.opaque !== undefined) h += `, opaque=${quote(a.opaque)}`;
    return h + tail;
  }

  send(method: string, uri: string, headers: string[]): Promise<Resp> {
    if (this.ended || !this.sock) return Promise.reject(new Error('session over'));
    const cseq = ++this.cseq;
    let txt = `${method} ${uri} RTSP/1.0\r\nCSeq: ${cseq}\r\nUser-Agent: rtsp-ts\r\n`;
    for (const h of headers) txt += h + '\r\n';
    if (this.auth) txt += 'Authorization: ' + this.authHeader(method, uri) + '\r\n';
    txt += '\r\n';
    const s = this.sock;
    return new Promise((resolve, reject) => {
      this.pending.set(cseq, { resolve, reject });
      s.write(txt);
    });
  }

  async request(method: string, uri: string, headers: string[]): Promise<Resp> {
    let staleUsed = false;
    for (;;) {
      const sentAuth = this.auth !== null;
      const resp = await this.send(method, uri, headers);
      if (resp.status === 401) {
        const chs = parseChallenges(resp.headers.get('www-authenticate') ?? []);
        if (!sentAuth) {
          const a = chooseAuth(chs);
          if (!a) throw new Error(`${method}: 401 with no usable challenge`);
          this.auth = a;
          continue;
        }
        const stale = chs.find(
          (c) => isMd5Digest(c) && (c.params.get('stale') ?? '').toLowerCase() === 'true',
        );
        if (stale && !staleUsed && this.auth && this.auth.kind === 'digest') {
          staleUsed = true;
          this.auth = digestFrom(stale);
          continue;
        }
        throw new Error(`${method}: 401 unauthorized`);
      }
      if (resp.status < 200 || resp.status > 299) {
        throw new Error(`${method}: status ${resp.status}`);
      }
      return resp;
    }
  }

  sessionHeaders(): string[] {
    return this.sessionId !== null ? [`Session: ${this.sessionId}`] : [];
  }

  async handshake(): Promise<void> {
    const url = this.cam.url;
    const d = await this.request('DESCRIBE', url, ['Accept: application/sdp']);
    const cb = header(d.headers, 'content-base');
    const cl = header(d.headers, 'content-location');
    const base = cb ? resolveUri(url, cb.trim()) : cl ? resolveUri(url, cl.trim()) : url;
    const sdp = parseSdp(d.body.toString('utf8'));

    let media: Media | null = null;
    let pt = -1;
    for (const m of sdp.media) {
      if (m.type !== 'video') continue;
      for (const a of m.attrs) {
        const r = /^rtpmap:\s*(\d+)\s+H264\/90000(?:\/|\s|$)/i.exec(a);
        if (r) {
          pt = Number(r[1]);
          break;
        }
      }
      if (pt >= 0) {
        media = m;
        break;
      }
    }
    if (!media) throw new Error('no H264/90000 video in SDP');

    // sprop-parameter-sets
    for (const a of media.attrs) {
      const f = /^fmtp:\s*(\d+)\s+(.*)$/i.exec(a);
      if (!f || Number(f[1]) !== pt) continue;
      for (const p of f[2].split(';')) {
        const eq = p.indexOf('=');
        if (eq < 0) continue;
        if (p.slice(0, eq).trim().toLowerCase() !== 'sprop-parameter-sets') continue;
        for (const b64 of p.slice(eq + 1).trim().split(',')) {
          const nal = Buffer.from(b64.trim(), 'base64');
          if (nal.length === 0) continue;
          const t = nal[0] & 0x1f;
          if (t === 7) this.sps = nal;
          else if (t === 8) this.pps = nal;
        }
      }
    }

    const mctl = sdpAttr(media.attrs, 'control');
    const control = mctl !== undefined ? resolveControl(base, mctl) : base;
    const sctl = sdpAttr(sdp.session, 'control');
    this.aggregate = sctl !== undefined ? resolveControl(base, sctl) : url;
    this.pt = pt;

    const st = await this.request('SETUP', control, [
      'Transport: RTP/AVP/TCP;unicast;interleaved=0-1',
    ]);
    const tr = header(st.headers, 'transport') ?? '';
    const il = /interleaved\s*=\s*(\d+)(?:\s*-\s*(\d+))?/i.exec(tr);
    if (il) {
      this.rtpCh = Number(il[1]);
      this.rtcpCh = il[2] !== undefined ? Number(il[2]) : this.rtpCh + 1;
    }
    const sess = header(st.headers, 'session');
    let timeout = 60;
    if (sess) {
      this.sessionId = sess.split(';')[0].trim();
      const tm = /timeout\s*=\s*(\d+)/i.exec(sess);
      if (tm && Number(tm[1]) > 0) timeout = Number(tm[1]);
    }
    this.keepaliveMs = Math.max(100, Math.floor(((timeout * 1000) / 3) * 0.75));

    this.playAt = Date.now();
    this.scheduleKeepalive();
    await this.request('PLAY', this.aggregate, [...this.sessionHeaders(), 'Range: npt=0.000-']);
    this.playing = true;
    log(this.cam.camera, 'playing', control);
  }

  scheduleKeepalive(): void {
    if (this.ended) return;
    if (this.keepaliveTimer) clearTimeout(this.keepaliveTimer);
    this.keepaliveTimer = setTimeout(() => {
      this.keepaliveTimer = null;
      if (this.ended) return;
      this.request('GET_PARAMETER', this.aggregate, this.sessionHeaders()).catch((e) =>
        this.end('keepalive: ' + errMsg(e)),
      );
      this.scheduleKeepalive();
    }, this.keepaliveMs);
  }

  // ------------------------------------------------ incoming bytes

  onData(chunk: Buffer): void {
    if (this.ended) return;
    const b = this.buf.length > 0 ? Buffer.concat([this.buf, chunk]) : chunk;
    let off = 0;
    while (!this.ended) {
      const rem = b.length - off;
      if (rem <= 0) break;
      const c = b[off];
      if (c === 0x24) {
        if (rem < 4) break;
        const n = b.readUInt16BE(off + 2);
        if (rem < 4 + n) break;
        const ch = b[off + 1];
        const pkt = b.subarray(off + 4, off + 4 + n);
        off += 4 + n;
        this.onInterleaved(ch, pkt);
        continue;
      }
      if (c === 0x0d || c === 0x0a) {
        off++;
        continue;
      }
      if (c < 0x41 || c > 0x5a) {
        this.end('unreadable data from camera');
        return;
      }
      const idx = b.indexOf('\r\n\r\n', off, 'latin1');
      if (idx < 0) {
        if (rem > MAX_HEADER) {
          this.end('oversized RTSP header');
          return;
        }
        break;
      }
      const lines = b.toString('latin1', off, idx).split('\r\n');
      const headers = new Map<string, string[]>();
      let lastKey: string | null = null;
      for (let i = 1; i < lines.length; i++) {
        const l = lines[i];
        if (l === '') continue;
        if ((l[0] === ' ' || l[0] === '\t') && lastKey !== null) {
          const arr = headers.get(lastKey);
          if (arr) arr[arr.length - 1] += ' ' + l.trim();
          continue;
        }
        const colon = l.indexOf(':');
        if (colon <= 0) continue;
        const k = l.slice(0, colon).trim().toLowerCase();
        const v = l.slice(colon + 1).trim();
        const arr = headers.get(k);
        if (arr) arr.push(v);
        else headers.set(k, [v]);
        lastKey = k;
      }
      const clStr = header(headers, 'content-length');
      const cl = clStr === undefined ? 0 : Number(clStr);
      if (!Number.isInteger(cl) || cl < 0 || cl > MAX_BODY) {
        this.end('bad Content-Length');
        return;
      }
      if (idx + 4 + cl > b.length) break;
      const body = Buffer.from(b.subarray(idx + 4, idx + 4 + cl));
      off = idx + 4 + cl;
      this.onMessage(lines[0], headers, body);
    }
    if (this.ended) return;
    this.buf = off >= b.length ? EMPTY : b.subarray(off);
  }

  onMessage(first: string, headers: Map<string, string[]>, body: Buffer): void {
    if (first.startsWith('RTSP/')) {
      const m = /^RTSP\/\d+\.\d+\s+(\d{3})/.exec(first);
      if (!m) {
        this.end('unreadable status line');
        return;
      }
      const cseq = Number(header(headers, 'cseq'));
      const p = this.pending.get(cseq);
      if (!p) return;
      this.pending.delete(cseq);
      p.resolve({ status: Number(m[1]), headers, body });
      return;
    }
    const m = /^([A-Z][A-Z_-]*)\s+\S+\s+RTSP\/\d+\.\d+\s*$/.exec(first);
    if (!m) {
      this.end('unreadable request line');
      return;
    }
    const cseq = header(headers, 'cseq');
    let txt = 'RTSP/1.0 501 Not Implemented\r\n';
    if (cseq !== undefined) txt += `CSeq: ${cseq}\r\n`;
    txt += '\r\n';
    if (this.sock) this.sock.write(txt);
  }

  onInterleaved(ch: number, pkt: Buffer): void {
    if (ch === this.rtpCh) {
      this.lastRtpAt = Date.now();
      this.onRtp(pkt);
    } else if (ch === this.rtcpCh) {
      this.onRtcp(pkt);
    }
  }

  // ------------------------------------------------ RTCP

  onRtcp(p: Buffer): void {
    let off = 0;
    while (off + 4 <= p.length) {
      if (p[off] >> 6 !== 2) return;
      const type = p[off + 1];
      const len = (p.readUInt16BE(off + 2) + 1) * 4;
      if (off + len > p.length) return;
      if (type === 200 && len >= 28 && this.srExt === null) {
        const ssrc = p.readUInt32BE(off + 4);
        if (this.ssrc === null || this.ssrc === ssrc) {
          const sec = p.readUInt32BE(off + 8);
          const frac = p.readUInt32BE(off + 12);
          const rtp = p.readUInt32BE(off + 16);
          this.epoch = (sec - NTP_UNIX_OFFSET) * 1000 + Math.floor((frac * 1000) / TWO32);
          this.srExt = this.unwrap(rtp);
        }
      }
      off += len;
    }
  }

  unwrap(ts: number): number {
    if (!this.haveRef) {
      this.haveRef = true;
      this.refExt = ts;
      return ts;
    }
    const low = ((this.refExt % TWO32) + TWO32) % TWO32;
    const diff = (ts - low) | 0; // signed 32-bit difference
    this.refExt += diff;
    return this.refExt;
  }

  // ------------------------------------------------ RTP / H.264

  onRtp(p: Buffer): void {
    if (p.length < 12) return;
    const b0 = p[0];
    if (b0 >> 6 !== 2) return;
    const pt = p[1] & 0x7f;
    if (pt !== this.pt) return;
    const marker = (p[1] & 0x80) !== 0;
    const seq = p.readUInt16BE(2);
    const ts = p.readUInt32BE(4);
    const ssrc = p.readUInt32BE(8);
    let off = 12 + 4 * (b0 & 0x0f);
    let end = p.length;
    if (b0 & 0x10) {
      if (off + 4 > end) return;
      off += 4 + 4 * p.readUInt16BE(off + 2);
    }
    if (b0 & 0x20) {
      if (end <= off) return;
      end -= p[end - 1];
    }
    if (off > end) return;

    if (this.ssrc === null) this.ssrc = ssrc;
    else if (ssrc !== this.ssrc) return;

    const gap = this.lastSeq !== null && seq !== ((this.lastSeq + 1) & 0xffff);
    this.lastSeq = seq;
    if (gap) {
      // The frame in progress (not complete) and the frame of this packet are lost.
      if (this.cur) this.loseCurrent();
      this.cur = { ts, nals: [], lost: true, fu: null };
    } else if (this.cur && this.cur.ts !== ts) {
      this.finish();
    }
    if (!this.cur) this.cur = { ts, nals: [], lost: false, fu: null };
    if (!this.cur.lost) this.depacketize(this.cur, p.subarray(off, end));
    if (marker) this.finish();
  }

  loseCurrent(): void {
    this.cur = null;
    this.lostChain = true;
  }

  depacketize(f: Frame, pl: Buffer): void {
    const lose = (): void => {
      f.lost = true;
      f.nals = [];
      f.fu = null;
    };
    if (pl.length === 0) return lose();
    const t = pl[0] & 0x1f;
    if (t >= 1 && t <= 23) {
      if (f.fu) return lose();
      f.nals.push(pl);
    } else if (t === 24) {
      if (f.fu) return lose();
      let o = 1;
      let count = 0;
      while (o < pl.length) {
        if (o + 2 > pl.length) return lose();
        const n = pl.readUInt16BE(o);
        o += 2;
        if (n === 0 || o + n > pl.length) return lose();
        f.nals.push(pl.subarray(o, o + n));
        o += n;
        count++;
      }
      if (count === 0) return lose();
    } else if (t === 28) {
      if (pl.length < 2) return lose();
      const fh = pl[1];
      const start = (fh & 0x80) !== 0;
      const stop = (fh & 0x40) !== 0;
      if (start) {
        if (f.fu) return lose();
        f.fu = [Buffer.from([(pl[0] & 0xe0) | (fh & 0x1f)]), pl.subarray(2)];
      } else {
        if (!f.fu) return lose();
        f.fu.push(pl.subarray(2));
      }
      if (stop) {
        f.nals.push(Buffer.concat(f.fu));
        f.fu = null;
      }
    } else {
      return lose();
    }
  }

  finish(): void {
    const f = this.cur;
    this.cur = null;
    if (!f) return;
    if (f.lost || f.fu !== null) {
      this.lostChain = true;
      return;
    }
    const nals: Buffer[] = [];
    let key = false;
    for (const n of f.nals) {
      const t = n[0] & 0x1f;
      if (t === 7) this.sps = Buffer.from(n);
      else if (t === 8) this.pps = Buffer.from(n);
      else {
        if (t === 5) key = true;
        nals.push(n);
      }
    }
    if (nals.length === 0) return; // configuration only: not a frame
    if (key) this.lostChain = false;
    else if (this.lostChain) return;
    this.emit(f.ts, key, nals);
  }

  emit(ts: number, key: boolean, nals: Buffer[]): void {
    if (this.srExt === null) return;
    const pts = this.unwrap(ts) - this.srExt;
    if (pts < 0) return;
    const sps = this.sps;
    const pps = this.pps;
    if (!sps || !pps) return;
    if (this.sizeOf !== sps) {
      this.sizeOf = sps;
      this.size = spsSize(sps);
    }
    const size = this.size;
    if (!size) return;
    if (!this.sink) this.sink = new Sink(this.cam.camera, this.sinkHost, this.sinkPort, this.epoch);
    if (this.sink.sendFrame(key, pts, nals, sps, pps, size.width, size.height)) this.passed = true;
  }
}

// ---------------------------------------------------------------- main

async function cameraLoop(cam: Camera, sinkHost: string, sinkPort: number): Promise<void> {
  let delay = 1000;
  for (;;) {
    let passed = false;
    try {
      passed = await new Session(cam, sinkHost, sinkPort).run();
    } catch (e) {
      log(cam.camera, 'session error:', errMsg(e));
    }
    if (passed) delay = 1000;
    await sleep(delay);
    delay = Math.min(delay * 2, 30000);
  }
}

function parseHostPort(s: string): { host: string; port: number } {
  const i = s.lastIndexOf(':');
  if (i <= 0) throw new Error(`bad address: ${s}`);
  const host = s.slice(0, i).replace(/^\[(.*)\]$/, '$1');
  const port = Number(s.slice(i + 1));
  if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`bad address: ${s}`);
  }
  return { host, port };
}

function main(): void {
  process.on('uncaughtException', (e) => log('uncaught:', errMsg(e)));
  process.on('unhandledRejection', (e) => log('unhandled rejection:', errMsg(e)));

  const camPath = process.env.CAMERAS;
  const sinkAddr = process.env.SINK;
  if (!camPath || !sinkAddr) {
    log('CAMERAS and SINK must be set');
    process.exit(2);
  }
  const sink = parseHostPort(sinkAddr);
  const list = JSON.parse(fs.readFileSync(camPath, 'utf8')) as unknown;
  if (!Array.isArray(list)) throw new Error('CAMERAS must be a JSON list');
  const cams: Camera[] = list.map((c: Record<string, unknown>) => ({
    camera: String(c.camera),
    url: String(c.url),
    username: c.username == null ? '' : String(c.username),
    password: c.password == null ? '' : String(c.password),
  }));
  log(`starting ${cams.length} camera(s), recorder at ${sink.host}:${sink.port}`);
  for (const cam of cams) void cameraLoop(cam, sink.host, sink.port);
}

main();

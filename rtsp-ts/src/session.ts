// One RTSP session: RTSP handshake and keepalives, interleaved RTP/RTCP
// receive, frame forwarding to a SinkClient. A Camera runs the session and
// reconnects with backoff when it ends.

import net from 'node:net';
import {
  StreamParser,
  buildRequest,
  getHeader,
  getHeaders,
  type RtspMessage,
} from './framing.ts';
import { AuthClient } from './auth.ts';
import { parseSdp } from './sdp.ts';
import { resolveControl } from './url.ts';
import { parseRtp } from './rtp.ts';
import { firstSenderReport } from './rtcp.ts';
import { FrameAssembler, type AssembledFrame } from './assembler.ts';
import { SinkClient } from './sink.ts';
import type { CameraConfig } from './config.ts';

const CONNECT_TIMEOUT = 5_000;
const REQUEST_TIMEOUT = 10_000;
const RTP_TIMEOUT = 5_000;
const MAX_PRE_SR_BYTES = 8 * 1024 * 1024;

interface PendingRequest {
  method: string;
  uri: string;
  headers: Array<[string, string]>;
  onOk: (msg: RtspMessage) => void;
  tries: number;
}

export interface RtpSessionOpts {
  cfg: CameraConfig;
  sinkHost: string;
  sinkPort: number;
  log: (line: string) => void;
  onEnd: (passedFrame: boolean) => void;
}

class RtpSession {
  private sock: net.Socket | null = null;
  private parser = new StreamParser();
  private cseq = 0;
  private pending = new Map<number, PendingRequest>();
  private auth: AuthClient;
  private sink: SinkClient;
  private assembler = new FrameAssembler();
  private phase: 'handshake' | 'playing' = 'handshake';
  private pt = -1;
  private chRtp = -1;
  private chRtcp = -1;
  private ssrc: number | null = null;
  private sessionId: string | null = null;
  private timeoutMs = 60_000;
  private aggUrl = '';
  private finished = false;
  private passedFrame = false;
  private connectTimer: NodeJS.Timeout | null = null;
  private reqTimer: NodeJS.Timeout | null = null;
  private keepaliveTimer: NodeJS.Timeout | null = null;
  private rtpTimer: NodeJS.Timeout | null = null;
  private sr: { rtpTs: number } | null = null; // first sender report
  private ref: number | null = null; // its RTP timestamp, unwrapped
  private preSr: AssembledFrame[] = [];
  private preSrBytes = 0;

  private readonly opts: RtpSessionOpts;

  constructor(opts: RtpSessionOpts) {
    this.opts = opts;
    this.auth = new AuthClient(opts.cfg.username, opts.cfg.password);
    this.sink = new SinkClient(opts.cfg.camera, opts.sinkHost, opts.sinkPort);
    this.assembler.onConfig = (nal) => this.handleConfig(nal);
    this.assembler.onFrame = (f) => this.handleFrame(f);
  }

  start(): void {
    let u: URL;
    try {
      u = new URL(this.opts.cfg.url);
    } catch {
      this.finish('bad url');
      return;
    }
    const port = u.port !== '' ? Number(u.port) : 554;
    const sock = net.connect({ host: u.hostname, port });
    sock.setNoDelay();
    this.sock = sock;
    this.connectTimer = setTimeout(() => this.finish('connect timeout'), CONNECT_TIMEOUT);
    sock.once('connect', () => {
      if (this.connectTimer) {
        clearTimeout(this.connectTimer);
        this.connectTimer = null;
      }
      this.request('DESCRIBE', this.opts.cfg.url, [['Accept', 'application/sdp']], (m) =>
        this.onDescribe(m),
      );
    });
    sock.on('data', (d) => {
      try {
        this.onData(d);
      } catch (e) {
        this.finish(`unreadable: ${e instanceof Error ? e.message : String(e)}`);
      }
    });
    sock.on('error', () => this.finish('socket error'));
    sock.on('close', () => this.finish('connection closed'));
    // The recorder connection opens lazily, when there is a frame to send:
    // a reconnect attempt that never reaches a frame must not show up at
    // the recorder as an extra connection.
  }

  stop(): void {
    this.finish('stopped');
  }

  private log(line: string): void {
    this.opts.log(`${this.opts.cfg.camera}: ${line}`);
  }

  private request(
    method: string,
    uri: string,
    headers: Array<[string, string]>,
    onOk: (msg: RtspMessage) => void,
  ): void {
    this.send({ method, uri, headers, onOk, tries: 0 });
  }

  private send(req: PendingRequest): void {
    const sock = this.sock;
    if (!sock) return;
    const cseq = ++this.cseq;
    const headers: Array<[string, string]> = [
      ['CSeq', String(cseq)],
      ['User-Agent', 'rtsp-ts/1.0'],
      ...req.headers,
    ];
    const auth = this.auth.header(req.method, req.uri);
    if (auth) headers.push(['Authorization', auth]);
    this.pending.set(cseq, req);
    if (this.phase === 'handshake') {
      if (this.reqTimer) clearTimeout(this.reqTimer);
      this.reqTimer = setTimeout(() => this.finish('request timeout'), REQUEST_TIMEOUT);
    }
    sock.write(buildRequest(req.method, req.uri, headers));
  }

  private sessionHeaders(): Array<[string, string]> {
    return this.sessionId ? [['Session', this.sessionId]] : [];
  }

  private onData(data: Buffer): void {
    for (const ev of this.parser.feed(data)) {
      if (this.finished) return;
      if (ev.kind === 'interleaved') this.onInterleaved(ev.channel, ev.packet);
      else this.onRtsp(ev.msg);
    }
  }

  private onInterleaved(channel: number, packet: Buffer): void {
    if (channel === this.chRtp) {
      const pkt = parseRtp(packet);
      if (!pkt) {
        this.finish('unreadable rtp packet');
        return;
      }
      this.armRtp(); // any RTP packet means the session is alive
      if (this.ssrc === null) this.ssrc = pkt.ssrc;
      else if (pkt.ssrc !== this.ssrc) return; // another SSRC than the session's first
      if (pkt.pt !== this.pt) return; // another payload type
      this.assembler.packet(pkt);
      return;
    }
    if (channel === this.chRtcp) {
      if (!this.sr) {
        const sr = firstSenderReport(packet);
        if (sr) {
          this.sr = { rtpTs: sr.rtpTs };
          this.sink.setEpoch(sr.ntpMs);
          this.fixRef();
          this.flushPreSr();
        }
      }
    }
  }

  private onRtsp(msg: RtspMessage): void {
    if (msg.kind === 'request') {
      // a request from the camera gets a response with its CSeq
      const cseq = getHeader(msg, 'cseq') ?? '0';
      let out = 'RTSP/1.0 501 Not Implemented\r\n';
      out += `CSeq: ${cseq}\r\n`;
      if (this.sessionId) out += `Session: ${this.sessionId}\r\n`;
      out += '\r\n';
      this.sock?.write(out);
      return;
    }
    const req = this.pending.get(msg.cseq);
    if (!req) return;
    this.pending.delete(msg.cseq);
    if (msg.status >= 200 && msg.status < 300) {
      req.onOk(msg);
      return;
    }
    if (msg.status === 401 && req.tries === 0) {
      // a 401 that can be answered: Basic/Digest challenge, or stale nonce
      const values = getHeaders(msg, 'www-authenticate');
      if (this.auth.onUnauthorized(values)) {
        req.tries = 1;
        this.send(req);
        return;
      }
    }
    this.finish(`${msg.status} for ${req.method}`);
  }

  private onDescribe(msg: RtspMessage): void {
    const sdp = parseSdp(msg.body.toString('utf8'));
    if (!sdp) {
      this.finish('no H264/90000 video in SDP');
      return;
    }
    this.pt = sdp.pt;
    let base = this.opts.cfg.url;
    const cb = getHeader(msg, 'content-base') ?? getHeader(msg, 'content-location');
    if (cb) {
      try {
        base = new URL(cb, base).href;
      } catch {
        /* keep the described URL */
      }
    }
    this.aggUrl = sdp.sessionControl ? resolveControl(base, sdp.sessionControl) : this.opts.cfg.url;
    const controlUrl = sdp.mediaControl ? resolveControl(base, sdp.mediaControl) : base;
    for (const nal of sdp.sprop) {
      const t = nal.length ? nal[0] & 0x1f : 0;
      if (t === 7) this.sink.provideConfig(nal, null);
      else if (t === 8) this.sink.provideConfig(null, nal);
    }
    this.request(
      'SETUP',
      controlUrl,
      [['Transport', 'RTP/AVP/TCP;unicast;interleaved=0-1']],
      (m) => this.onSetup(m),
    );
  }

  private onSetup(msg: RtspMessage): void {
    const sess = getHeader(msg, 'session');
    if (sess) {
      const parts = sess.split(';');
      this.sessionId = parts[0].trim();
      for (const p of parts.slice(1)) {
        const m = /timeout\s*=\s*(\d+)/i.exec(p);
        if (m) this.timeoutMs = Number(m[1]) * 1000;
      }
    }
    let rtp = -1;
    let rtcp = -1;
    for (const t of getHeaders(msg, 'transport')) {
      const m = /interleaved\s*=\s*(\d+)\s*(?:-\s*(\d+))?/i.exec(t);
      if (m) {
        rtp = Number(m[1]);
        rtcp = m[2] !== undefined ? Number(m[2]) : rtp + 1;
        break;
      }
    }
    if (rtp < 0) {
      this.finish('SETUP gave no interleaved channels');
      return;
    }
    this.chRtp = rtp;
    this.chRtcp = rtcp;
    this.request('PLAY', this.aggUrl, this.sessionHeaders(), () => {
      this.phase = 'playing';
      // The handshake request timer is done: once playing, liveness is the
      // RTP timeout and the keepalives, not a request timer. Leaving this
      // armed kills every session ~10 s after PLAY and reconnects.
      if (this.reqTimer) {
        clearTimeout(this.reqTimer);
        this.reqTimer = null;
      }
      this.armRtp();
      this.armKeepalive();
    });
  }

  // GET_PARAMETER before a third of the session timeout has passed.
  private armKeepalive(): void {
    if (this.keepaliveTimer) clearTimeout(this.keepaliveTimer);
    const delay = Math.max(1000, Math.floor(this.timeoutMs / 3) - 500);
    this.keepaliveTimer = setTimeout(() => {
      if (this.finished || this.phase !== 'playing') return;
      this.request('GET_PARAMETER', this.aggUrl, this.sessionHeaders(), () => this.armKeepalive());
    }, delay);
  }

  private armRtp(): void {
    if (this.rtpTimer) clearTimeout(this.rtpTimer);
    this.rtpTimer = setTimeout(() => this.finish('no RTP for 5 s'), RTP_TIMEOUT);
  }

  private handleConfig(nal: Buffer): void {
    const t = nal.length ? nal[0] & 0x1f : 0;
    if (t === 7) this.sink.provideConfig(nal, null);
    else if (t === 8) this.sink.provideConfig(null, nal);
  }

  // Unwrap the SR's RTP timestamp onto the same timeline as the frames.
  private fixRef(): void {
    if (!this.sr || this.ref !== null) return;
    const cur = this.assembler.currentTs();
    if (cur === null) return;
    const raw = this.sr.rtpTs;
    const k = Math.round((cur - raw) / 0x1_0000_0000);
    this.ref = raw + k * 0x1_0000_0000;
  }

  private handleFrame(f: AssembledFrame): void {
    if (f.lost) return;
    if (this.ref === null) this.fixRef();
    if (this.ref === null) {
      // nothing passes before the first sender report: buffer, bounded
      this.preSr.push(f);
      this.preSrBytes += 40;
      for (const n of f.nals) this.preSrBytes += n.length;
      while (this.preSrBytes > MAX_PRE_SR_BYTES && this.preSr.length > 1) {
        const old = this.preSr.shift();
        if (old) for (const n of old.nals) this.preSrBytes -= n.length;
      }
      if (this.preSrBytes > MAX_PRE_SR_BYTES) this.preSr.shift();
      return;
    }
    this.passFrame(f);
  }

  private flushPreSr(): void {
    const list = this.preSr;
    this.preSr = [];
    this.preSrBytes = 0;
    for (const f of list) this.passFrame(f);
  }

  private passFrame(f: AssembledFrame): void {
    const pts = f.ts - (this.ref as number);
    if (pts < 0) return; // a frame with a negative PTS is dropped
    this.passedFrame = true;
    this.sink.pushFrame({ pts, nals: f.nals, isKey: f.isKey });
  }

  private finish(reason: string): void {
    if (this.finished) return;
    this.finished = true;
    this.log(`session ended: ${reason}`);
    for (const t of [this.connectTimer, this.reqTimer, this.keepaliveTimer, this.rtpTimer]) {
      if (t) clearTimeout(t);
    }
    this.connectTimer = this.reqTimer = this.keepaliveTimer = this.rtpTimer = null;
    this.pending.clear();
    if (this.sock) {
      const s = this.sock;
      this.sock = null;
      s.destroy();
    }
    this.sink.end(); // closes the recorder connection within 1 s, after flushing
    this.opts.onEnd(this.passedFrame);
  }
}

export class Camera {
  private backoffMs = 1000;
  private sess: RtpSession | null = null;
  private timer: NodeJS.Timeout | null = null;
  private stopped = false;

  private readonly cfg: CameraConfig;
  private readonly sinkHost: string;
  private readonly sinkPort: number;
  private readonly log: (line: string) => void;

  constructor(cfg: CameraConfig, sinkHost: string, sinkPort: number, log: (line: string) => void) {
    this.cfg = cfg;
    this.sinkHost = sinkHost;
    this.sinkPort = sinkPort;
    this.log = log;
  }

  start(): void {
    this.attempt();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.sess) {
      const s = this.sess;
      this.sess = null;
      s.stop();
    }
  }

  private attempt(): void {
    if (this.stopped) return;
    const sess = new RtpSession({
      cfg: this.cfg,
      sinkHost: this.sinkHost,
      sinkPort: this.sinkPort,
      log: this.log,
      onEnd: (passed) => this.onEnd(passed),
    });
    this.sess = sess;
    sess.start();
  }

  private onEnd(passed: boolean): void {
    this.sess = null;
    if (this.stopped) return;
    const wait = passed ? 1000 : this.backoffMs;
    this.backoffMs = passed ? 1000 : Math.min(this.backoffMs * 2, 30_000);
    this.timer = setTimeout(() => this.attempt(), wait);
  }
}

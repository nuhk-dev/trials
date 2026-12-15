// One RTSP session per camera; the worker reconnects with the required backoff.

import net from 'node:net';
import { URL } from 'node:url';
import {
  RtspStreamParser,
  formatRtspRequest,
  formatRtspResponse,
  type RtspMessage,
  type RtspResponseMsg,
} from './rtspFraming.ts';
import { Depacketizer } from './depacketizer.ts';
import { pickStream, type StreamInfo } from './sdp.ts';
import { spsFrameSize } from './sps.ts';
import { RecorderSink, type SinkAddress } from './sink.ts';
import { parseChallenges, buildAuthorization, pickChallenge, type Challenge } from './auth.ts';

export interface CameraConfig {
  camera: string;
  url: string;
  username: string;
  password: string;
}

const REQUEST_TIMEOUT_MS = 10000;
const RTP_IDLE_LIMIT_MS = 5000;
const USER_AGENT = 'rtsp-ts/1.0';
const TRANSPORT = 'RTP/AVP/TCP;unicast;interleaved=0-1';

class SessionEnd extends Error {}

export class CameraSession {
  private cfg: CameraConfig;
  private sink: RecorderSink;
  private sock: net.Socket;
  private parser: RtspStreamParser;
  private cseq = 0;
  private pending = new Map<number, { resolve: (r: RtspResponseMsg) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private challenge: Challenge | null = null;
  private nonceCount = 0;
  private depac: Depacketizer | null = null;
  private stream: StreamInfo | null = null;
  private sessionId: string | null = null;
  private timeoutSec = 60;
  private aggregate = '';
  private rtpCh = -1;
  private rtcpCh = -1;
  private playing = false;
  private startedPlayingAt = 0;
  private lastRtpAt = 0;
  private keepaliveTimer: NodeJS.Timeout | null = null;
  private idleTimer: NodeJS.Timeout | null = null;
  private ended = false;
  private dims: { width: number; height: number } | null = null;
  passedFrames = false;
  endReason = '';
  private settle: (v: boolean) => void = () => {};
  private done: Promise<boolean>;

  constructor(cfg: CameraConfig, sinkAddr: SinkAddress) {
    this.cfg = cfg;
    this.sink = new RecorderSink(cfg.camera, sinkAddr);
    this.done = new Promise<boolean>((res) => {
      this.settle = res;
    });
    this.parser = new RtspStreamParser(
      (m) => this.onMessage(m),
      (ch, payload) => this.onInterleaved(ch, payload),
      (why) => this.end('unreadable: ' + why),
    );
    const u = new URL(cfg.url);
    const port = u.port.length > 0 ? Number(u.port) : 554;
    this.sock = net.connect({ host: u.hostname, port });
    this.sock.on('data', (d) => this.parser.feed(d));
    this.sock.on('close', () => this.end('connection closed'));
    this.sock.on('error', () => {
      /* close follows */
    });
    this.sock.on('connect', () => {
      void this.flow();
    });
  }

  run(): Promise<boolean> {
    return this.done;
  }

  stop(): void {
    this.end('stopped');
  }

  private end(why: string): void {
    if (this.ended) return;
    this.ended = true;
    this.endReason = why;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new SessionEnd(why));
    }
    this.pending.clear();
    if (this.keepaliveTimer !== null) clearTimeout(this.keepaliveTimer);
    if (this.idleTimer !== null) clearInterval(this.idleTimer);
    this.sock.destroy();
    this.sink.close();
    this.settle(this.passedFrames);
  }

  private async flow(): Promise<void> {
    try {
      const desc = await this.requestAuth('DESCRIBE', this.cfg.url, { Accept: 'application/sdp' });
      this.expect2xx(desc, 'DESCRIBE');
      const base =
        desc.headers.get('content-base') ?? desc.headers.get('content-location') ?? this.cfg.url;
      const stream = pickStream(desc.body.toString('utf8'), this.cfg.url, base);
      if (stream === null) throw new SessionEnd('no H264/90000 video in SDP');
      this.stream = stream;
      this.depac = new Depacketizer(stream.pt, {
        onFrame: (f) => {
          this.passedFrames = true;
          this.sink.sendFrame(f.key, f.pts, f.nals);
        },
        onConfig: (sps, pps) => {
          this.sink.setConfig(sps, pps);
          if (sps !== null) {
            const d = spsFrameSize(sps);
            if (d !== null) {
              if (this.dims !== null && (this.dims.width !== d.width || this.dims.height !== d.height)) {
                this.sink.renew();
              }
              this.dims = d;
              this.sink.setDims(d.width, d.height);
            }
          }
        },
        onEpoch: (epochMs) => {
          this.sink.setEpoch(epochMs);
        },
        onUnreadable: (why) => this.end('unreadable: ' + why),
      });
      this.depac.setSprop(stream.spropSps, stream.spropPps);

      const setup = await this.requestAuth('SETUP', stream.controlUrl, { Transport: TRANSPORT });
      this.expect2xx(setup, 'SETUP');
      const sessionHeader = setup.headers.get('session');
      if (sessionHeader === null || sessionHeader === undefined) throw new SessionEnd('SETUP without Session');
      const parts = sessionHeader.split(';');
      this.sessionId = parts[0].trim();
      for (const p of parts.slice(1)) {
        const m = /timeout\s*=\s*(\d+)/i.exec(p);
        if (m) this.timeoutSec = Number(m[1]);
      }
      const transport = setup.headers.get('transport') ?? '';
      const im = /interleaved\s*=\s*(\d+)(?:-(\d+))?/i.exec(transport);
      if (im) {
        this.rtpCh = Number(im[1]);
        this.rtcpCh = im[2] !== undefined ? Number(im[2]) : this.rtpCh + 1;
      }
      this.aggregate = stream.aggregateUrl;

      const play = await this.requestAuth('PLAY', this.aggregate, {
        Session: this.sessionId,
        Transport: TRANSPORT,
      });
      this.expect2xx(play, 'PLAY');
      this.playing = true;
      this.startedPlayingAt = Date.now();
      this.lastRtpAt = Date.now();
      this.startKeepalive();
      this.startIdleWatch();
    } catch (e) {
      this.end(e instanceof Error ? e.message : String(e));
    }
  }

  private expect2xx(r: RtspResponseMsg, what: string): void {
    if (r.status < 200 || r.status > 299) throw new SessionEnd(`${what} -> ${r.status}`);
  }

  private async requestAuth(method: string, uri: string, headers: Record<string, string>): Promise<RtspResponseMsg> {
    let r = await this.request(method, uri, headers);
    // A 401 that can be answered: take the challenge and resend that request once.
    // stale=true rides the same path: rebuild with the new nonce, resend once.
    if (r.status === 401) {
      const ch = pickChallenge(parseChallenges(r.headers.get('www-authenticate') ?? ''));
      if (ch !== null) {
        this.challenge = ch;
        r = await this.request(method, uri, headers);
      }
    }
    return r;
  }

  private request(method: string, uri: string, headers: Record<string, string>): Promise<RtspResponseMsg> {
    const cseq = ++this.cseq;
    const all: Record<string, string> = { ...headers, 'User-Agent': USER_AGENT };
    // Credentials are sent on every request once a camera has asked for them,
    // built for that request: Digest uri= must equal the request URI.
    if (this.challenge !== null) {
      this.nonceCount += 1;
      all['Authorization'] = buildAuthorization(
        this.challenge,
        method,
        uri,
        this.cfg.username,
        this.cfg.password,
        this.nonceCount,
      );
    }
    const text = formatRtspRequest(method, uri, cseq, all);
    return new Promise<RtspResponseMsg>((resolve, reject) => {
      if (this.ended) {
        reject(new SessionEnd('session over'));
        return;
      }
      const timer = setTimeout(() => {
        this.pending.delete(cseq);
        this.end(`${method} timed out`);
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(cseq, { resolve, reject, timer });
      this.sock.write(text, (err) => {
        if (err && !this.ended) this.end('write failed');
      });
    });
  }

  private onMessage(m: RtspMessage): void {
    if (this.ended) return;
    if (m.kind === 'response') {
      const p = m.cseq === null ? undefined : this.pending.get(m.cseq);
      if (p === undefined) return; // not ours
      clearTimeout(p.timer);
      this.pending.delete(m.cseq as number);
      p.resolve(m);
      return;
    }
    // A request from the camera gets a response with its CSeq.
    this.sock.write(formatRtspResponse(501, 'Not Implemented', m.cseq ?? 1));
  }

  private onInterleaved(ch: number, payload: Buffer): void {
    if (this.ended || this.depac === null) return;
    if (ch === this.rtpCh) {
      this.lastRtpAt = Date.now();
      this.depac.onRtp(payload);
    } else if (ch === this.rtcpCh) {
      this.depac.onRtcp(payload);
    }
    // Other channels (audio, second streams): ignored.
  }

  private startKeepalive(): void {
    const every = Math.max(1000, Math.floor((this.timeoutSec * 1000) / 3));
    const tick = () => {
      if (this.ended) return;
      // requestAuth answers a 401 (incl. stale=true: new nonce) once, on this connection.
      this.requestAuth('GET_PARAMETER', this.aggregate, { Session: this.sessionId ?? '' })
        .then((r) => {
          if (r.status < 200 || r.status > 299) {
            this.end(`GET_PARAMETER -> ${r.status}`);
            return;
          }
          if (!this.ended) this.keepaliveTimer = setTimeout(tick, every);
        })
        .catch(() => {
          /* end follows */
        });
    };
    this.keepaliveTimer = setTimeout(tick, every);
  }

  private startIdleWatch(): void {
    this.idleTimer = setInterval(() => {
      if (!this.playing || this.ended) return;
      if (Date.now() - this.lastRtpAt > RTP_IDLE_LIMIT_MS) {
        this.end('no RTP packet for 5 seconds');
      }
    }, 1000);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((res) => setTimeout(res, ms));
}

export class CameraWorker {
  private cfg: CameraConfig;
  private sinkAddr: SinkAddress;
  stopped = false;

  constructor(cfg: CameraConfig, sinkAddr: SinkAddress) {
    this.cfg = cfg;
    this.sinkAddr = sinkAddr;
  }

  start(): void {
    void this.loop();
  }

  private async loop(): Promise<void> {
    let delay = 1000;
    for (;;) {
      let passed = false;
      try {
        passed = await new CameraSession(this.cfg, this.sinkAddr).run();
      } catch {
        passed = false;
      }
      if (passed) delay = 1000;
      await sleep(delay);
      if (!passed) delay = Math.min(delay * 2, 30000);
      if (this.stopped) break;
    }
  }
}

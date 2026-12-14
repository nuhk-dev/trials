// Parses a TCP stream carrying RTSP messages and RTP/RTCP interleaved frames.
// Interleaved framing (RFC 2326): '$', 1-byte channel, 2-byte big-endian length, packet.

export interface RtspResponseMsg {
  kind: 'response';
  status: number;
  cseq: number | null;
  headers: Map<string, string>;
  body: Buffer;
}

export interface RtspRequestMsg {
  kind: 'request';
  method: string;
  uri: string;
  cseq: number | null;
  headers: Map<string, string>;
  body: Buffer;
}

export type RtspMessage = RtspResponseMsg | RtspRequestMsg;

const MAX_HEADER_BYTES = 65536;
const MAX_BODY_BYTES = 16 * 1024 * 1024;

export class RtspStreamParser {
  private buf: Buffer = Buffer.alloc(0);
  private dead = false;
  private onMessage: (m: RtspMessage) => void;
  private onInterleaved: (channel: number, payload: Buffer) => void;
  private onUnreadable: (why: string) => void;

  constructor(
    onMessage: (m: RtspMessage) => void,
    onInterleaved: (channel: number, payload: Buffer) => void,
    onUnreadable: (why: string) => void,
  ) {
    this.onMessage = onMessage;
    this.onInterleaved = onInterleaved;
    this.onUnreadable = onUnreadable;
  }

  isDead(): boolean {
    return this.dead;
  }

  feed(data: Buffer): void {
    if (this.dead) return;
    this.buf = this.buf.length === 0 ? data : Buffer.concat([this.buf, data]);
    for (;;) {
      const b = this.buf;
      if (b.length === 0) break;
      if (b[0] === 0x24) {
        if (b.length < 4) break;
        const len = b.readUInt16BE(2);
        if (len === 0) {
          this.fail('zero-length interleaved frame');
          return;
        }
        if (b.length < 4 + len) break;
        const channel = b[1];
        const payload = b.subarray(4, 4 + len);
        this.advance(4 + len);
        this.onInterleaved(channel, payload);
        continue;
      }
      const headerEnd = b.indexOf('\r\n\r\n');
      if (headerEnd < 0) {
        if (b.length > MAX_HEADER_BYTES) this.fail('RTSP header too large');
        break;
      }
      const headerBlock = b.subarray(0, headerEnd).toString('latin1');
      let contentLength = 0;
      let msg: RtspMessage;
      try {
        msg = this.parseMessage(headerBlock);
      } catch (e) {
        this.fail(String(e instanceof Error ? e.message : e));
        return;
      }
      contentLength = Number(msg.headers.get('content-length') ?? '0');
      if (!Number.isFinite(contentLength) || contentLength < 0 || contentLength > MAX_BODY_BYTES) {
        this.fail('bad Content-Length');
        return;
      }
      const total = headerEnd + 4 + contentLength;
      if (b.length < total) break;
      msg.body = b.subarray(headerEnd + 4, total);
      this.advance(total);
      this.onMessage(msg);
    }
  }

  private parseMessage(headerBlock: string): RtspMessage {
    const lines = headerBlock.split('\r\n');
    if (lines.length === 0 || lines[0].length === 0) throw new Error('empty RTSP message');
    const headers = new Map<string, string>();
    for (let i = 1; i < lines.length; i++) {
      const idx = lines[i].indexOf(':');
      if (idx < 0) throw new Error('bad RTSP header line');
      const key = lines[i].slice(0, idx).trim().toLowerCase();
      const value = lines[i].slice(idx + 1).trim();
      const prev = headers.get(key);
      headers.set(key, prev === undefined ? value : prev + ',' + value);
    }
    const first = lines[0].split(' ');
    if (first.length < 3) throw new Error('bad RTSP start line');
    const cseqRaw = headers.get('cseq');
    const cseq = cseqRaw === undefined ? null : parseInt(cseqRaw, 10);
    if (first[0].startsWith('RTSP/')) {
      const status = parseInt(first[1], 10);
      if (!Number.isFinite(status)) throw new Error('bad RTSP status');
      return { kind: 'response', status, cseq: Number.isFinite(cseq as number) ? cseq : null, headers, body: Buffer.alloc(0) };
    }
    if (!first[2].startsWith('RTSP/')) throw new Error('bad RTSP start line');
    return {
      kind: 'request',
      method: first[0],
      uri: first[1],
      cseq: Number.isFinite(cseq as number) ? cseq : null,
      headers,
      body: Buffer.alloc(0),
    };
  }

  private advance(n: number): void {
    this.buf = this.buf.subarray(n);
  }

  private fail(why: string): void {
    this.dead = true;
    this.buf = Buffer.alloc(0);
    this.onUnreadable(why);
  }
}

export function formatRtspRequest(
  method: string,
  uri: string,
  cseq: number,
  headers: Record<string, string>,
): string {
  let out = `${method} ${uri} RTSP/1.0\r\nCSeq: ${cseq}\r\n`;
  for (const [k, v] of Object.entries(headers)) out += `${k}: ${v}\r\n`;
  return out + '\r\n';
}

export function formatRtspResponse(status: number, reason: string, cseq: number): string {
  return `RTSP/1.0 ${status} ${reason}\r\nCSeq: ${cseq}\r\n\r\n`;
}

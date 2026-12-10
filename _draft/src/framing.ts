// RTSP 1.0 text messages and interleaved framing ($ + channel + 2-byte BE length).

export interface RtspMessage {
  kind: 'request' | 'response';
  method: string; // '' for responses
  uri: string; // '' for responses
  status: number; // 0 for requests
  cseq: number; // -1 when absent/unparseable
  headers: Array<[string, string]>;
  body: Buffer;
}

export type ParseEvent =
  | { kind: 'rtsp'; msg: RtspMessage }
  | { kind: 'interleaved'; channel: number; packet: Buffer };

const INTERLEAVED = 0x24;
const MAX_HEADER = 1_048_576;

export class UnreadableError extends Error {}

export class StreamParser {
  private buf: Buffer = Buffer.alloc(0);

  feed(data: Buffer): ParseEvent[] {
    this.buf = this.buf.length ? Buffer.concat([this.buf, data]) : data;
    const out: ParseEvent[] = [];
    for (;;) {
      if (this.buf.length === 0) break;
      if (this.buf[0] === INTERLEAVED) {
        if (this.buf.length < 4) break;
        const len = this.buf.readUInt16BE(2);
        if (this.buf.length < 4 + len) break;
        out.push({ kind: 'interleaved', channel: this.buf[1], packet: this.buf.subarray(4, 4 + len) });
        this.buf = this.buf.subarray(4 + len);
        continue;
      }
      const end = this.buf.indexOf('\r\n\r\n');
      if (end < 0) {
        if (this.buf.length > MAX_HEADER) throw new UnreadableError('rtsp header too large');
        break;
      }
      const headerText = this.buf.subarray(0, end).toString('latin1');
      let contentLength = 0;
      for (const line of headerText.split('\r\n').slice(1)) {
        const ci = line.indexOf(':');
        if (ci > 0 && line.slice(0, ci).trim().toLowerCase() === 'content-length') {
          const v = Number.parseInt(line.slice(ci + 1).trim(), 10);
          if (Number.isFinite(v) && v >= 0) contentLength = v;
        }
      }
      const need = end + 4 + contentLength;
      if (this.buf.length < need) break;
      const body = this.buf.subarray(end + 4, need);
      out.push({ kind: 'rtsp', msg: parseRtspHead(headerText, body) });
      this.buf = this.buf.subarray(need);
    }
    return out;
  }
}

function parseRtspHead(headerText: string, body: Buffer): RtspMessage {
  const lines = headerText.split('\r\n');
  const first = lines[0] ?? '';
  const headers: Array<[string, string]> = [];
  for (const line of lines.slice(1)) {
    const ci = line.indexOf(':');
    if (ci > 0) headers.push([line.slice(0, ci).trim(), line.slice(ci + 1).trim()]);
  }
  let kind: 'request' | 'response' = 'request';
  let method = '';
  let uri = '';
  let status = 0;
  if (/^RTSP\/\d\.\d/i.test(first)) {
    kind = 'response';
    const m = /^RTSP\/\d\.\d\s+(\d{3})/i.exec(first);
    status = m ? Number.parseInt(m[1], 10) : 0;
  } else {
    const parts = first.split(/\s+/);
    method = parts[0] ?? '';
    uri = parts[1] ?? '';
  }
  let cseq = -1;
  for (const [k, v] of headers) {
    if (k.toLowerCase() === 'cseq') {
      const n = Number.parseInt(v, 10);
      if (Number.isFinite(n)) cseq = n;
      break;
    }
  }
  return { kind, method, uri, status, cseq, headers, body };
}

export function getHeader(msg: RtspMessage, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of msg.headers) if (k.toLowerCase() === lower) return v;
  return undefined;
}

export function getHeaders(msg: RtspMessage, name: string): string[] {
  const lower = name.toLowerCase();
  const out: string[] = [];
  for (const [k, v] of msg.headers) if (k.toLowerCase() === lower) out.push(v);
  return out;
}

export function buildRequest(method: string, uri: string, headers: Array<[string, string]>): Buffer {
  let s = `${method} ${uri} RTSP/1.0\r\n`;
  for (const [k, v] of headers) s += `${k}: ${v}\r\n`;
  s += '\r\n';
  return Buffer.from(s, 'latin1');
}

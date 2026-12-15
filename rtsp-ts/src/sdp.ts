// SDP stream selection (sdp-transform) and RFC 3986 control-URL resolution.
import sdpTransform from 'sdp-transform';

interface RtpMapEntry {
  payload: number;
  codec: string;
  rate: number;
}

interface FmtpEntry {
  payload: number;
  config: string;
}

interface MediaLike {
  type?: string;
  control?: string;
  rtp?: RtpMapEntry | RtpMapEntry[];
  fmtp?: FmtpEntry | FmtpEntry[];
}

interface SdpLike {
  control?: string;
  media?: MediaLike[];
}

export interface StreamInfo {
  pt: number;
  controlUrl: string;
  aggregateUrl: string;
  spropSps: Buffer | null;
  spropPps: Buffer | null;
}

// RFC 3986 resolution. WHATWG URL refuses relative references for non-special
// schemes (rtsp:), so resolve over https: and restore the original scheme.
export function resolveUrl(base: string, rel: string): string {
  const b = base.replace(/^rtsp:/i, 'https:');
  const r = new URL(rel, b).href;
  return 'rtsp:' + r.slice('https:'.length);
}

export function pickStream(
  sdpText: string,
  describedUrl: string,
  contentBase?: string,
  contentLocation?: string,
): StreamInfo | null {
  let parsed: SdpLike;
  try {
    parsed = sdpTransform.parse(sdpText) as unknown as SdpLike;
  } catch {
    return null;
  }
  const base = contentBase ?? contentLocation ?? describedUrl;
  const medias = parsed.media ?? [];
  for (const m of medias) {
    if (m.type !== 'video') continue;
    const rtpmap = Array.isArray(m.rtp) ? m.rtp : m.rtp ? [m.rtp] : [];
    const entry = rtpmap.find((r) => r.codec === 'H264' && r.rate === 90000);
    if (!entry) continue;
    const pt = entry.payload;
    const rawControl = m.control;
    const control =
      rawControl === undefined
        ? base
        : rawControl === '*'
          ? base
          : /^rtsp:\/\//i.test(rawControl)
            ? rawControl
            : resolveUrl(base, rawControl);
    const sessionControl = parsed.control;
    const aggregate =
      sessionControl === undefined
        ? describedUrl
        : sessionControl === '*'
          ? base
          : /^rtsp:\/\//i.test(sessionControl)
            ? sessionControl
            : resolveUrl(base, sessionControl);
    let spropSps: Buffer | null = null;
    let spropPps: Buffer | null = null;
    const fmtp = Array.isArray(m.fmtp) ? m.fmtp : m.fmtp ? [m.fmtp] : [];
    const f = fmtp.find((x) => x.payload === pt);
    if (f && f.config) {
      for (const part of f.config.split(';')) {
        const eq = part.indexOf('=');
        if (eq < 0) continue;
        const key = part.slice(0, eq).trim();
        const val = part.slice(eq + 1).trim();
        if (key === 'sprop-parameter-sets') {
          const sets = val.split(',');
          if (sets.length >= 1 && sets[0].length > 0) spropSps = Buffer.from(sets[0], 'base64');
          if (sets.length >= 2 && sets[1].length > 0) spropPps = Buffer.from(sets[1], 'base64');
        }
      }
    }
    return { pt, controlUrl: control, aggregateUrl: aggregate, spropSps, spropPps };
  }
  return null;
}

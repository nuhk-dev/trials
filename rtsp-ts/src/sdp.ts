// Just enough SDP parsing (RFC 4566) to find the first H.264/90000 video media.

export interface SdpH264 {
  pt: number;
  mediaControl: string | null; // raw media-level a=control
  sessionControl: string | null; // raw session-level a=control
  sprop: Buffer[]; // decoded parameter-set NALs from a=fmtp sprop-parameter-sets
}

export function parseSdp(text: string): SdpH264 | null {
  const lines = text.split(/\r?\n/);
  let sessionControl: string | null = null;
  let result: SdpH264 | null = null;
  let inVideo = false;
  let fmtPts: number[] = [];
  let mediaControl: string | null = null;
  let fmtpLine: string | null = null;
  let rtpmap = new Map<number, string>();

  const finish = (): void => {
    if (!inVideo || result) return;
    for (const [pt, enc] of rtpmap) {
      if (fmtPts.includes(pt) && /^h264\/90000(\/|$)/i.test(enc)) {
        result = { pt, mediaControl, sessionControl, sprop: parseSprop(fmtpLine) };
        return;
      }
    }
  };

  for (const line of lines) {
    if (line.startsWith('m=')) {
      finish();
      const toks = line.slice(2).trim().split(/\s+/);
      inVideo = (toks[0] ?? '').toLowerCase() === 'video';
      fmtPts = toks.slice(3).map((n) => Number.parseInt(n, 10)).filter((n) => Number.isFinite(n));
      mediaControl = null;
      fmtpLine = null;
      rtpmap = new Map();
    } else if (line.startsWith('a=rtpmap:')) {
      const m = /^a=rtpmap:(\d+)\s+(\S+)/.exec(line);
      if (m) rtpmap.set(Number.parseInt(m[1], 10), m[2]);
    } else if (line.startsWith('a=control:')) {
      const val = line.slice(10).trim();
      if (inVideo) {
        if (mediaControl === null) mediaControl = val;
      } else if (sessionControl === null) {
        sessionControl = val;
      }
    } else if (line.startsWith('a=fmtp:')) {
      if (inVideo && fmtpLine === null) fmtpLine = line.slice(7).trim();
    }
  }
  finish();
  return result;
}

// fmtp line body: "<pt> key=value;key2=value2;..."
function parseSprop(fmtpLine: string | null): Buffer[] {
  if (!fmtpLine) return [];
  const sp = fmtpLine.indexOf(' ');
  const params = (sp >= 0 ? fmtpLine.slice(sp + 1) : '').split(';');
  for (const p of params) {
    const eq = p.indexOf('=');
    if (eq < 0) continue;
    if (p.slice(0, eq).trim().toLowerCase() !== 'sprop-parameter-sets') continue;
    return p
      .slice(eq + 1)
      .split(',')
      .map((v) => v.trim())
      .filter((v) => v.length > 0)
      .map((v) => Buffer.from(v, 'base64'));
  }
  return [];
}

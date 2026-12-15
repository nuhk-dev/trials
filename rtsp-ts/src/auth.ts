// RTSP authentication (RFC 2617): Basic and Digest (MD5, qop=auth when offered).
import { randomBytes } from 'node:crypto';
import { md5Hex } from './md5.ts';

export interface Challenge {
  scheme: 'digest' | 'basic';
  realm: string;
  nonce?: string;
  opaque?: string;
  qopAuth: boolean;
  stale: boolean;
}

function md5(s: string): string {
  return md5Hex(s);
}

// Parses a WWW-Authenticate header value; may carry several challenges.
export function parseChallenges(header: string): Challenge[] {
  const out: Challenge[] = [];
  const re = /(Digest|Basic)\s+/gi;
  const marks: { scheme: 'digest' | 'basic'; start: number; paramsStart: number }[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(header)) !== null) {
    marks.push({
      scheme: m[1].toLowerCase() === 'digest' ? 'digest' : 'basic',
      start: m.index,
      paramsStart: m.index + m[0].length,
    });
  }
  for (let i = 0; i < marks.length; i++) {
    const seg = header.slice(marks[i].paramsStart, i + 1 < marks.length ? marks[i + 1].start : header.length);
    const params = parseParams(seg);
    if (params.realm === undefined) continue;
    out.push({
      scheme: marks[i].scheme,
      realm: params.realm,
      nonce: params.nonce,
      opaque: params.opaque,
      qopAuth: params.qop !== undefined && params.qop.split(',').map((q) => q.trim().toLowerCase()).includes('auth'),
      stale: (params.stale ?? '').toLowerCase() === 'true',
    });
  }
  return out;
}

function parseParams(seg: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /([A-Za-z][A-Za-z0-9_-]*)\s*=\s*("([^"]*)"|[^,;]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(seg)) !== null) {
    out[m[1].toLowerCase()] = m[3] !== undefined ? m[3] : m[2].trim();
  }
  return out;
}

export function buildAuthorization(
  ch: Challenge,
  method: string,
  uri: string,
  username: string,
  password: string,
  ncCount = 1,
): string {
  if (ch.scheme === 'basic') {
    return 'Basic ' + Buffer.from(`${username}:${password}`, 'utf8').toString('base64');
  }
  const nonce = ch.nonce ?? '';
  const ha1 = md5(`${username}:${ch.realm}:${password}`);
  const ha2 = md5(`${method}:${uri}`);
  const q = [
    `username="${username}"`,
    `realm="${ch.realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
  ];
  if (ch.qopAuth) {
    const nc = ncCount.toString(16).padStart(8, '0');
    const cnonce = randomBytes(8).toString('hex');
    const response = md5(`${ha1}:${nonce}:${nc}:${cnonce}:auth:${ha2}`);
    q.push(`qop=auth`, `nc=${nc}`, `cnonce="${cnonce}"`, `response=${response}`);
  } else {
    q.push(`response=${md5(`${ha1}:${nonce}:${ha2}`)}`);
  }
  if (ch.opaque !== undefined) q.push(`opaque="${ch.opaque}"`);
  return 'Digest ' + q.join(', ');
}

export function pickChallenge(chs: Challenge[]): Challenge | null {
  const digest = chs.find((c) => c.scheme === 'digest' && c.nonce !== undefined);
  if (digest) return digest;
  const basic = chs.find((c) => c.scheme === 'basic');
  if (basic) return basic;
  const digestNoNonce = chs.find((c) => c.scheme === 'digest');
  return digestNoNonce ?? null;
}

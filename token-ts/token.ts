// JWS parsing and validation. Every structural, claim and signature problem
// returns null/false; callers answer 401.
import crypto from 'node:crypto';
import { decodeUtf8, parseJson } from './json.ts';

const ISSUER = process.env.ISSUER;
const AUDIENCE = process.env.AUDIENCE;
const MAX_TOKEN_CHARS = 8192;
const CLOCK_SKEW_SECONDS = 30;
const MAX_LIFETIME_SECONDS = 3600;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

function decodePart(part: string): Buffer | null {
  if (!B64URL_RE.test(part)) return null;
  let buf: Buffer;
  try {
    buf = Buffer.from(part, 'base64url');
  } catch {
    return null;
  }
  // Re-encoding must reproduce the input exactly: this rejects padding and
  // any non-zero unused trailing bits.
  if (buf.toString('base64url') !== part) return null;
  return buf;
}

function isTimeValue(v: any): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

export function validateToken(token: string, now: number): any {
  if (token.length > MAX_TOKEN_CHARS) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const hb = decodePart(parts[0]);
  const pb = decodePart(parts[1]);
  const sb = decodePart(parts[2]);
  if (hb === null || pb === null || sb === null) return null;

  let header: any;
  let payload: any;
  try {
    header = parseJson(decodeUtf8(hb));
    payload = parseJson(decodeUtf8(pb));
  } catch {
    return null;
  }
  if (!(header instanceof Map) || !(payload instanceof Map)) return null;

  const alg = header.get('alg');
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return null;

  const typ = header.get('typ');
  if (typeof typ !== 'string' || typ.toLowerCase() !== 'at+jwt') return null;

  const kid = header.get('kid');
  if (typeof kid !== 'string' || kid.length === 0) return null;

  if (header.has('crit')) return null;

  const iss = payload.get('iss');
  if (typeof iss !== 'string' || iss !== ISSUER) return null;

  const aud = payload.get('aud');
  let audOk = false;
  if (typeof aud === 'string') {
    audOk = aud === AUDIENCE;
  } else if (Array.isArray(aud)) {
    audOk = aud.length > 0;
    for (const a of aud) {
      if (typeof a !== 'string') { audOk = false; break; }
    }
    if (audOk && !aud.includes(AUDIENCE)) audOk = false;
  }
  if (!audOk) return null;

  const sub = payload.get('sub');
  if (typeof sub !== 'string' || sub.length === 0) return null;

  if (!payload.has('exp') || !isTimeValue(payload.get('exp'))) return null;
  if (!payload.has('iat') || !isTimeValue(payload.get('iat'))) return null;
  if (payload.has('nbf') && !isTimeValue(payload.get('nbf'))) return null;

  const exp = payload.get('exp');
  const iat = payload.get('iat');
  const nbf = payload.has('nbf') ? payload.get('nbf') : null;

  if (now >= exp + CLOCK_SKEW_SECONDS) return null;
  if (nbf !== null && now < nbf - CLOCK_SKEW_SECONDS) return null;
  if (iat > now + CLOCK_SKEW_SECONDS) return null;
  if (exp > iat + MAX_LIFETIME_SECONDS) return null;

  const grants = payload.get('grants');
  if (!Array.isArray(grants)) return null;
  for (const g of grants) {
    if (!(g instanceof Map) || g.size !== 2) return null;
    if (typeof g.get('action') !== 'string' || typeof g.get('camera') !== 'string') return null;
  }

  return {
    kid,
    alg,
    signingInput: Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
    signature: sb,
    sub,
    grants,
  };
}

export function keyUsableFor(rec: any, alg: string): boolean {
  if (rec === null || rec === undefined) return false;
  if (rec.statedAlg !== null && rec.statedAlg !== alg) return false;
  if (alg === 'RS256') return rec.kty === 'RSA';
  if (alg === 'ES256') return rec.kty === 'EC';
  if (alg === 'EdDSA') return rec.kty === 'OKP';
  return false;
}

export function verifySignature(rec: any, alg: string, input: Buffer, sig: Buffer): boolean {
  try {
    if (alg === 'RS256') {
      return crypto.verify('sha256', input, { key: rec.key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
    }
    if (alg === 'ES256') {
      return crypto.verify('sha256', input, { key: rec.key, dsaEncoding: 'ieee-p1363' }, sig);
    }
    if (alg === 'EdDSA') {
      return crypto.verify(null, input, rec.key, sig);
    }
  } catch {
    return false;
  }
  return false;
}

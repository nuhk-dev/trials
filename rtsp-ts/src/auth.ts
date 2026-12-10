// RFC 2617 HTTP authentication: Basic and Digest (MD5), used for RTSP 401s.

import crypto from 'node:crypto';

export interface Challenge {
  scheme: 'digest' | 'basic';
  realm: string;
  nonce: string;
  opaque: string | null;
  stale: boolean;
  qopAuth: boolean;
}

export function parseChallenge(value: string): Challenge | null {
  const trimmed = value.trim();
  let scheme: 'digest' | 'basic' | null = null;
  if (/^digest(\s|,|$)/i.test(trimmed)) scheme = 'digest';
  else if (/^basic(\s|,|$)/i.test(trimmed)) scheme = 'basic';
  if (!scheme) return null;
  const params = parseParams(trimmed.slice(scheme.length));
  const qop = params.get('qop');
  return {
    scheme,
    realm: params.get('realm') ?? '',
    nonce: params.get('nonce') ?? '',
    opaque: params.get('opaque') ?? null,
    stale: (params.get('stale') ?? '').toLowerCase() === 'true',
    qopAuth: !!qop && qop.split(',').map((t) => t.trim().toLowerCase()).includes('auth'),
  };
}

function parseParams(rest: string): Map<string, string> {
  const out = new Map<string, string>();
  const re = /([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,]*))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(rest)) !== null) {
    const key = m[1].toLowerCase();
    const raw = m[2] !== undefined ? m[2].replace(/\\(.)/g, '$1') : (m[3] ?? '').trim();
    if (!out.has(key)) out.set(key, raw);
  }
  return out;
}

export function parseChallenges(values: string[]): Challenge[] {
  const out: Challenge[] = [];
  for (const v of values) {
    const c = parseChallenge(v);
    if (c) out.push(c);
  }
  return out;
}

function md5hex(s: string): string {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

function quote(s: string): string {
  return '"' + s.replace(/["\\]/g, (c) => '\\' + c) + '"';
}

export class AuthClient {
  private challenge: Challenge | null = null;
  private nc = 0;
  private readonly username: string;
  private readonly password: string;

  constructor(username: string, password: string) {
    this.username = username;
    this.password = password;
  }

  get active(): boolean {
    return this.challenge !== null;
  }

  // Given the WWW-Authenticate values of a 401: returns true when the request
  // can be answered (first challenge, or a fresh stale=true nonce).
  onUnauthorized(values: string[]): boolean {
    const challenges = parseChallenges(values);
    if (challenges.length === 0) return false;
    const chosen = challenges.find((c) => c.scheme === 'digest') ?? challenges[0];
    if (this.challenge === null) {
      this.set(chosen);
      return true;
    }
    if (chosen.stale) {
      this.set(chosen);
      return true;
    }
    return false; // we already answered a fresh challenge on this connection
  }

  private set(c: Challenge): void {
    this.challenge = c;
    this.nc = 0;
  }

  header(method: string, uri: string, cnonceOverride?: string): string | undefined {
    const c = this.challenge;
    if (!c) return undefined;
    if (c.scheme === 'basic') {
      return 'Basic ' + Buffer.from(`${this.username}:${this.password}`, 'utf8').toString('base64');
    }
    const ha1 = md5hex(`${this.username}:${c.realm}:${this.password}`);
    const ha2 = md5hex(`${method}:${uri}`);
    this.nc += 1;
    const nc = String(this.nc).padStart(8, '0');
    let response: string;
    let extra = '';
    if (c.qopAuth) {
      const cnonce = cnonceOverride ?? crypto.randomBytes(8).toString('hex');
      response = md5hex(`${ha1}:${c.nonce}:${nc}:${cnonce}:auth:${ha2}`);
      extra = `, qop=auth, nc=${nc}, cnonce=${quote(cnonce)}`;
    } else {
      response = md5hex(`${ha1}:${c.nonce}:${ha2}`);
    }
    let h =
      `Digest username=${quote(this.username)}, realm=${quote(c.realm)}, ` +
      `nonce=${quote(c.nonce)}, uri=${quote(uri)}, response=${quote(response)}`;
    if (c.opaque !== null) h += `, opaque=${quote(c.opaque)}`;
    return h + extra;
  }
}

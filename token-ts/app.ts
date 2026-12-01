import { createServer } from "node:http";
import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const PORT_RAW = Number(process.env.PORT ?? "8080");
const PORT =
  Number.isInteger(PORT_RAW) && PORT_RAW >= 0 && PORT_RAW <= 65535
    ? PORT_RAW
    : 8080;
const ISSUER = process.env.ISSUER ?? "";
const AUDIENCE = process.env.AUDIENCE ?? "";
const JWKS_URL = process.env.JWKS_URL ?? "";
const CLOCK_FILE = process.env.CLOCK_FILE ?? "";

const MAX_TOKEN = 8192;
const MAX_BODY = 1024 * 1024;
const MAX_JWKS = 256 * 1024;
const FETCH_TIMEOUT_MS = 2000;
const REFRESH_MS = 5000;
const RETRY_MS = 1000;
const STALE_MS = 20000;
const UNKNOWN_FETCH_COOLDOWN_MS = 1000;

// ---------------------------------------------------------------------------
// Strict JSON parser. It accepts RFC 8259 JSON, rejects duplicate object names
// at any depth, and is iterative so deeply nested input cannot exhaust the
// stack. It returns undefined for malformed input (undefined is not JSON).
// ---------------------------------------------------------------------------

function parseJson(s) {
  const n = s.length;
  let i = 0;
  const stack = [];
  let rootDone = false;
  let rootValue;

  function ws() {
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function parseString() {
    i++; // opening quote
    let out = "";
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        i++;
        return out;
      }
      if (c === 0x5c) {
        i++;
        if (i >= n) return undefined;
        const e = s.charCodeAt(i);
        i++;
        if (e === 0x22) out += '"';
        else if (e === 0x5c) out += "\\";
        else if (e === 0x2f) out += "/";
        else if (e === 0x62) out += "\b";
        else if (e === 0x66) out += "\f";
        else if (e === 0x6e) out += "\n";
        else if (e === 0x72) out += "\r";
        else if (e === 0x74) out += "\t";
        else if (e === 0x75) {
          if (i + 4 > n) return undefined;
          let v = 0;
          for (let k = 0; k < 4; k++) {
            const h = s.charCodeAt(i + k);
            let d;
            if (h >= 0x30 && h <= 0x39) d = h - 0x30;
            else if (h >= 0x41 && h <= 0x46) d = h - 0x37;
            else if (h >= 0x61 && h <= 0x66) d = h - 0x57;
            else return undefined;
            v = (v << 4) | d;
          }
          i += 4;
          out += String.fromCharCode(v);
        } else {
          return undefined;
        }
      } else {
        if (c < 0x20) return undefined;
        out += s[i];
        i++;
      }
    }
    return undefined;
  }

  function parseNumber() {
    const start = i;
    if (i < n && s.charCodeAt(i) === 0x2d) i++;
    if (i >= n) return undefined;
    let c = s.charCodeAt(i);
    if (c === 0x30) {
      i++;
    } else if (c >= 0x31 && c <= 0x39) {
      i++;
      while (i < n) {
        c = s.charCodeAt(i);
        if (c >= 0x30 && c <= 0x39) i++;
        else break;
      }
    } else {
      return undefined;
    }
    if (i < n && s.charCodeAt(i) === 0x2e) {
      i++;
      if (i >= n) return undefined;
      c = s.charCodeAt(i);
      if (c < 0x30 || c > 0x39) return undefined;
      i++;
      while (i < n) {
        c = s.charCodeAt(i);
        if (c >= 0x30 && c <= 0x39) i++;
        else break;
      }
    }
    if (i < n) {
      c = s.charCodeAt(i);
      if (c === 0x65 || c === 0x45) {
        i++;
        if (i < n) {
          c = s.charCodeAt(i);
          if (c === 0x2b || c === 0x2d) i++;
        }
        if (i >= n) return undefined;
        c = s.charCodeAt(i);
        if (c < 0x30 || c > 0x39) return undefined;
        i++;
        while (i < n) {
          c = s.charCodeAt(i);
          if (c >= 0x30 && c <= 0x39) i++;
          else break;
        }
      }
    }
    return Number(s.slice(start, i));
  }

  function parsePrimitive() {
    if (i >= n) return undefined;
    const c = s.charCodeAt(i);
    if (c === 0x22) return parseString();
    if (c === 0x74) {
      if (s.startsWith("true", i)) {
        i += 4;
        return true;
      }
      return undefined;
    }
    if (c === 0x66) {
      if (s.startsWith("false", i)) {
        i += 5;
        return false;
      }
      return undefined;
    }
    if (c === 0x6e) {
      if (s.startsWith("null", i)) {
        i += 4;
        return null;
      }
      return undefined;
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    return undefined;
  }

  function attach(v) {
    if (stack.length === 0) {
      rootValue = v;
      rootDone = true;
      return;
    }
    const f = stack[stack.length - 1];
    if (f.kind === "arr") {
      f.val.push(v);
      f.state = "after";
    } else {
      f.val[f.key] = v;
      f.key = null;
      f.state = "after";
    }
  }

  while (true) {
    if (rootDone) {
      ws();
      return i === n ? rootValue : undefined;
    }

    if (stack.length === 0) {
      ws();
      if (i >= n) return undefined;
      const c = s.charCodeAt(i);
      if (c === 0x7b) {
        i++;
        stack.push({
          kind: "obj",
          val: Object.create(null),
          keys: new Set(),
          key: null,
          state: "firstKey",
        });
        continue;
      }
      if (c === 0x5b) {
        i++;
        stack.push({ kind: "arr", val: [], state: "first" });
        continue;
      }
      const v = parsePrimitive();
      if (v === undefined) return undefined;
      attach(v);
      continue;
    }

    const f = stack[stack.length - 1];

    if (f.kind === "arr") {
      ws();
      if (i >= n) return undefined;
      const c = s.charCodeAt(i);
      if (f.state === "first" || f.state === "value") {
        if (c === 0x5d) {
          if (f.state === "first") {
            i++;
            stack.pop();
            attach(f.val);
            continue;
          }
          return undefined; // trailing comma
        }
        if (c === 0x7b) {
          i++;
          stack.push({
            kind: "obj",
            val: Object.create(null),
            keys: new Set(),
            key: null,
            state: "firstKey",
          });
          continue;
        }
        if (c === 0x5b) {
          i++;
          stack.push({ kind: "arr", val: [], state: "first" });
          continue;
        }
        const v = parsePrimitive();
        if (v === undefined) return undefined;
        f.val.push(v);
        f.state = "after";
        continue;
      }
      if (c === 0x2c) {
        i++;
        f.state = "value";
        continue;
      }
      if (c === 0x5d) {
        i++;
        stack.pop();
        attach(f.val);
        continue;
      }
      return undefined;
    }

    // object frame
    if (f.state === "firstKey" || f.state === "key") {
      ws();
      if (i >= n) return undefined;
      const c = s.charCodeAt(i);
      if (c === 0x7d) {
        if (f.state === "firstKey") {
          i++;
          stack.pop();
          attach(f.val);
          continue;
        }
        return undefined; // trailing comma
      }
      if (c !== 0x22) return undefined;
      const key = parseString();
      if (key === undefined) return undefined;
      if (f.keys.has(key)) return undefined;
      f.keys.add(key);
      f.key = key;
      f.state = "colon";
      continue;
    }
    if (f.state === "colon") {
      ws();
      if (i >= n || s.charCodeAt(i) !== 0x3a) return undefined;
      i++;
      f.state = "value";
      continue;
    }
    if (f.state === "value") {
      ws();
      if (i >= n) return undefined;
      const c = s.charCodeAt(i);
      if (c === 0x7b) {
        i++;
        stack.push({
          kind: "obj",
          val: Object.create(null),
          keys: new Set(),
          key: null,
          state: "firstKey",
        });
        continue;
      }
      if (c === 0x5b) {
        i++;
        stack.push({ kind: "arr", val: [], state: "first" });
        continue;
      }
      const v = parsePrimitive();
      if (v === undefined) return undefined;
      f.val[f.key] = v;
      f.key = null;
      f.state = "after";
      continue;
    }
    // after
    ws();
    if (i >= n) return undefined;
    const c = s.charCodeAt(i);
    if (c === 0x2c) {
      i++;
      f.state = "key";
      continue;
    }
    if (c === 0x7d) {
      i++;
      stack.pop();
      attach(f.val);
      continue;
    }
    return undefined;
  }
}

function isObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// ---------------------------------------------------------------------------
// Canonical unpadded base64url (RFC 4648 section 5, RFC 7515 section 2).
// ---------------------------------------------------------------------------

const B64_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_VALUES = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i++) {
  B64_VALUES[B64_CHARS.charCodeAt(i)] = i;
}

function decodeB64url(s) {
  const n = s.length;
  const rem = n % 4;
  if (rem === 1) return null;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c >= 128 || B64_VALUES[c] < 0) return null;
  }
  if (rem === 2) {
    if ((B64_VALUES[s.charCodeAt(n - 1)] & 0x0f) !== 0) return null;
  } else if (rem === 3) {
    if ((B64_VALUES[s.charCodeAt(n - 1)] & 0x03) !== 0) return null;
  }
  return Buffer.from(s, "base64url");
}

const UTF8_STRICT = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
});

function decodeJsonObject(part) {
  const buf = decodeB64url(part);
  if (buf === null) return undefined;
  let text;
  try {
    text = UTF8_STRICT.decode(buf);
  } catch {
    return undefined;
  }
  const value = parseJson(text);
  return isObject(value) ? value : undefined;
}

// ---------------------------------------------------------------------------
// Key set state and fetching.
// ---------------------------------------------------------------------------

let keyMap = new Map();
let lastGoodFetchAt = -Infinity;
let lastUnknownFetchAt = -Infinity;
let fetchPromise = null;
let refreshTimer = null;

function isStale() {
  return (
    lastGoodFetchAt === -Infinity ||
    performance.now() - lastGoodFetchAt >= STALE_MS
  );
}

function scheduleFetch(ms) {
  if (refreshTimer !== null) {
    clearTimeout(refreshTimer);
    refreshTimer = null;
  }
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    kickFetch();
  }, ms);
  if (typeof refreshTimer.unref === "function") refreshTimer.unref();
}

function kickFetch() {
  if (fetchPromise) return fetchPromise;
  fetchPromise = performFetch()
    .catch(() => false)
    .finally(() => {
      fetchPromise = null;
    });
  return fetchPromise;
}

function parseJwk(jwk) {
  if (Object.hasOwn(jwk, "use") && jwk.use !== "sig") return null;

  let alg;
  if (Object.hasOwn(jwk, "alg")) alg = jwk.alg;

  try {
    const kty = jwk.kty;
    let key;
    let type;

    if (kty === "RSA") {
      if (typeof jwk.n !== "string" || typeof jwk.e !== "string") return null;
      key = createPublicKey({ key: jwk, format: "jwk" });
      if (key.asymmetricKeyType !== "rsa") return null;
      const bits = key.asymmetricKeyDetails?.modulusLength;
      if (typeof bits !== "number" || bits < 2048) return null;
      type = "rsa";
    } else if (kty === "EC") {
      if (jwk.crv !== "P-256") return null;
      if (typeof jwk.x !== "string" || typeof jwk.y !== "string") return null;
      key = createPublicKey({ key: jwk, format: "jwk" });
      if (key.asymmetricKeyType !== "ec") return null;
      const curve = key.asymmetricKeyDetails?.namedCurve;
      if (curve !== undefined && curve !== "prime256v1" && curve !== "P-256") {
        return null;
      }
      type = "ec";
    } else if (kty === "OKP") {
      if (jwk.crv !== "Ed25519") return null;
      if (typeof jwk.x !== "string") return null;
      key = createPublicKey({ key: jwk, format: "jwk" });
      if (key.asymmetricKeyType !== "ed25519") return null;
      type = "ed25519";
    } else {
      return null;
    }

    return { key, type, alg };
  } catch {
    return null;
  }
}

function buildKeyMap(entries) {
  const counts = new Map();
  for (const jwk of entries) {
    if (isObject(jwk) && typeof jwk.kid === "string" && jwk.kid.length > 0) {
      counts.set(jwk.kid, (counts.get(jwk.kid) ?? 0) + 1);
    }
  }

  const out = new Map();
  for (const jwk of entries) {
    if (!isObject(jwk)) continue;
    const kid = jwk.kid;
    if (typeof kid !== "string" || kid.length === 0) continue;
    if ((counts.get(kid) ?? 0) !== 1) continue;
    const parsed = parseJwk(jwk);
    if (parsed) out.set(kid, parsed);
  }
  return out;
}

async function performFetch() {
  const started = performance.now();
  let good = false;

  try {
    const res = await fetch(JWKS_URL, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { accept: "application/json" },
    });

    if (res.status === 200) {
      const reader = res.body ? res.body.getReader() : null;
      if (reader) {
        const chunks = [];
        let total = 0;
        let tooBig = false;

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > MAX_JWKS) {
            tooBig = true;
            try {
              await reader.cancel();
            } catch {}
            break;
          }
          chunks.push(value);
        }

        if (!tooBig) {
          let text;
          try {
            text = new TextDecoder("utf-8", { fatal: true }).decode(
              Buffer.concat(chunks, total),
            );
          } catch {
            text = null;
          }
          if (text !== null) {
            let doc;
            try {
              doc = JSON.parse(text);
            } catch {
              doc = undefined;
            }
            if (isObject(doc) && Array.isArray(doc.keys)) {
              keyMap = buildKeyMap(doc.keys);
              good = true;
            }
          }
        }
      }
    } else {
      try {
        if (res.body) await res.body.cancel();
      } catch {}
    }
  } catch {
    // Any transport, timeout or parsing failure keeps the previous set.
  }

  if (good) lastGoodFetchAt = performance.now();

  const elapsed = performance.now() - started;
  scheduleFetch(good ? Math.max(0, REFRESH_MS - elapsed) : RETRY_MS);
  return good;
}

async function resolveKey(kid) {
  let found = keyMap.get(kid);
  if (found) return found;

  const now = performance.now();
  if (now - lastUnknownFetchAt >= UNKNOWN_FETCH_COOLDOWN_MS) {
    lastUnknownFetchAt = now;
    await kickFetch();
  } else if (fetchPromise) {
    await fetchPromise;
  }

  found = keyMap.get(kid);
  if (found) return found;
  if (isStale()) return "stale";
  return null;
}

// ---------------------------------------------------------------------------
// Token checking.
// ---------------------------------------------------------------------------

function isTimeNumber(v) {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

async function checkToken(token, action, camera, now) {
  if (token.length > MAX_TOKEN) return { status: 401 };

  const parts = token.split(".");
  if (parts.length !== 3) return { status: 401 };
  const headerPart = parts[0];
  const payloadPart = parts[1];
  const signaturePart = parts[2];

  const header = decodeJsonObject(headerPart);
  if (header === undefined) return { status: 401 };
  const payload = decodeJsonObject(payloadPart);
  if (payload === undefined) return { status: 401 };
  const signature = decodeB64url(signaturePart);
  if (signature === null) return { status: 401 };

  const alg = header.alg;
  if (alg !== "RS256" && alg !== "ES256" && alg !== "EdDSA") {
    return { status: 401 };
  }
  if (typeof header.typ !== "string" || header.typ.toLowerCase() !== "at+jwt") {
    return { status: 401 };
  }
  if (typeof header.kid !== "string" || header.kid.length === 0) {
    return { status: 401 };
  }
  if (Object.hasOwn(header, "crit")) return { status: 401 };

  if (payload.iss !== ISSUER) return { status: 401 };

  const aud = payload.aud;
  const audOk =
    (typeof aud === "string" && aud === AUDIENCE) ||
    (Array.isArray(aud) &&
      aud.every((x) => typeof x === "string") &&
      aud.includes(AUDIENCE));
  if (!audOk) return { status: 401 };

  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) return { status: 401 };

  const exp = payload.exp;
  const iat = payload.iat;
  if (!isTimeNumber(exp) || !isTimeNumber(iat)) return { status: 401 };

  let nbf;
  if (Object.hasOwn(payload, "nbf")) {
    nbf = payload.nbf;
    if (!isTimeNumber(nbf)) return { status: 401 };
  }

  if (now >= exp + 30) return { status: 401 };
  if (nbf !== undefined && now < nbf - 30) return { status: 401 };
  if (iat > now + 30) return { status: 401 };
  if (exp - iat > 3600) return { status: 401 };

  const grants = payload.grants;
  if (!Array.isArray(grants)) return { status: 401 };
  for (const grant of grants) {
    if (!isObject(grant)) return { status: 401 };
    if (Object.keys(grant).length !== 2) return { status: 401 };
    if (!Object.hasOwn(grant, "action") || !Object.hasOwn(grant, "camera")) {
      return { status: 401 };
    }
    if (
      typeof grant.action !== "string" ||
      typeof grant.camera !== "string"
    ) {
      return { status: 401 };
    }
  }

  const resolved = await resolveKey(header.kid);
  if (resolved === "stale") return { status: 503 };
  if (resolved === null) return { status: 401 };
  if (resolved.alg !== undefined && resolved.alg !== alg) {
    return { status: 401 };
  }

  const signingInput = Buffer.from(
    headerPart + "." + payloadPart,
    "ascii",
  );
  let valid = false;
  try {
    if (alg === "RS256") {
      if (resolved.type !== "rsa") return { status: 401 };
      valid = verify("RSA-SHA256", signingInput, resolved.key, signature);
    } else if (alg === "ES256") {
      if (resolved.type !== "ec") return { status: 401 };
      if (signature.length !== 64) return { status: 401 };
      valid = verify(
        "sha256",
        signingInput,
        { key: resolved.key, dsaEncoding: "ieee-p1363" },
        signature,
      );
    } else {
      if (resolved.type !== "ed25519") return { status: 401 };
      if (signature.length !== 64) return { status: 401 };
      valid = verify(null, signingInput, resolved.key, signature);
    }
  } catch {
    valid = false;
  }
  if (!valid) return { status: 401 };

  for (const grant of grants) {
    if (
      grant.action === action &&
      (grant.camera === camera || grant.camera === "*")
    ) {
      return { status: 200, sub };
    }
  }
  return { status: 403 };
}

// ---------------------------------------------------------------------------
// HTTP layer.
// ---------------------------------------------------------------------------

function readClock() {
  if (!CLOCK_FILE) return null;
  let text;
  try {
    text = readFileSync(CLOCK_FILE, "utf8");
  } catch {
    return null;
  }
  const trimmed = text.trim();
  if (trimmed.length === 0) return null;
  if (!/^-?[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value)) return null;
  return value;
}

function sendJson(res, status, obj) {
  if (res.writableEnded) return;
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  try {
    res.writeHead(status, {
      "content-type": "application/json",
      "content-length": String(body.length),
    });
    res.end(body);
  } catch {
    try {
      res.destroy();
    } catch {}
  }
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY) {
        finish(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => finish(Buffer.concat(chunks)));
    req.on("error", () => finish(null));
    req.on("aborted", () => finish(null));
  });
}

async function handleRequest(req, res) {
  let pathname;
  try {
    pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
  } catch {
    sendJson(res, 404, {});
    return;
  }

  if (pathname !== "/check") {
    req.resume();
    sendJson(res, 404, {});
    return;
  }

  if (req.method !== "POST") {
    req.resume();
    sendJson(res, 405, {});
    return;
  }

  const raw = await readBody(req);
  if (raw === null) {
    sendJson(res, 400, {});
    return;
  }

  let text;
  try {
    text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(raw);
  } catch {
    sendJson(res, 400, {});
    return;
  }

  const body = parseJson(text);
  if (!isObject(body)) {
    sendJson(res, 400, {});
    return;
  }

  const token = body.token;
  const action = body.action;
  const camera = body.camera;
  if (
    typeof token !== "string" ||
    typeof action !== "string" ||
    typeof camera !== "string"
  ) {
    sendJson(res, 400, {});
    return;
  }

  const now = readClock();
  if (now === null) {
    sendJson(res, 503, {});
    return;
  }

  if (isStale()) {
    sendJson(res, 503, {});
    return;
  }

  const result = await checkToken(token, action, camera, now);
  if (result.status === 200) {
    sendJson(res, 200, { sub: result.sub });
  } else {
    sendJson(res, result.status, {});
  }
}

const server = createServer((req, res) => {
  req.on("error", () => {});
  res.on("error", () => {});
  handleRequest(req, res).catch(() => {
    if (!res.headersSent) sendJson(res, 503, {});
    else {
      try {
        res.destroy();
      } catch {}
    }
  });
});

server.listen(PORT, "127.0.0.1");
kickFetch();

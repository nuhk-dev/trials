// Lease service: decides who holds each camera.
// Run: node app.ts   (env PORT, DATA_DIR)
import http from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import path from "node:path";

type Cam = { n: number; h: string | null; e: number };
// n: newest token ever issued for the camera (also the token of the current lease)
// h: current holder, or null when free
// e: lease end, wall-clock milliseconds since epoch

const MAX_BODY = 64 * 1024;
const MAX_TTL = 86400000;
const DATA_DIR = path.resolve(process.env.DATA_DIR || "./data");
const PORT = Number(process.env.PORT || 8080);
const LOG = path.join(DATA_DIR, "leases.log");
const TMP = LOG + ".tmp";

const cams = new Map<string, Cam>();

// ---------------------------------------------------------------- storage

function recLine(c: string, v: Cam): string {
  return JSON.stringify({ c: c, n: v.n, h: v.h, e: v.e }) + "\n";
}

function snapshotText(): string {
  const parts: string[] = [];
  for (const [c, v] of cams) parts.push(recLine(c, v));
  return parts.join("");
}

function fsyncDir(): void {
  try {
    const fd = fs.openSync(DATA_DIR, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // some platforms do not allow fsync on a directory
  }
}

function load(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.rmSync(TMP, { force: true });
  let text = "";
  try {
    text = fs.readFileSync(LOG, "utf8");
  } catch (e: any) {
    if (!e || e.code !== "ENOENT") throw e;
  }
  for (const line of text.split("\n")) {
    if (!line) continue;
    let r: any;
    try {
      r = JSON.parse(line);
    } catch {
      continue; // torn final line from a crash mid-append: never acknowledged
    }
    if (!r || typeof r !== "object" || typeof r.c !== "string" || typeof r.n !== "number") continue;
    const prev = cams.get(r.c);
    if (prev && prev.n > r.n) continue; // tokens never go backwards
    cams.set(r.c, {
      n: r.n,
      h: typeof r.h === "string" ? r.h : null,
      e: typeof r.e === "number" ? r.e : 0,
    });
  }
}

function compactSync(): void {
  const fd = fs.openSync(TMP, "w");
  try {
    fs.writeFileSync(fd, snapshotText());
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(TMP, LOG);
  fsyncDir();
}

let fh: FileHandle;
let logRecords = 0;
let pending: string[] = [];
let appendedSeq = 0;
let durableSeq = 0;
let flushing = false;
const waiters: { seq: number; resolve: () => void }[] = [];

function fatal(err: unknown): never {
  console.error("fatal storage error:", err);
  process.exit(1);
}

function persist(c: string, v: Cam): void {
  pending.push(recLine(c, v));
  appendedSeq++;
  void flushLoop();
}

// Resolves once every change made so far is on disk.
function durable(): Promise<void> {
  const target = appendedSeq;
  if (target <= durableSeq) return Promise.resolve();
  return new Promise<void>((resolve) => {
    waiters.push({ seq: target, resolve: resolve });
    void flushLoop();
  });
}

async function compactAsync(): Promise<void> {
  const text = snapshotText();
  const t = await fsp.open(TMP, "w");
  try {
    await t.writeFile(text);
    await t.sync();
  } finally {
    await t.close();
  }
  await fsp.rename(TMP, LOG);
  fsyncDir();
  const old = fh;
  fh = await fsp.open(LOG, "a");
  await old.close();
  logRecords = cams.size;
}

async function flushLoop(): Promise<void> {
  if (flushing) return;
  flushing = true;
  try {
    while (pending.length > 0) {
      const batch = pending;
      pending = [];
      const upTo = appendedSeq;
      await fh.appendFile(batch.join(""));
      await fh.datasync();
      logRecords += batch.length;
      durableSeq = upTo;
      while (waiters.length > 0 && waiters[0].seq <= durableSeq) {
        const w = waiters.shift()!;
        w.resolve();
      }
      if (logRecords > 100000 && logRecords > 2 * cams.size + 1000) {
        await compactAsync();
      }
    }
  } catch (err) {
    fatal(err);
  } finally {
    flushing = false;
  }
}

// ---------------------------------------------------------------- validation

function validName(s: unknown): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > 400) return false;
  let count = 0;
  for (const _ of s) {
    count++;
    if (count > 200) return false;
  }
  return count >= 1;
}

function validTtl(x: unknown): x is number {
  return typeof x === "number" && Number.isInteger(x) && x >= 1 && x <= MAX_TTL;
}

function validToken(x: unknown): x is number {
  return typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
}

// ---------------------------------------------------------------- leases

function current(c: string, now: number): Cam | null {
  const v = cams.get(c);
  if (!v || v.h === null || v.e <= now) return null;
  return v;
}

type Result = { status: number; body: unknown; changed: boolean };

function acquire(b: any): Result {
  if (!validName(b.camera) || !validName(b.holder) || !validTtl(b.ttl_ms)) {
    return { status: 400, body: { error: "bad request" }, changed: false };
  }
  const now = Date.now();
  const cur = current(b.camera, now);
  if (cur) return { status: 409, body: { holder: cur.h }, changed: false };
  const prev = cams.get(b.camera);
  const v: Cam = { n: (prev ? prev.n : 0) + 1, h: b.holder, e: now + b.ttl_ms };
  cams.set(b.camera, v);
  persist(b.camera, v);
  return { status: 200, body: { token: v.n }, changed: true };
}

function renew(b: any): Result {
  if (!validName(b.camera) || !validName(b.holder) || !validToken(b.token) || !validTtl(b.ttl_ms)) {
    return { status: 400, body: { error: "bad request" }, changed: false };
  }
  const now = Date.now();
  const cur = current(b.camera, now);
  if (!cur || cur.h !== b.holder || cur.n !== b.token) {
    return { status: 409, body: { error: "not the current lease" }, changed: false };
  }
  const v: Cam = { n: cur.n, h: cur.h, e: now + b.ttl_ms };
  cams.set(b.camera, v);
  persist(b.camera, v);
  return { status: 200, body: { token: v.n }, changed: true };
}

function release(b: any): Result {
  if (!validName(b.camera) || !validName(b.holder) || !validToken(b.token)) {
    return { status: 400, body: { error: "bad request" }, changed: false };
  }
  const now = Date.now();
  const cur = current(b.camera, now);
  if (!cur || cur.h !== b.holder || cur.n !== b.token) {
    return { status: 409, body: { error: "not the current lease" }, changed: false };
  }
  const v: Cam = { n: cur.n, h: null, e: 0 };
  cams.set(b.camera, v);
  persist(b.camera, v);
  return { status: 200, body: {}, changed: true };
}

function writeCheck(b: any): Result {
  if (!validName(b.camera) || !validToken(b.token)) {
    return { status: 400, body: { error: "bad request" }, changed: false };
  }
  const v = cams.get(b.camera);
  if (v && v.n === b.token) return { status: 200, body: {}, changed: false };
  return { status: 409, body: { error: "stale token" }, changed: false };
}

function lease(camera: string | null): Result {
  if (!validName(camera)) return { status: 400, body: { error: "bad request" }, changed: false };
  const cur = current(camera, Date.now());
  if (!cur) return { status: 404, body: { error: "not held" }, changed: false };
  return { status: 200, body: { holder: cur.h, token: cur.n }, changed: false };
}

// ---------------------------------------------------------------- http

function send(res: ServerResponse, status: number, obj: unknown, extra?: Record<string, string>): void {
  if (res.headersSent || res.destroyed) return;
  const body = JSON.stringify(obj);
  const headers: Record<string, string | number> = {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  };
  if (extra) for (const k of Object.keys(extra)) headers[k] = extra[k];
  res.writeHead(status, headers);
  res.end(body);
}

type BodyResult = { kind: "ok"; data: Buffer } | { kind: "big" } | { kind: "err" };

function readBody(req: IncomingMessage): Promise<BodyResult> {
  return new Promise<BodyResult>((resolve) => {
    const cl = req.headers["content-length"];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      resolve({ kind: "big" });
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on("data", (chunk: Buffer) => {
      if (done) return;
      size += chunk.length;
      if (size > MAX_BODY) {
        done = true;
        chunks.length = 0;
        resolve({ kind: "big" });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (done) return;
      done = true;
      resolve({ kind: "ok", data: Buffer.concat(chunks) });
    });
    req.on("error", () => {
      if (done) return;
      done = true;
      resolve({ kind: "err" });
    });
    req.on("close", () => {
      if (done) return;
      done = true;
      resolve({ kind: "err" });
    });
  });
}

function decodeQueryPart(s: string): string {
  const t = s.replace(/\+/g, " ");
  try {
    return decodeURIComponent(t);
  } catch {
    // malformed percent escape: decode what can be decoded, keep the rest
    return t.replace(/(%[0-9A-Fa-f]{2})+/g, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m;
      }
    });
  }
}

// Value of the first "camera" query parameter from the raw request target,
// or null when absent. Parsed by hand so that nothing (e.g. a raw '#') is
// dropped from the value.
function queryCamera(rawUrl: string): string | null {
  const q = rawUrl.indexOf("?");
  if (q < 0) return null;
  const qs = rawUrl.slice(q + 1);
  for (const part of qs.split("&")) {
    if (part === "") continue;
    const eq = part.indexOf("=");
    const key = decodeQueryPart(eq < 0 ? part : part.slice(0, eq));
    if (key !== "camera") continue;
    return decodeQueryPart(eq < 0 ? "" : part.slice(eq + 1));
  }
  return null;
}

const POST_ROUTES: Record<string, (b: any) => Result> = {
  "/acquire": acquire,
  "/renew": renew,
  "/release": release,
  "/write": writeCheck,
};

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let url: URL;
  try {
    url = new URL(req.url || "/", "http://localhost");
  } catch {
    send(res, 400, { error: "bad url" });
    return;
  }
  const p = url.pathname;
  const method = req.method || "";

  if (p === "/lease") {
    if (method !== "GET") {
      send(res, 405, { error: "method not allowed" }, { allow: "GET" });
      return;
    }
    let camera = queryCamera(req.url || "/");
    if (camera === null) {
      // Lenient fallback: a client that put the camera in a JSON body.
      const body = await readBody(req);
      if (body.kind === "big") {
        send(res, 413, { error: "body too large" }, { connection: "close" });
        req.resume();
        const t = setTimeout(() => req.socket.destroy(), 2000);
        t.unref();
        return;
      }
      if (body.kind === "err") {
        req.socket.destroy();
        return;
      }
      if (body.data.length > 0) {
        try {
          const b = JSON.parse(body.data.toString("utf8"));
          if (b && typeof b === "object" && typeof b.camera === "string") camera = b.camera;
        } catch {
          // stays null: 400
        }
      }
    }
    const r = lease(camera);
    if (r.status !== 400) await durable();
    send(res, r.status, r.body);
    return;
  }

  const fn = Object.prototype.hasOwnProperty.call(POST_ROUTES, p) ? POST_ROUTES[p] : undefined;
  if (!fn) {
    send(res, 404, { error: "not found" });
    return;
  }
  if (method !== "POST") {
    send(res, 405, { error: "method not allowed" }, { allow: "POST" });
    return;
  }

  const body = await readBody(req);
  if (body.kind === "big") {
    send(res, 413, { error: "body too large" }, { connection: "close" });
    req.resume();
    const t = setTimeout(() => req.socket.destroy(), 2000);
    t.unref();
    return;
  }
  if (body.kind === "err") {
    req.socket.destroy();
    return;
  }

  let parsed: any;
  try {
    parsed = JSON.parse(body.data.toString("utf8"));
  } catch {
    send(res, 400, { error: "invalid json" });
    return;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    send(res, 400, { error: "body must be an object" });
    return;
  }

  // Decision and in-memory update happen synchronously (single thread), so
  // simultaneous requests are strictly ordered. The answer waits until every
  // change made so far, including this one, is fsynced.
  const r = fn(parsed);
  if (r.status !== 400) await durable();
  send(res, r.status, r.body);
}

function main(): void {
  load();
  compactSync();
  logRecords = cams.size;
  fsp
    .open(LOG, "a")
    .then((h) => {
      fh = h;
      const server = http.createServer((req, res) => {
        handle(req, res).catch((err) => {
          console.error("request error:", err);
          try {
            send(res, 500, { error: "internal error" });
          } catch {
            // ignore
          }
        });
      });
      server.headersTimeout = 10000;
      server.requestTimeout = 15000;
      server.keepAliveTimeout = 5000;
      server.timeout = 30000;
      server.on("clientError", (_err, socket) => {
        try {
          if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
          else socket.destroy();
        } catch {
          // ignore
        }
      });
      server.listen(PORT, "127.0.0.1", () => {
        console.log(`lease service on 127.0.0.1:${PORT}, data in ${DATA_DIR}`);
      });
    })
    .catch(fatal);
}

main();

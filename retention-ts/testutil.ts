// Helpers for integration tests: start the app as a real process against
// throwaway dirs, talk HTTP to it, make segments.
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { statfsSync } from "node:fs";

const APP_TS = fileURLToPath(new URL("./app.ts", import.meta.url));

export type App = {
  base: string;
  proc: ChildProcess;
  video: string;
  stateDir: string;
  clockFile: string;
  root: string;
  setClock: (ms: number) => void;
};

export const dirs: string[] = [];

export async function startApp(existing?: string): Promise<App> {
  const root = existing ?? fs.mkdtempSync(path.join(os.tmpdir(), "ret-"));
  dirs.push(root);
  const video = path.join(root, "video");
  const stateDir = path.join(root, "state");
  const clockFile = path.join(root, "clock");
  fs.mkdirSync(video, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  if (!fs.existsSync(clockFile)) fs.writeFileSync(clockFile, String(Date.now()));
  const proc = spawn(process.execPath, [APP_TS], {
    env: { ...process.env, PORT: "0", VIDEO_DIR: video, STATE_DIR: stateDir, CLOCK_FILE: clockFile },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const port = await new Promise<number>((resolve, reject) => {
    let buf = "";
    const to = setTimeout(() => reject(new Error("app did not listen in time")), 8000);
    proc.stdout!.on("data", (d: Buffer) => {
      buf += d.toString();
      const m = /\{"listening":(\d+)\}/.exec(buf);
      if (m) {
        clearTimeout(to);
        resolve(Number(m[1]));
      }
    });
    proc.stderr!.on("data", (d: Buffer) => process.stderr.write(d));
    proc.once("exit", (c) => reject(new Error(`app exited early: ${String(c)}`)));
  });
  const setClock = (ms: number): void => fs.writeFileSync(clockFile, String(ms));
  return { base: `http://127.0.0.1:${port}`, proc, video, stateDir, clockFile, root, setClock };
}

export async function stopApp(app: App): Promise<void> {
  if (app.proc.exitCode === null && app.proc.signalCode === null) {
    app.proc.kill("SIGKILL");
    await new Promise((r) => app.proc.once("exit", r));
  }
}

export async function req(
  app: App,
  method: string,
  p: string,
  body?: unknown
): Promise<{ code: number; json: any }> {
  const r = await fetch(app.base + p, {
    method,
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  let json: any = null;
  try {
    json = await r.json();
  } catch {
    /* no json */
  }
  return { code: r.status, json };
}

export function segPath(video: string, cam: string, start: number, length: number): string {
  return path.join(video, cam, `${start}-${String(length)}.mp4`);
}

export function makeSeg(
  video: string,
  cam: string,
  start: number,
  length: number,
  size = 64
): string {
  const dir = path.join(video, cam);
  fs.mkdirSync(dir, { recursive: true });
  const f = segPath(video, cam, start, length);
  const fd = fs.openSync(f, "w");
  try {
    fs.writeFileSync(fd, Buffer.alloc(size, 7)); // real bytes, not sparse
    fs.fsyncSync(fd); // so free space really reflects them
  } finally {
    fs.closeSync(fd);
  }
  return f;
}

export async function waitUntil(fn: () => boolean, ms = 4000): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (fn()) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return fn();
}

export function exists(p: string): boolean {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

export function freeBytesOf(dir: string): number {
  const st = statfsSync(dir);
  return st.bavail * st.bsize;
}

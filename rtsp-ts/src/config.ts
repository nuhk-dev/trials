// Loads $CAMERAS (JSON list) and $SINK (host:port).
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import type { CameraConfig } from './camera.ts';
import type { SinkAddress } from './sink.ts';

const CAMERA_NAME_RE = /^[a-z0-9-]{1,40}$/;

export interface AppConfig {
  cameras: CameraConfig[];
  sink: SinkAddress | null;
}

export function parseSink(sink: string): SinkAddress {
  const idx = sink.lastIndexOf(':');
  if (idx < 0) throw new Error('bad SINK: ' + sink);
  const host = sink.slice(0, idx);
  const port = Number(sink.slice(idx + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error('bad SINK port: ' + sink);
  if (host.length === 0) throw new Error('bad SINK host: ' + sink);
  return { host, port };
}

// rtsp://host:port[/path]; the path may be empty, "/" or anything below.
export function isRtspUrl(url: unknown): url is string {
  if (typeof url !== 'string') return false;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  return u.protocol === 'rtsp:' && u.hostname.length > 0;
}

export function loadConfig(env: NodeJS.ProcessEnv): AppConfig {
  const cameras: CameraConfig[] = [];
  if (env.CAMERAS !== undefined && env.CAMERAS.length > 0) {
    const raw = JSON.parse(readFileSync(env.CAMERAS, 'utf8')) as unknown;
    if (!Array.isArray(raw)) throw new Error('CAMERAS file must contain a JSON list');
    const seen = new Set<string>();
    for (const item of raw) {
      const c = item as Partial<CameraConfig>;
      if (typeof c.camera !== 'string' || !CAMERA_NAME_RE.test(c.camera)) {
        throw new Error('bad camera name: ' + JSON.stringify(c.camera));
      }
      if (seen.has(c.camera)) throw new Error('duplicate camera: ' + c.camera);
      seen.add(c.camera);
      if (!isRtspUrl(c.url)) {
        throw new Error('bad camera url: ' + JSON.stringify(c.url));
      }
      cameras.push({
        camera: c.camera,
        url: c.url,
        username: typeof c.username === 'string' ? c.username : '',
        password: typeof c.password === 'string' ? c.password : '',
      });
    }
  }
  const sink = env.SINK !== undefined && env.SINK.length > 0 ? parseSink(env.SINK) : null;
  return { cameras, sink };
}

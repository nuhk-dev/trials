import fs from 'node:fs';

export interface CameraConfig {
  camera: string;
  url: string;
  username: string;
  password: string;
}

export function loadCameras(path: string): CameraConfig[] {
  const raw: unknown = JSON.parse(fs.readFileSync(path, 'utf8'));
  if (!Array.isArray(raw)) throw new Error('cameras file must be a JSON list');
  const seen = new Set<string>();
  return raw.map((e: unknown, i: number): CameraConfig => {
    if (typeof e !== 'object' || e === null) throw new Error(`entry ${i}: not an object`);
    const o = e as Record<string, unknown>;
    const camera = typeof o.camera === 'string' ? o.camera : '';
    const url = typeof o.url === 'string' ? o.url : '';
    if (!/^[a-z0-9-]{1,40}$/.test(camera)) throw new Error(`entry ${i}: invalid camera name`);
    if (seen.has(camera)) throw new Error(`duplicate camera ${camera}`);
    seen.add(camera);
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      throw new Error(`camera ${camera}: invalid url`);
    }
    if (u.protocol !== 'rtsp:') throw new Error(`camera ${camera}: url must be rtsp://`);
    return {
      camera,
      url: u.href,
      username: o.username == null ? '' : String(o.username),
      password: o.password == null ? '' : String(o.password),
    };
  });
}

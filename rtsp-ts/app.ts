// RTSP -> recorder service. Reads $CAMERAS (JSON list), pulls H.264 over RTSP
// from each camera on its own TCP connection and forwards every complete,
// unbroken frame to the recorder at $SINK. Runs until killed.

import http from 'node:http';
import { loadCameras, type CameraConfig } from './src/config.ts';
import { Camera } from './src/session.ts';
import { parseHostPort } from './src/util.ts';

function fatal(msg: string): never {
  console.error(`fatal: ${msg}`);
  process.exit(1);
}

const port = Number.parseInt(process.env.PORT ?? '8080', 10);
if (!Number.isInteger(port) || port <= 0 || port > 65535) fatal('PORT must be a TCP port');

// A missing or bad configuration must not stop the service from starting; it
// listens on $PORT and starts pulling cameras as soon as it can.
let cameras: CameraConfig[] = [];
let sink: { host: string; port: number } | null = null;
const camerasPath = process.env.CAMERAS;
const sinkCfg = parseHostPort(process.env.SINK ?? '');
if (!camerasPath) {
  console.warn('rtsp-ts: CAMERAS is not set, listening only');
} else if (!sinkCfg) {
  console.warn('rtsp-ts: SINK must be host:port, listening only');
} else {
  try {
    cameras = loadCameras(camerasPath);
    sink = sinkCfg;
  } catch (e) {
    console.error(`rtsp-ts: cannot load cameras: ${e instanceof Error ? e.message : String(e)}`);
  }
}

const health = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok\n');
});
health.on('error', (e) => fatal(`cannot listen on ${port}: ${String(e)}`));
health.listen(port);

const log = (line: string): void => console.log(line);
const cams: Camera[] = [];
if (sink) {
  for (const c of cameras) cams.push(new Camera(c, sink.host, sink.port, log));
}
for (const c of cams) c.start();
console.log(`rtsp-ts: ${cams.length} camera(s) started, listening on ${port}`);

let closing = false;
function shutdown(): void {
  if (closing) return;
  closing = true;
  for (const c of cams) c.stop();
  health.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

// The service must not die over one camera's surprise.
process.on('uncaughtException', (e) => console.error('uncaught:', e));
process.on('unhandledRejection', (e) => console.error('unhandled rejection:', e));

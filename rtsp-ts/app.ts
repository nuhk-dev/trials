// RTSP -> recorder service. Run as `node app.ts`.
// $CAMERAS: JSON file of cameras; $SINK: recorder host:port; $PORT: status HTTP port.
import http from 'node:http';
import { loadConfig } from './src/config.ts';
import { CameraWorker } from './src/camera.ts';

function log(msg: string): void {
  process.stdout.write(`[${new Date().toISOString()}] ${msg}\n`);
}

let cfg;
try {
  cfg = loadConfig(process.env);
} catch (e) {
  log(`config error: ${e instanceof Error ? e.message : e}`);
  cfg = { cameras: [], sink: null };
}

const port = Number(process.env.PORT ?? '8080');
const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ status: 'ok', cameras: cfg.cameras.map((c) => c.camera) }));
});
server.on('error', (e) => log(`status server: ${e}`));
server.listen(port, () => log(`listening on ${port}`));

if (cfg.sink === null) {
  log('SINK not set; no cameras will be pulled');
} else {
  for (const cam of cfg.cameras) {
    log(`starting camera ${cam.camera} -> ${cam.url}`);
    new CameraWorker(cam, cfg.sink).start();
  }
}

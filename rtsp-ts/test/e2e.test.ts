import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  getFreePort,
  interleave,
  rtpPacket,
  stapA,
  fuaParts,
  nalSingle,
  senderReport,
  makeSps,
  makePps,
  verifyDigest,
} from './helpers.ts';
import { startRecorder, decode, waitFor } from './recorder.ts';

const PT = 96;
const SSRC = 0xfeed_face;
const T0 = 180_000; // RTP timestamp carried by the sender report
const NTP_MSW = 3_908_988_800;
const NTP_LSW = 528_280_977; // -> Unix epoch 1700000000122 ms
const EXPECTED_EPOCH = 1_700_000_000_122;

const sps = makeSps({
  profile: 100,
  high: true,
  scalingLists: true,
  widthInMbs: 40,
  heightInMapUnits: 23, // 368
  crop: { bottom: 4 }, // -> 360
});
const pps = makePps();

interface CameraHandle {
  port: number;
  requests: string[];
  challenges: number;
  close(): Promise<void>;
}

function startCamera(opts: { realm: string; nonce: string; qop: boolean; user: string; pass: string }): Promise<CameraHandle> {
  const requests: string[] = [];
  const sockets: net.Socket[] = [];
  const timers: NodeJS.Timeout[] = [];
  let challenges = 0;
  const server = net.createServer((sock) => {
    sock.setNoDelay();
    sockets.push(sock);
    sock.on('error', () => {});
    let text = '';
    sock.on('data', (d) => {
      text += d.toString('latin1');
      let i: number;
      while ((i = text.indexOf('\r\n\r\n')) >= 0) {
        const head = text.slice(0, i);
        text = text.slice(i + 4);
        handle(head);
      }
    });
    const reply = (statusLine: string, hs: string[]): void => {
      sock.write(`RTSP/1.0 ${statusLine}\r\n${hs.map((h) => h + '\r\n').join('')}\r\n`);
    };
    const stream = (): void => {
      let seq = 0;
      const send = (payload: Buffer, ts: number, marker: boolean): void => {
        sock.write(interleave(2, rtpPacket({ pt: PT, seq: seq++, ts, ssrc: SSRC, marker, payload })));
      };
      const at = (ms: number, fn: () => void): void => {
        timers.push(setTimeout(fn, ms));
      };
      at(10, () => sock.write(interleave(3, senderReport(SSRC, NTP_MSW, NTP_LSW, T0))));
      at(60, () => send(stapA([sps, pps, nalSingle(5, 0xa1, 300)]), T0, true)); // K1
      at(100, () => send(nalSingle(1, 0x11, 200), T0 + 3600, true)); // P1
      // P2: a dropped packet before it -> the gap loses P2, and every later
      // frame until a keyframe that is not lost (P3 is lost, K2 is not).
      at(140, () => {
        seq += 1;
        send(nalSingle(1, 0x22, 200), T0 + 7200, true);
      });
      at(180, () => send(nalSingle(1, 0x33, 200), T0 + 10800, true)); // P3
      at(220, () => {
        const parts = fuaParts(nalSingle(5, 0xa2, 260), 90); // K2 via FU-A
        parts.forEach((p, i) => send(p, T0 + 14400, i === parts.length - 1));
      });
      at(270, () => send(nalSingle(1, 0x44, 200), T0 + 18000, true)); // P4
    };
    const handle = (head: string): void => {
      const lines = head.split('\r\n');
      const [method, uri] = lines[0].split(/\s+/);
      requests.push(`${method} ${uri}`);
      const headers = new Map<string, string>();
      for (const l of lines.slice(1)) {
        const ci = l.indexOf(':');
        if (ci > 0) headers.set(l.slice(0, ci).toLowerCase(), l.slice(ci + 1).trim());
      }
      const cseq = headers.get('cseq') ?? '0';
      const auth = headers.get('authorization');
      if (
        !auth ||
        !verifyDigest(auth, method, {
          realm: opts.realm,
          nonce: opts.nonce,
          qop: opts.qop,
          user: opts.user,
          pass: opts.pass,
        })
      ) {
        challenges++;
        const wa = opts.qop
          ? `Digest realm="${opts.realm}", nonce="${opts.nonce}", qop="auth"`
          : `Digest realm="${opts.realm}", nonce="${opts.nonce}"`;
        reply('401 Unauthorized', [`CSeq: ${cseq}`, `WWW-Authenticate: ${wa}`]);
        return;
      }
      const port = (server.address() as net.AddressInfo).port;
      switch (method) {
        case 'DESCRIBE': {
          const sdp = [
            'v=0',
            'o=- 0 0 IN IP4 127.0.0.1',
            's=camera',
            't=0 0',
            'a=control:agg',
            'm=video 0 RTP/AVP 96',
            'a=rtpmap:96 H264/90000',
            `a=fmtp:96 packetization-mode=1;sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`,
            'a=control:video',
          ].join('\r\n');
          const body = Buffer.from(sdp, 'utf8');
          reply('200 OK', [
            `CSeq: ${cseq}`,
            'Content-Type: application/sdp',
            `Content-Base: rtsp://127.0.0.1:${port}/stream/1/`,
            `Content-Length: ${body.length}`,
          ]);
          sock.write(body);
          break;
        }
        case 'SETUP':
          reply('200 OK', [
            `CSeq: ${cseq}`,
            'Session: 12345;timeout=60',
            'Transport: RTP/AVP/TCP;unicast;server_port=6256-6257;interleaved=2-3',
          ]);
          break;
        case 'PLAY':
          reply('200 OK', [
            `CSeq: ${cseq}`,
            'Session: 12345',
            'Range: npt=0.000-',
          ]);
          stream();
          break;
        case 'GET_PARAMETER':
          reply('200 OK', [`CSeq: ${cseq}`, 'Session: 12345']);
          break;
        default:
          reply('405 Method Not Allowed', [`CSeq: ${cseq}`]);
      }
    };
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      resolve({
        port,
        requests,
        get challenges(): number {
          return challenges;
        },
        close: () =>
          new Promise<void>((res) => {
            for (const t of timers) clearTimeout(t);
            for (const s of sockets) s.destroy();
            (server as net.Server & { closeAllConnections?: () => void }).closeAllConnections?.();
            server.close(() => res());
          }),
      });
    });
  });
}

test('end to end: camera -> app -> recorder', async (t) => {
  const rec = await startRecorder();
  const cam = await startCamera({ realm: 'realm', nonce: 'nonce', qop: true, user: 'user', pass: 'pass' });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rtsp-e2e-'));
  const cfg = path.join(dir, 'cameras.json');
  fs.writeFileSync(
    cfg,
    JSON.stringify([
      {
        camera: 'cam1',
        url: `rtsp://127.0.0.1:${cam.port}/stream/1`,
        username: 'user',
        password: 'pass',
      },
    ]),
  );
  const port = await getFreePort();
  const appPath = fileURLToPath(new URL('../app.ts', import.meta.url));
  const app = spawn(process.execPath, [appPath], {
    env: { ...process.env, CAMERAS: cfg, SINK: `127.0.0.1:${rec.port}`, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  app.stdout?.on('data', (d) => (logs += d.toString()));
  app.stderr?.on('data', (d) => (logs += d.toString()));
  t.after(() => {
    app.kill('SIGKILL');
    void cam.close();
    void rec.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  await waitFor(() => rec.conns.length >= 1, 15_000, 'recorder connection');
  await waitFor(
    () => rec.conns[0].msgs.filter((m) => m.type === 'F').length >= 4,
    15_000,
    'four frames',
  ).catch((e: Error) => {
    throw new Error(`${e.message}; app logs:\n${logs}`);
  });

  // the health endpoint answers on $PORT
  const res = await fetch(`http://127.0.0.1:${port}/`);
  assert.equal(res.status, 200);

  // the camera saw the whole handshake, with digest auth
  assert.ok(cam.challenges >= 1, 'a 401 challenge was answered');
  const url = (p: string): string => `rtsp://127.0.0.1:${cam.port}${p}`;
  assert.ok(cam.requests.includes(`DESCRIBE ${url('/stream/1')}`), `got ${cam.requests.join(', ')}`);
  assert.ok(cam.requests.includes(`SETUP ${url('/stream/1/video')}`));
  assert.ok(cam.requests.includes(`PLAY ${url('/stream/1/agg')}`));

  const msgs = rec.conns[0].msgs;
  assert.equal(msgs[0].type, 'H');
  const h = decode(msgs[0]);
  assert.deepEqual(h, { type: 'H', camera: 'cam1', epoch: EXPECTED_EPOCH, width: 640, height: 360 });
  assert.equal(msgs[1].type, 'C');
  const c = decode(msgs[1]);
  if (c.type !== 'C') throw new Error('expected a C message second');
  assert.deepEqual(c.sps, sps);
  assert.deepEqual(c.pps, pps);

  const frames = msgs.filter((m) => m.type === 'F').map(decode);
  assert.equal(frames.length, 4);
  assert.deepEqual(
    frames.map((f) => (f.type === 'F' ? f.pts : -1)),
    [0, 3600, 14400, 18000],
  );
  assert.deepEqual(
    frames.map((f) => (f.type === 'F' ? f.key : null)),
    [true, false, true, false],
  );
  if (frames[0].type === 'F') assert.ok(frames[0].nals.length >= 1);
});

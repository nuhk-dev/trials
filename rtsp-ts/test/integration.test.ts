import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { CameraSession, type CameraConfig } from '../src/camera.ts';
import { RtspStreamParser, type RtspMessage } from '../src/rtspFraming.ts';
import { buildSenderReport } from '../src/rtcp.ts';
import { mkRtp, stapA, interleaved } from './helpers/rtp.ts';
import { encodeSps, encodePps } from './helpers/bitwriter.ts';
import { md5Hex as md5 } from '../src/md5.ts';

function listen(server: net.Server): Promise<number> {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res((server.address() as { port: number }).port)));
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((res, rej) => {
    const t = setTimeout(() => rej(new Error('timed out: ' + what)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        res(v);
      },
      (e) => {
        clearTimeout(t);
        rej(e);
      },
    );
  });
}

function parseSinkMessages(buf: Buffer): { type: string; body: Buffer }[] {
  const out: { type: string; body: Buffer }[] = [];
  let off = 0;
  while (off + 5 <= buf.length) {
    const len = buf.readUInt32BE(off + 1);
    if (off + 5 + len > buf.length) break;
    out.push({ type: String.fromCharCode(buf[off]), body: buf.subarray(off + 5, off + 5 + len) });
    off += 5 + len;
  }
  return out;
}

test('end to end: auth, setup, play, frames, keepalive, camera request', async (t) => {
  const sps = encodeSps({
    profileIdc: 66,
    levelIdc: 30,
    spsId: 0,
    log2MaxFrameNumMinus4: 0,
    ppsId: 0,
    frameMbsOnly: true,
    picWidthInMbs: 7,
    picHeightInMapUnits: 1,
    crop: [1, 1, 1, 1],
  });
  const pps = encodePps(0);
  const IDR = Buffer.from([0x65, 0xde, 0xad]);
  const PF = Buffer.from([0x41, 0xbe, 0xef]);

  // server-side assertion failures, collected (never thrown inside a socket
  // callback, which would kill the process)
  const serverErrors: string[] = [];
  const check = (cond: unknown, msg: string): void => {
    if (!cond) serverErrors.push(msg);
  };

  // ---- recorder sink ----
  const sinkChunks: Buffer[] = [];
  let sinkResolve: () => void = () => {};
  const sinkGot = new Promise<void>((res) => {
    sinkResolve = res;
  });
  const sinkServer = net.createServer((s) => {
    s.on('data', (d) => {
      sinkChunks.push(d);
      if (parseSinkMessages(Buffer.concat(sinkChunks)).length >= 4) sinkResolve();
    });
  });
  const sinkPort = await listen(sinkServer);

  // ---- fake camera ----
  const requests: RtspMessage[] = [];
  let got501: number | null = null;
  let keepaliveUri = '';
  let keepaliveSession = '';
  let keepaliveResolve: () => void = () => {};
  const keepaliveGot = new Promise<void>((res) => {
    keepaliveResolve = res;
  });
  let camPort = 0;
  const camServer = net.createServer((s) => {
    let describeCount = 0;
    const parser = new RtspStreamParser(
      (m) => {
        requests.push(m);
        const cseq = m.cseq ?? 0;
        if (m.kind === 'request' && m.method === 'DESCRIBE') {
          describeCount++;
          if (describeCount === 1) {
            s.write(
              `RTSP/1.0 401 Unauthorized\r\nCSeq: ${cseq}\r\nWWW-Authenticate: Digest realm="cam", qop="auth", nonce="n1"\r\n\r\n`,
            );
            return;
          }
          const auth = m.headers.get('authorization') ?? '';
          const cnonce = /cnonce="([^"]+)"/.exec(auth)?.[1] ?? '';
          const response = /response=([0-9a-f]+)/.exec(auth)?.[1] ?? '';
          const uriInAuth = /uri="([^"]+)"/.exec(auth)?.[1] ?? m.uri;
          const ha1 = md5('u:cam:p');
          const ha2 = md5(`DESCRIBE:${uriInAuth}`);
          check(auth.startsWith('Digest '), 'second DESCRIBE has Digest authorization');
          check(response === md5(`${ha1}:n1:00000001:${cnonce}:auth:${ha2}`), 'digest response valid');
          const sdp = [
            'v=0',
            'o=- 1 1 IN IP4 127.0.0.1',
            's=c',
            't=0 0',
            'a=control:agg',
            'm=video 0 RTP/AVP 96',
            'a=rtpmap:96 H264/90000',
            `a=fmtp:96 packet-mode=1;sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`,
            'a=control:trackID=1',
          ].join('\r\n') + '\r\n';
          s.write(
            `RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Base: rtsp://127.0.0.1:${camPort}/\r\nContent-Type: application/sdp\r\nContent-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`,
          );
        } else if (m.kind === 'request' && m.method === 'SETUP') {
          check(m.uri === `rtsp://127.0.0.1:${camPort}/trackID=1`, `SETUP uri: ${m.uri}`);
          check(m.headers.get('transport') === 'RTP/AVP/TCP;unicast;interleaved=0-1', `SETUP transport: ${m.headers.get('transport')}`);
          check((m.headers.get('authorization') ?? '').startsWith('Digest '), 'SETUP carries Authorization');
          s.write(
            `RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77;timeout=6\r\nTransport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n\r\n`,
          );
        } else if (m.kind === 'request' && m.method === 'PLAY') {
          check(m.uri === `rtsp://127.0.0.1:${camPort}/agg`, `PLAY uri: ${m.uri}`);
          check(m.headers.get('session') === '77', `PLAY session: ${m.headers.get('session')}`);
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77\r\n\r\n`);
          // sender report, then a keyframe and a P frame
          const sr = buildSenderReport(0x1234, 2208988800 + 1700000000, 0, 90000);
          s.write(interleaved(3, sr));
          s.write(interleaved(2, mkRtp(0, 90000, true, stapA([sps, pps, IDR]))));
          s.write(interleaved(2, mkRtp(1, 93600, true, PF)));
          // a request from the camera
          s.write('OPTIONS rtsp://127.0.0.1/x RTSP/1.0\r\nCSeq: 42\r\n\r\n');
        } else if (m.kind === 'request' && m.method === 'GET_PARAMETER') {
          keepaliveUri = m.uri;
          keepaliveSession = m.headers.get('session') ?? '';
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77\r\n\r\n`);
          keepaliveResolve();
        } else if (m.kind === 'response' && m.status === 501) {
          got501 = m.cseq;
        }
      },
      () => {},
      () => {},
    );
    s.on('data', (d) => parser.feed(d));
  });
  camPort = await listen(camServer);

  const cfg: CameraConfig = {
    camera: 'cam-1',
    url: `rtsp://127.0.0.1:${camPort}/stream`,
    username: 'u',
    password: 'p',
  };
  const session = new CameraSession(cfg, { host: '127.0.0.1', port: sinkPort });
  const done = session.run();

  t.after(() => {
    camServer.close();
    sinkServer.close();
  });

  try {
    await withTimeout(sinkGot, 8000, 'sink messages');
    await withTimeout(keepaliveGot, 8000, 'keepalive');
    for (let i = 0; got501 === null && i < 40; i++) await new Promise((res) => setTimeout(res, 100));

    const msgs = parseSinkMessages(Buffer.concat(sinkChunks));
    assert.deepEqual(msgs.map((m) => m.type), ['H', 'C', 'F', 'F']);

    const h = JSON.parse(msgs[0]?.body.toString() ?? '{}');
    assert.deepEqual(h, { camera: 'cam-1', epoch: 1700000000000, width: 124, height: 28 });

    const c = msgs[1]?.body as Buffer;
    assert.equal(c.readUInt16BE(0), sps.length);
    assert.deepEqual(c.subarray(2, 2 + sps.length), sps);
    assert.equal(c.readUInt16BE(2 + sps.length), pps.length);
    assert.deepEqual(c.subarray(4 + sps.length), pps);

    const f1 = msgs[2]?.body as Buffer;
    assert.equal(f1[0], 1, 'keyframe flag');
    assert.equal(f1.readBigUInt64BE(1), 0n);
    assert.equal(f1.readUInt32BE(9), IDR.length);
    assert.deepEqual(f1.subarray(13), IDR);

    const f2 = msgs[3]?.body as Buffer;
    assert.equal(f2[0], 0);
    assert.equal(f2.readBigUInt64BE(1), 3600n);
    assert.deepEqual(f2.subarray(13), PF);

    assert.equal(keepaliveUri, `rtsp://127.0.0.1:${camPort}/agg`);
    assert.equal(keepaliveSession, '77');
    assert.equal(got501, 42, 'camera request answered with 501 and its CSeq');

    const cseqs = requests.filter((r) => r.kind === 'request').map((r) => r.cseq);
    for (let i = 1; i < cseqs.length; i++) {
      assert.ok((cseqs[i] as number) > (cseqs[i - 1] as number), 'CSeq strictly increases');
    }
    assert.equal(requests.filter((r) => r.kind === 'request' && r.method === 'DESCRIBE').length, 2);

    // Connection close ends the session; it passed frames.
    const passed = await withTimeout(done, 5000, 'session end');
    assert.equal(passed, true, `session endReason: ${session.endReason}`);
    assert.deepEqual(serverErrors, []);
  } finally {
    camServer.close();
    sinkServer.close();
  }
});

test('no RTP for 5 seconds ends the session; sink gets no frames', async (t) => {
  const sinkServer = net.createServer();
  const sinkPort = await listen(sinkServer);
  let camPort = 0;
  const camServer = net.createServer((s) => {
    const parser = new RtspStreamParser(
      (m) => {
        const cseq = m.cseq ?? 0;
        if (m.kind !== 'request') return;
        if (m.method === 'DESCRIBE') {
          const sdp = [
            'v=0',
            'o=- 1 1 IN IP4 127.0.0.1',
            't=0 0',
            'm=video 0 RTP/AVP 96',
            'a=rtpmap:96 H264/90000',
            'a=control:trackID=1',
          ].join('\r\n') + '\r\n';
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`);
        } else if (m.method === 'SETUP') {
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 5\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n`);
        } else if (m.method === 'PLAY') {
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 5\r\n\r\n`);
          // one RTP packet, then silence
          s.write(interleaved(0, mkRtp(0, 90000, true, Buffer.from([0x65, 1]))));
        }
      },
      () => {},
      () => {},
    );
    s.on('data', (d) => parser.feed(d));
  });
  camPort = await listen(camServer);
  t.after(() => {
    camServer.close();
    sinkServer.close();
  });
  const session = new CameraSession(
    { camera: 'c1', url: `rtsp://127.0.0.1:${camPort}/v`, username: '', password: '' },
    { host: '127.0.0.1', port: sinkPort },
  );
  const t0 = Date.now();
  const passed = await withTimeout(session.run(), 12000, 'idle session end');
  const dt = Date.now() - t0;
  assert.equal(passed, false);
  assert.ok(dt >= 4500 && dt < 12000, `ended on the 5 s RTP idle rule, took ${dt}ms endReason=${session.endReason}`);
});

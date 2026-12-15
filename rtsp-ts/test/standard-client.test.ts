// Checks the requests exactly as a standard RTSP client sends them on the wire:
// exact request lines, "Name: value" header syntax, CRLF framing, CSeq counting,
// resolved URIs, Session on PLAY/keepalives, and a Digest Authorization whose
// uri equals the request URI (verified with the RFC 2617 formula).
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { CameraSession, type CameraConfig } from '../src/camera.ts';
import { md5Hex as md5 } from '../src/md5.ts';
import { buildSenderReport } from '../src/rtcp.ts';
import { mkRtp, stapA, interleaved } from './helpers/rtp.ts';
import { encodeSps, encodePps } from './helpers/bitwriter.ts';

function listen(server: net.Server): Promise<number> {
  return new Promise((res) =>
    server.listen(0, '127.0.0.1', () => res((server.address() as { port: number }).port)),
  );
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

interface RawRequest {
  line: string;
  headers: [string, string][];
}

// Split raw bytes into RTSP requests the way a strict server would.
function parseRawRequests(buf: Buffer): RawRequest[] {
  const out: RawRequest[] = [];
  const text = buf.toString('latin1');
  let off = 0;
  while (off < text.length) {
    const end = text.indexOf('\r\n\r\n', off);
    if (end < 0) break;
    const block = text.slice(off, end);
    off = end + 4;
    const lines = block.split('\r\n');
    const headers: [string, string][] = [];
    for (let i = 1; i < lines.length; i++) {
      const idx = lines[i].indexOf(':');
      headers.push([lines[i].slice(0, idx), lines[i].slice(idx + 1)]);
    }
    out.push({ line: lines[0], headers });
  }
  return out;
}

test('requests are byte-exact and digest uri equals the request uri', async (t) => {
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

  const raw: Buffer[] = [];
  let keepaliveResolve: () => void = () => {};
  const keepaliveGot: Promise<void> = new Promise((res) => {
    keepaliveResolve = res;
  });

  let camPort = 0;
  const serverErrors: string[] = [];
  const camServer = net.createServer((s) => {
    let buf = Buffer.alloc(0);
    s.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const reqs = parseRawRequests(buf);
      if (reqs.length === 0) return;
      buf = Buffer.alloc(0);
      for (const r of reqs) {
        raw.push(Buffer.from(`${r.line}\r\n${r.headers.map(([k, v]) => `${k}:${v}`).join('\r\n')}\r\n\r\n`));
        const hdr = (name: string) => r.headers.find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1] ?? '';
        const param = (name: string) => {
          // (?<![a-z]) so that nonce= is not matched inside cnonce=
          const m = new RegExp(`(?<![a-z])${name}="([^"]*)"|(?<![a-z])${name}=([0-9a-f]+)`).exec(hdr('Authorization'));
          return m ? (m[1] ?? m[2] ?? '') : '';
        };
        const cseq = hdr('CSeq').trim();
        const [method, uri] = r.line.split(' ');
        if (method === 'DESCRIBE') {
          const auth = hdr('Authorization').trim();
          if (!auth.startsWith('Digest ')) {
            s.write(
              `RTSP/1.0 401 Unauthorized\r\nCSeq: ${cseq}\r\nWWW-Authenticate: Digest realm="nuhk", qop="auth", nonce="nn1"\r\n\r\n`,
            );
            continue;
          }
          const nonce = param('nonce');
          const authUri = param('uri');
          const response = param('response');
          const nc = param('nc');
          const cnonce = param('cnonce');
          const ha1 = md5('nuhk:nuhk:s3cret:pass');
          const ha2 = md5(`DESCRIBE:${uri}`);
          if (authUri !== uri) serverErrors.push(`auth uri ${JSON.stringify(authUri)} != request uri ${uri}`);
          if (response !== md5(`${ha1}:${nonce}:${nc}:${cnonce}:auth:${ha2}`)) {
            serverErrors.push('digest response wrong');
          }
          const sdp = [
            'v=0',
            'o=- 1 1 IN IP4 127.0.0.1',
            't=0 0',
            'a=control:agg',
            'm=video 0 RTP/AVP 96',
            'a=rtpmap:96 H264/90000',
            `a=fmtp:96 sprop-parameter-sets=${sps.toString('base64')},${pps.toString('base64')}`,
            'a=control:trackID=1',
          ].join('\r\n') + '\r\n';
          s.write(
            `RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nContent-Type: application/sdp\r\nContent-Length: ${Buffer.byteLength(sdp)}\r\n\r\n${sdp}`,
          );
        } else if (method === 'SETUP') {
          if (!hdr('Authorization').trim().startsWith('Digest ')) serverErrors.push('SETUP carries Authorization');
          const authUri = param('uri');
          if (authUri !== uri) serverErrors.push(`SETUP auth uri ${JSON.stringify(authUri)} != ${uri}`);
          if (hdr('Transport') !== ' RTP/AVP/TCP;unicast;interleaved=0-1') {
            serverErrors.push(`SETUP transport: ${JSON.stringify(hdr('Transport'))}`);
          }
          s.write(
            `RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77;timeout=3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n`,
          );
        } else if (method === 'PLAY') {
          if (hdr('Session').trim() !== '77') serverErrors.push(`PLAY session: ${JSON.stringify(hdr('Session'))}`);
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77\r\n\r\n`);
          s.write(interleaved(1, buildSenderReport(0x1234, 2208988800 + 1700000000, 0, 90000)));
          s.write(interleaved(0, mkRtp(0, 90000, true, stapA([sps, pps, IDR]))));
        } else if (method === 'GET_PARAMETER') {
          if (hdr('Session').trim() !== '77') serverErrors.push(`keepalive session: ${JSON.stringify(hdr('Session'))}`);
          const authUri = param('uri');
          if (authUri !== uri) serverErrors.push(`keepalive auth uri ${JSON.stringify(authUri)} != ${uri}`);
          s.write(`RTSP/1.0 200 OK\r\nCSeq: ${cseq}\r\nSession: 77\r\n\r\n`);
          keepaliveResolve();
        }
      }
    });
  });
  camPort = await listen(camServer);

  const cfg: CameraConfig = {
    camera: 'front',
    url: `rtsp://127.0.0.1:${camPort}/`,
    username: 'nuhk',
    password: 's3cret:pass',
  };
  const session = new CameraSession(cfg, { host: '127.0.0.1', port: 1 });
  t.after(() => {
    camServer.close();
    session.stop();
  });

  await withTimeout(keepaliveGot, 6000, 'keepalive');
  await new Promise((res) => setTimeout(res, 200));

  const reqs = parseRawRequests(Buffer.concat(raw));
  const describes = reqs.filter((r) => r.line.startsWith('DESCRIBE'));
  assert.ok(describes.length >= 2);
  // Exact start lines (the camera URL ends in "/"): DESCRIBE to exactly the
  // camera URL, SETUP to the resolved control, PLAY/GET_PARAMETER to aggregate.
  assert.equal(describes[0]?.line, `DESCRIBE rtsp://127.0.0.1:${camPort}/ RTSP/1.0`);
  const setup = reqs.find((r) => r.line.startsWith('SETUP'));
  assert.equal(setup?.line, `SETUP rtsp://127.0.0.1:${camPort}/trackID=1 RTSP/1.0`);
  const play = reqs.find((r) => r.line.startsWith('PLAY'));
  assert.equal(play?.line, `PLAY rtsp://127.0.0.1:${camPort}/agg RTSP/1.0`);

  // CSeq starts at 1 and strictly increases on the connection.
  const cseqs = reqs.map((r) => Number(r.headers.find(([k]) => k === 'CSeq')?.[1]));
  assert.equal(cseqs[0], 1);
  for (let i = 1; i < cseqs.length; i++) assert.ok((cseqs[i] as number) > (cseqs[i - 1] as number));

  // Header syntax as a standard client sends it: "Name: value", no leading space.
  for (const r of reqs) {
    for (const [k, v] of r.headers) {
      assert.ok(/^[A-Za-z][A-Za-z0-9-]*$/.test(k), `header name: ${JSON.stringify(k)}`);
      assert.ok(v.startsWith(' ') && !v.startsWith('  '), `header value spacing: ${JSON.stringify(v)}`);
    }
    assert.ok(r.headers.some(([k]) => k === 'CSeq'));
    assert.ok(r.headers.some(([k]) => k === 'User-Agent'));
  }

  assert.deepEqual(serverErrors, []);
});

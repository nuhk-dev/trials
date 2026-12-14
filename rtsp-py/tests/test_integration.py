"""End-to-end: fake RTSP camera (Digest auth, keepalive, server request)
and fake recorder, driven by CameraSession.run()."""

import asyncio
import base64
import hashlib
import json
import re

from app import Camera, CameraSession
from helpers import (
    build_pps,
    build_sps,
    nalu,
    parse_c,
    parse_f,
    parse_sink_messages,
    rtp_packet,
    rtcp_sr,
    stap_a,
)

NTP64 = (1700000000 + 2208988800) << 32 | 0x20000000
EPOCH_MS = 1700000000125
TS0 = 1000


class St:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        self.digest_ok = False
        self.auth_established = False
        self.saw_auth_on_all_after_describe = True
        self.keepalives = 0
        self.answered_code = 0
        self.answered_cseq = -1


def _auth_fields(header: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, quoted, bare in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', header[len("Digest ") :]):
        out[key] = quoted if quoted else bare
    return out


def check_digest(header: str, method: str, uri: str) -> bool:
    if not header.startswith("Digest "):
        return False
    f = _auth_fields(header)
    md5 = lambda s: hashlib.md5(s.encode()).hexdigest()  # noqa: E731
    ha1 = md5("user:testrealm:pass")
    ha2 = md5(f"{method}:{uri}")
    expected = md5(f"{ha1}:{f['nonce']}:{f['nc']}:{f['cnonce']}:auth:{ha2}")
    return f["response"] == expected and f["nonce"] == "n1"


async def camera_handler(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    st: St,
    sdp_text: str,
    content_base: str,
    sps: bytes,
    pps: bytes,
) -> None:
    while True:
        line = await reader.readline()
        if not line:
            break
        parts = line.decode().split()
        if len(parts) < 2:
            continue
        headers: dict[str, str] = {}
        while True:
            h = await reader.readline()
            if not h or h in (b"\r\n", b"\n"):
                break
            k, _, v = h.decode().partition(":")
            headers[k.strip().lower()] = v.strip()
        method, uri = parts[0], parts[1]
        cseq = headers.get("cseq", "0")
        if method == "RTSP/1.0":  # the client answering our server request
            st.answered_code = int(parts[1])
            st.answered_cseq = int(cseq)
            if st.keepalives >= 1:
                writer.close()
                break
            continue
        st.requests.append((method, uri))
        if st.auth_established and "authorization" not in headers:
            st.saw_auth_on_all_after_describe = False
        if method == "DESCRIBE":
            auth = headers.get("authorization")
            if auth is None:
                writer.write(
                    f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n"
                    'WWW-Authenticate: Digest realm="testrealm", nonce="n1", qop="auth"\r\n\r\n'.encode()
                )
            else:
                st.digest_ok = check_digest(auth, method, uri)
                st.auth_established = True
                body = sdp_text.encode()
                writer.write(
                    f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n"
                    f"Content-Base: {content_base}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
        elif method == "SETUP":
            writer.write(
                f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n"
                "Session: 4242;timeout=3\r\n"
                "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n".encode()
            )
        elif method == "PLAY":
            writer.write(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 4242\r\n\r\n".encode())

            def il(ch: int, data: bytes) -> bytes:
                return b"$" + bytes([ch]) + len(data).to_bytes(2, "big") + data

            writer.write(il(1, rtcp_sr(0x1234, NTP64, TS0)))
            writer.write(il(0, rtp_packet(stap_a([sps, pps, nalu(5)]), seq=0, timestamp=TS0, marker=True)))
            writer.write(il(0, rtp_packet(nalu(1), seq=1, timestamp=TS0 + 900, marker=True)))
            writer.write(il(0, rtp_packet(nalu(1), seq=3, timestamp=TS0 + 1800, marker=True)))  # gap
            writer.write(il(0, rtp_packet(nalu(1), seq=4, timestamp=TS0 + 2700, marker=True)))  # chain-lost
            writer.write(il(0, rtp_packet(stap_a([nalu(5)]), seq=5, timestamp=TS0 + 3600, marker=True)))
            # a request from the camera, answered by the client
            writer.write(b"GETPT rtsp://127.0.0.1/live RTSP/1.0\r\nCSeq: 7\r\n\r\n")
        elif method == "GET_PARAMETER":
            st.keepalives += 1
            writer.write(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 4242\r\n\r\n".encode())
            writer.close()
            break
        await writer.drain()


async def _run() -> tuple[bool, St, bytes]:
    sps, pps = build_sps(2, 2), build_pps()
    st = St()
    sink_captured = bytearray()

    async def sink_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            sink_captured.extend(data)
        writer.close()

    sink_srv = await asyncio.start_server(sink_handler, "127.0.0.1", 0)
    sink_port = sink_srv.sockets[0].getsockname()[1]

    cam_srv, cam_port = None, 0
    sdp_template = (
        "v=0\r\n"
        "o=- 0 0 IN IP4 127.0.0.1\r\n"
        "s=Cam\r\n"
        "t=0 0\r\n"
        "a=control:agg\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=fmtp:96 sprop-parameter-sets={sps},{pps}\r\n"
        "a=control:trackID=1\r\n"
    )

    def make_sdp(port: int) -> str:
        return sdp_template.format(
            sps=base64.b64encode(sps).decode(), pps=base64.b64encode(pps).decode()
        )

    async def cam_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await camera_handler(
            reader,
            writer,
            st,
            make_sdp(cam_port),
            f"rtsp://127.0.0.1:{cam_port}/base/",
            sps,
            pps,
        )

    cam_srv = await asyncio.start_server(cam_handler, "127.0.0.1", 0)
    cam_port = cam_srv.sockets[0].getsockname()[1]

    cam = Camera(
        name="cam-int",
        url=f"rtsp://127.0.0.1:{cam_port}/live",
        host="127.0.0.1",
        port=cam_port,
        username="user",
        password="pass",
    )
    session = CameraSession(cam, ("127.0.0.1", sink_port))
    ok = await asyncio.wait_for(session.run(), 8)
    await asyncio.sleep(0.2)
    sink_srv.close()
    cam_srv.close()
    return ok, st, bytes(sink_captured)


def test_full_session() -> None:
    ok, st, sink_bytes = asyncio.run(_run())
    assert ok

    methods = [m for m, _ in st.requests]
    assert methods == ["DESCRIBE", "DESCRIBE", "SETUP", "PLAY", "GET_PARAMETER"]
    setup_uri = dict(st.requests)["SETUP"]
    assert setup_uri.endswith("/base/trackID=1")
    play_uri = dict(st.requests)["PLAY"]
    assert play_uri.endswith("/base/agg")
    assert st.keepalives == 1
    assert dict(st.requests)["GET_PARAMETER"].endswith("/base/agg")
    assert st.answered_code == 501 and st.answered_cseq == 7
    assert st.digest_ok
    assert st.saw_auth_on_all_after_describe

    msgs = parse_sink_messages(sink_bytes)
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"F", b"F"]
    head = json.loads(msgs[0][1])
    assert head == {"camera": "cam-int", "epoch": EPOCH_MS, "width": 32, "height": 32}
    sps, pps = build_sps(2, 2), build_pps()
    assert parse_c(msgs[1][1]) == (sps, pps)
    f1 = parse_f(msgs[2][1])
    assert f1[0] & 1 == 1 and f1[1] == 0 and f1[2] == [nalu(5)]
    f2 = parse_f(msgs[3][1])
    assert f2[0] & 1 == 0 and f2[1] == 900
    f3 = parse_f(msgs[4][1])
    assert f3[0] & 1 == 1 and f3[1] == 3600

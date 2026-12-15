"""Throughput: 8 cameras at 25 fps and ~4 Mbit/s each.

Every camera must get its PLAY promptly (the event loop must not be starved
by 1-byte reads on the busy connections) and frames must keep flowing to the
recorder from every camera.
"""

import asyncio
import base64
import json
import time

from app import Camera, CameraSession, Interleaved, RtspConn
from helpers import build_pps, build_sps, nalu, rtcp_sr, rtp_packet, stap_a

NTP64 = (1700000000 + 2208988800) << 32 | 0x20000000
SPS, PPS = build_sps(40, 30), build_pps()  # 640x480
CAMERAS = 8
FRAMES = 70  # ~2.8 s at 25 fps
FRAME_BYTES = 20000  # 20 KB * 25 fps = 4 Mbit/s
PACKETS_PER_FRAME = 16


def _il(ch: int, data: bytes) -> bytes:
    return b"$" + bytes([ch]) + len(data).to_bytes(2, "big") + data


async def camera_handler(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, st: dict
) -> None:
    loop = asyncio.get_running_loop()
    st["t_accept"] = loop.time()
    sdp = (
        "v=0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        f"a=fmtp:96 sprop-parameter-sets={base64.b64encode(SPS).decode()},{base64.b64encode(PPS).decode()}\r\n"
        "a=control:trackID=1\r\n"
    )
    while True:
        line = await reader.readline()
        if not line:
            break
        parts = line.decode().split()
        if len(parts) < 2:
            continue
        while True:
            h = await reader.readline()
            if not h or h in (b"\r\n", b"\n"):
                break
        method = parts[0]
        if method == "DESCRIBE":
            body = sdp.encode()
            writer.write(
                b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
        elif method == "SETUP":
            writer.write(
                b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: 7;timeout=60\r\n"
                b"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
            )
        elif method == "PLAY":
            st["t_play"] = loop.time() - st["t_accept"]
            writer.write(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 7\r\n\r\n")
            await writer.drain()
            writer.write(_il(1, rtcp_sr(0xABCD, NTP64, 90000)))
            seq = 0
            for n in range(FRAMES):
                ts = 90000 + n * 3600
                chunks = FRAME_BYTES // PACKETS_PER_FRAME
                if n == 0:
                    writer.write(
                        _il(0, rtp_packet(stap_a([SPS, PPS, nalu(5, b"\x11" * 16)]),
                                          seq=seq, timestamp=ts, ssrc=0xABCD, pt=96, marker=False))
                    )
                    seq += 1
                for i in range(PACKETS_PER_FRAME):
                    nal = nalu(5 if n == 0 else 1, bytes([0x21]) * chunks)
                    writer.write(
                        _il(0, rtp_packet(nal, seq=seq, timestamp=ts, ssrc=0xABCD, pt=96,
                                          marker=i == PACKETS_PER_FRAME - 1))
                    )
                    seq += 1
                await writer.drain()
                await asyncio.sleep(0.04)
            return
        await writer.drain()


async def _run() -> tuple[list[float], list[int]]:
    frames_by_camera: dict[str, int] = {}

    async def sink_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cam: str | None = None
        buf = b""
        while True:
            data = await reader.read(65536)
            if not data:
                break
            buf += data
            while len(buf) >= 5:
                typ, ln = buf[0], int.from_bytes(buf[1:5], "big")
                if len(buf) < 5 + ln:
                    break
                body, buf = buf[5 : 5 + ln], buf[5 + ln :]
                if typ == 72:  # 'H'
                    cam = json.loads(body)["camera"]
                    frames_by_camera.setdefault(cam, 0)
                elif typ == 70:  # 'F'
                    frames_by_camera[cam] = frames_by_camera.get(cam, 0) + 1

    sink_srv = await asyncio.start_server(sink_handler, "127.0.0.1", 0)
    sink_port = sink_srv.sockets[0].getsockname()[1]

    stats: list[dict] = []
    tasks = []
    cam_servers = []
    for i in range(CAMERAS):
        st: dict = {}
        stats.append(st)
        cam_srv = await asyncio.start_server(
            lambda r, w, st=st: camera_handler(r, w, st), "127.0.0.1", 0
        )
        cam_servers.append(cam_srv)
        cam_port = cam_srv.sockets[0].getsockname()[1]
        cam = Camera(
            name=f"cam{i}",
            url=f"rtsp://127.0.0.1:{cam_port}/live",
            host="127.0.0.1",
            port=cam_port,
            username="",
            password="",
        )
        session = CameraSession(cam, ("127.0.0.1", sink_port))
        tasks.append(asyncio.create_task(session.run()))

    await asyncio.sleep(3.4)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    for srv in cam_servers:
        srv.close()
    sink_srv.close()

    delays = [st.get("t_play", 99.0) for st in stats]
    frames = [frames_by_camera.get(f"cam{i}", 0) for i in range(CAMERAS)]
    return delays, frames


def test_eight_cameras_4mbit_no_starvation() -> None:
    delays, frames = asyncio.run(_run())
    # 70 frames are streamed in ~2.8 s; delivery must keep up with production
    # (not crawl behind it), and no handshake may lag behind the load.
    for i in range(CAMERAS):
        assert delays[i] < 2.0, f"cam{i} PLAY delayed {delays[i]:.2f}s (loop starved?)"
        assert frames[i] >= 55, f"cam{i} delivered only {frames[i]}/{FRAMES} frames"


def test_framing_loop_throughput_headroom() -> None:
    # The interleaved framing must sustain well above 8 x 4 Mbit/s on one
    # asyncio loop: slice whole units out of bulk reads, never read(1) byte
    # by byte (that caps a connection around a few Mbit/s and starves the
    # other cameras' handshakes).
    async def main() -> tuple[float, int]:
        n_packets = 2000
        pkt = rtp_packet(nalu(1, b"\x21" * 1244), seq=0, timestamp=1, ssrc=1, pt=96, marker=True)
        blob = b"".join(b"\x24\x00" + len(pkt).to_bytes(2, "big") + pkt for _ in range(n_packets))

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(blob)
            await writer.drain()
            await asyncio.sleep(5)

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        conn = RtspConn(reader, writer)
        t0 = time.monotonic()
        count = 0
        while count < n_packets:
            ev = await conn.events.get()
            if isinstance(ev, Interleaved):
                count += 1
            else:
                conn.close()
                srv.close()
                raise AssertionError(f"stream closed early: {ev.reason}")
        dt = time.monotonic() - t0
        conn.close()
        srv.close()
        return dt, len(blob)

    dt, size = asyncio.run(main())
    assert dt < 0.2, f"framing loop only {size / dt / 1e6:.1f} MB/s (expected >50 MB/s)"

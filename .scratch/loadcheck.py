"""Standalone load check: 8 cameras x ~4 Mbit/s.

Usage: python -I loadcheck.py <dir-with-app.py> <dir-with-helpers.py>
Prints per-camera PLAY delay and delivered frame counts.
"""

import asyncio
import base64
import sys

APP_DIR, HELPERS_DIR = sys.argv[1], sys.argv[2]
sys.path.insert(0, APP_DIR)
sys.path.insert(0, HELPERS_DIR)

from app import Camera, CameraSession  # noqa: E402

from helpers import build_pps, build_sps, nalu, rtcp_sr, rtp_packet, stap_a  # noqa: E402

NTP64 = (1700000000 + 2208988800) << 32 | 0x20000000
SPS, PPS = build_sps(40, 30), build_pps()  # 640x480
FRAME_BYTES = 20000  # 25 fps -> ~4 Mbit/s
FRAMES = 70
PACKETS_PER_FRAME = 16


def rtp(payload, seq, ts, marker):
    return rtp_packet(payload, seq=seq, timestamp=ts, ssrc=0xABCD, pt=96, marker=marker)


async def camera_handler(reader, writer, st):
    st["t_accept"] = asyncio.get_running_loop().time()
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
            st["t_play"] = asyncio.get_running_loop().time() - st["t_accept"]
            writer.write(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 7\r\n\r\n")
            await writer.drain()

            def il(ch, data):
                return b"$" + bytes([ch]) + len(data).to_bytes(2, "big") + data

            writer.write(il(1, rtcp_sr(0xABCD, NTP64, 90000)))
            seq = 0
            for n in range(FRAMES):
                ts = 90000 + n * 3600
                chunks = FRAME_BYTES // PACKETS_PER_FRAME
                if n == 0:
                    writer.write(
                        il(0, rtp(stap_a([SPS, PPS, nalu(5, b"\x11" * 16)]), seq, ts, False))
                    )
                    seq += 1
                for i in range(PACKETS_PER_FRAME):
                    nal = nalu(5 if n == 0 else 1, bytes([0x21]) * chunks)
                    last = i == PACKETS_PER_FRAME - 1
                    writer.write(il(0, rtp(nal, seq, ts, last)))
                    seq += 1
                await writer.drain()
                await asyncio.sleep(0.04)
            return
        await writer.drain()


async def main():
    stats = {}
    frames_by_camera = {}

    async def sink_handler(reader, writer):
        cam = None
        buf = b""
        while True:
            data = await reader.read(65536)
            if not data:
                break
            buf += data
            while len(buf) >= 5:
                typ = buf[0]
                ln = int.from_bytes(buf[1:5], "big")
                if len(buf) < 5 + ln:
                    break
                body = buf[5 : 5 + ln]
                buf = buf[5 + ln :]
                if typ == 72:  # H
                    import json

                    cam = json.loads(body)["camera"]
                    frames_by_camera.setdefault(cam, 0)
                elif typ == 70:  # F
                    frames_by_camera[cam] = frames_by_camera.get(cam, 0) + 1
        writer.close()

    sink_srv = await asyncio.start_server(sink_handler, "127.0.0.1", 0)
    sink_port = sink_srv.sockets[0].getsockname()[1]

    tasks = []
    cam_servers = []
    for i in range(8):
        st = {}
        cam_srv = await asyncio.start_server(
            lambda r, w, st=st: camera_handler(r, w, st), "127.0.0.1", 0
        )
        cam_port = cam_srv.sockets[0].getsockname()[1]
        cam_servers.append(cam_srv)
        stats[f"cam{i}"] = st
        cam = Camera(
            name=f"cam{i}",
            url=f"rtsp://127.0.0.1:{cam_port}/live",
            host="127.0.0.1",
            port=cam_port,
            username="",
            password="",
        )
        s = CameraSession(cam, ("127.0.0.1", sink_port))
        tasks.append(asyncio.create_task(s.run()))

    await asyncio.sleep(5.0)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    for srv in cam_servers:
        srv.close()
    sink_srv.close()

    ok = True
    for name, st in stats.items():
        delay = st.get("t_play", 99.0)
        frames = frames_by_camera.get(name, 0)
        good = delay < 4.0 and frames >= 20
        ok = ok and good
        print(f"{name}: play_delay={delay:6.2f}s frames={frames} {'OK' if good else 'FAIL'}")
    print("RESULT:", "PASS" if ok else "FAIL")


asyncio.run(main())

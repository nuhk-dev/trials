"""Probe: sink queue starting with non-key frames (hidden-test scenario)."""
import asyncio
import sys

ROOT = "/home/coder/nuhk-dev/trial-runs/nuhk-wt/rtsp-py-1-swift-g/rtsp-py"
sys.path.insert(0, ROOT)
sys.path.insert(0, ROOT + "/tests")
from app import Sink, FrameMsg  # noqa: E402
from helpers import parse_sink_messages, parse_f  # noqa: E402


def fm(pts, key, nals=(b"\x41",), sps=b"\x67A", pps=b"\x68A", w=32, h=32, epoch=1):
    return FrameMsg(pts=pts, key=key, nals=nals, sps=sps, pps=pps,
                    width=w, height=h, epoch=epoch)


async def main():
    captured = bytearray()

    async def handler(reader, writer):
        while True:
            d = await reader.read(65536)
            if not d:
                break
            captured.extend(d)
        writer.close()

    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    sink = Sink("127.0.0.1", port, "yard")
    # hidden scenario: frames 11..24 non-key, frame 25 key
    for i in range(11, 25):
        sink.enqueue(fm(i * 3600, False))
    sink.enqueue(fm(25 * 3600, True, nals=(b"\x65",)))
    await sink.close(2.0)
    await asyncio.sleep(0.2)
    srv.close()
    msgs = parse_sink_messages(bytes(captured))
    for t, b in msgs:
        if t == b"F":
            flags, pts, nals = parse_f(b)
            print("F key=%d pts=%d" % (flags & 1, pts))
        else:
            print(t.decode())


asyncio.run(main())

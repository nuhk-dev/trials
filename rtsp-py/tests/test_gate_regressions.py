"""Regressions for the output-start and loss-chain rules.

- The first frame on a recorder connection is a keyframe: every non-keyframe
  queued before it is dropped, not just the first one.
- A frame destroyed by an unsupported packet (e.g. a lone FU-B) is lost even
  when it carries no NAL unit, and every frame after it is dropped up to the
  next unlost keyframe.
- Exact first output after a mid-stream sender report: H (epoch from the SR's
  NTP), C, then the keyframe with pts = ts - SR_ts.
"""

import asyncio
import json

from app import Camera, CameraSession, FrameMsg, SenderReport, Sink
from helpers import (
    build_pps,
    build_sps,
    nalu,
    parse_c,
    parse_f,
    parse_sink_messages,
    rtcp_sr,
    rtp_packet,
    stap_a,
)

CAM = Camera(name="yard", url="rtsp://h:554/live", host="h", port=554, username="", password="")
NTP64 = (1700000000 + 2208988800) << 32 | 0x20000000  # -> 1700000000125 ms
EPOCH_MS = 1700000000125


def rtp(payload: bytes, seq: int, ts: int, marker: bool = True, pt: int = 96, ssrc: int = 7) -> bytes:
    return rtp_packet(payload, seq=seq, timestamp=ts, ssrc=ssrc, pt=pt, marker=marker)


# --------------------------------------------------------------------------
# loss chain from a frame that carries no NAL unit (single FU-B packet)
# --------------------------------------------------------------------------


def make_session() -> tuple[CameraSession, list]:
    class FakeSink:
        def __init__(self) -> None:
            self.msgs: list[FrameMsg] = []

        def enqueue(self, msg: FrameMsg) -> None:
            self.msgs.append(msg)

        def pending_bytes(self) -> int:
            return 0

        def purge_frames(self) -> None:
            pass

        def request_reopen(self) -> None:
            pass

    s = CameraSession(CAM, ("127.0.0.1", 9))
    s.pt = 96
    s.sink = FakeSink()  # type: ignore[assignment]
    s._set_config(build_sps(2, 2))
    s._set_config(build_pps())
    s.baseline = SenderReport(ntp_ms=EPOCH_MS, rtp_timestamp=0)
    return s, s.sink.msgs  # type: ignore[union-attr]


def test_lone_fub_frame_is_lost_and_starts_the_chain() -> None:
    s, msgs = make_session()
    fub = bytes([0x80 | 29, 0x85]) + b"\x01\x02"  # FU-B (type 29), S=1 E=1, NAL type 5
    feed = [
        rtp(stap_a([build_sps(2, 2), build_pps(), nalu(5)]), seq=0, ts=0),      # key, ok
        rtp(nalu(1), seq=1, ts=3600),                                            # ok
        rtp(fub, seq=2, ts=7200),                                                # lost frame
        rtp(nalu(1), seq=3, ts=10800),                                           # lost with it
        rtp(nalu(1), seq=4, ts=14400),                                           # lost with it
        rtp(stap_a([nalu(5)]), seq=5, ts=18000),                                 # key: recovers
        rtp(nalu(1), seq=6, ts=21600),                                           # ok
    ]
    for p in feed:
        s.handle_rtp(p)
    assert [(m.pts, m.key) for m in msgs] == [(0, True), (3600, False), (18000, True), (21600, False)]


# --------------------------------------------------------------------------
# recorder connection starts at a keyframe (sink gate)
# --------------------------------------------------------------------------


def frame_msg(pts: int, key: bool) -> FrameMsg:
    return FrameMsg(
        pts=pts, key=key, nals=(nalu(5 if key else 1),),
        sps=build_sps(2, 2), pps=build_pps(), width=32, height=32, epoch=EPOCH_MS,
    )


def test_sink_drops_every_frame_before_the_first_keyframe() -> None:
    async def main() -> bytes:
        captured = bytearray()

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                captured.extend(data)

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        sink = Sink("127.0.0.1", port, "yard")
        for pts in (1234, 4834, 8434, 51434):  # all non-key: all dropped
            sink.enqueue(frame_msg(pts, False))
        sink.enqueue(frame_msg(55234, True))
        await sink.close(2.0)
        await asyncio.sleep(0.1)
        srv.close()
        return bytes(captured)

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F"]
    flags, pts, nals = parse_f(msgs[2][1])
    assert flags & 1 == 1 and pts == 55234 and nals == [nalu(5)]


def test_first_output_after_midstream_sender_report_is_the_keyframe() -> None:
    async def main() -> bytes:
        captured = bytearray()

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                captured.extend(data)

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        s = CameraSession(CAM, ("127.0.0.1", port))
        s.pt = 96
        s._set_config(build_sps(2, 2))
        s._set_config(build_pps())
        s.sink = Sink("127.0.0.1", port, "yard")
        seq = 0
        for n in range(1, 26):
            ts = 3600 * n
            if n == 10:
                # SR's RTP timestamp is 1234 ticks before frame 10
                s.handle_rtcp(rtcp_sr(7, NTP64, ts - 1234))
            payload = stap_a([nalu(5)]) if n == 25 else nalu(1)
            s.handle_rtp(rtp(payload, seq, ts))
            seq += 1
        assert s.baseline == SenderReport(ntp_ms=EPOCH_MS, rtp_timestamp=36000 - 1234)
        await s.sink.close(2.0)
        await asyncio.sleep(0.1)
        srv.close()
        return bytes(captured)

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F"]
    assert json.loads(msgs[0][1]) == {
        "camera": "yard", "epoch": EPOCH_MS, "width": 32, "height": 32
    }
    assert parse_c(msgs[1][1]) == (build_sps(2, 2), build_pps())
    flags, pts, nals = parse_f(msgs[2][1])
    assert flags & 1 == 1
    assert pts == 15 * 3600 + 1234  # frame 25 minus the SR's RTP timestamp
    assert nals == [nalu(5)]

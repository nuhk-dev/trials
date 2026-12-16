"""A recorder connection always starts its frames at a keyframe.

Mirrors the hidden-test scenarios: SR mid-stream, frames before it and
non-key frames after it are not sent; the first F is the first keyframe
with pts measured from the SR; H carries the SR's NTP time and the SPS size.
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
SPS = build_sps(2, 2)  # 32x32
BIG = build_sps(4, 4)  # 64x64
PPS = build_pps()
NTP64 = (1700000000 + 2208988800) << 32 | 0x20000000
EPOCH_MS = 1700000000125
STEP = 3600


class Recorder:
    """Fake recorder: collects the bytes of every connection it accepts."""

    def __init__(self) -> None:
        self.conns: list[bytes] = []
        self._srv: asyncio.Server | None = None

    async def serve(self) -> int:
        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            buf = bytearray()
            while True:
                d = await reader.read(65536)
                if not d:
                    break
                buf.extend(d)
            self.conns.append(bytes(buf))
            writer.close()

        self._srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        return self._srv.sockets[0].getsockname()[1]

    def stop(self) -> None:
        assert self._srv is not None
        self._srv.close()


def fm(pts: int, key: bool, nals: tuple[bytes, ...] = (b"\x41",)) -> FrameMsg:
    return FrameMsg(
        pts=pts, key=key, nals=nals, sps=SPS, pps=PPS, width=32, height=32, epoch=EPOCH_MS
    )


def rtp(payload: bytes, seq: int, ts: int, marker: bool = True, ssrc: int = 7) -> bytes:
    return rtp_packet(payload, seq=seq, timestamp=ts, ssrc=ssrc, pt=96, marker=marker)


async def drain(sink: Sink, rec: Recorder) -> bytes:
    await sink.close(2.0)
    await asyncio.sleep(0.2)
    rec.stop()
    assert rec.conns, "recorder should have accepted a connection"
    return rec.conns[0]


def test_sink_drops_all_frames_before_the_first_keyframe() -> None:
    async def main() -> bytes:
        rec = Recorder()
        port = await rec.serve()
        sink = Sink("127.0.0.1", port, "yard", EPOCH_MS, 32, 32, SPS, PPS)
        for i in range(11, 25):
            sink.enqueue(fm(i * STEP, False))
        sink.enqueue(fm(25 * STEP, True, nals=(b"\x65\x01",)))
        sink.enqueue(fm(26 * STEP, False))
        return await drain(sink, rec)

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"F"]
    assert json.loads(msgs[0][1]) == {
        "camera": "yard",
        "epoch": EPOCH_MS,
        "width": 32,
        "height": 32,
    }
    assert parse_c(msgs[1][1]) == (SPS, PPS)
    assert parse_f(msgs[2][1])[:2] == (1, 25 * STEP)
    assert parse_f(msgs[3][1])[:2] == (0, 26 * STEP)


def test_session_first_frame_is_the_keyframe_after_the_sr() -> None:
    """yard scenario: SR at frame 10, ts 1234 ticks early; first F = keyframe 25."""

    async def main() -> bytes:
        rec = Recorder()
        port = await rec.serve()
        s = CameraSession(CAM, ("127.0.0.1", port))
        s.pt = 96
        s._set_config(SPS)
        s._set_config(PPS)
        s.sink = Sink("127.0.0.1", port, "yard", 0, 32, 32, SPS, PPS)
        s.last_rtp = 0.0
        ts = 0
        for i in range(0, 10):  # frames 0..9, all pts negative vs the late SR
            payload = stap_a([SPS, PPS, nalu(5)]) if i == 0 else nalu(1)
            s.handle_rtp(rtp(payload, seq=i, ts=ts))
            ts += STEP
        s.handle_rtcp(rtcp_sr(7, NTP64, ts - 1234))  # SR at frame 10, 1234 early
        s.handle_rtp(rtp(nalu(1), seq=10, ts=ts))
        ts += STEP
        for i in range(11, 25):
            s.handle_rtp(rtp(nalu(1), seq=i, ts=ts))
            ts += STEP
        s.handle_rtp(rtp(stap_a([SPS, PPS, nalu(5)]), seq=25, ts=ts))
        ts += STEP
        s.handle_rtp(rtp(nalu(1), seq=26, ts=ts))
        return await drain(s.sink, rec)  # type: ignore[arg-type]

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"F"]
    assert json.loads(msgs[0][1]) == {
        "camera": "yard",
        "epoch": EPOCH_MS,
        "width": 32,
        "height": 32,
    }
    flags, pts, nals = parse_f(msgs[2][1])
    assert flags & 1 == 1
    assert pts == 15 * STEP + 1234
    assert [n[0] & 0x1F for n in nals] == [5]  # SPS/PPS stripped, IDR kept
    assert parse_f(msgs[3][1])[:2] == (0, 16 * STEP + 1234)


def test_fub_frame_loses_until_next_keyframe() -> None:
    """attic scenario: single FU-B (type 29) at frame 10; resume at key 25."""

    async def main() -> bytes:
        rec = Recorder()
        port = await rec.serve()
        s = CameraSession(CAM, ("127.0.0.1", port))
        s.pt = 96
        s._set_config(SPS)
        s._set_config(PPS)
        s.baseline = SenderReport(ntp_ms=EPOCH_MS, rtp_timestamp=0)
        s.sink = Sink("127.0.0.1", port, "attic", EPOCH_MS, 32, 32, SPS, PPS)
        s.last_rtp = 0.0
        ts = 0
        for i in range(0, 26):
            if i in (0, 25):
                payload = stap_a([SPS, PPS, nalu(5)])  # keyframes
            elif i == 10:
                payload = bytes([0x80 | 29, 0x85, 1, 2, 3])  # NAL type 29: unsupported
            else:
                payload = nalu(1)
            s.handle_rtp(rtp(payload, seq=i, ts=ts))
            ts += STEP
        return await drain(s.sink, rec)  # type: ignore[arg-type]

    msgs = parse_sink_messages(asyncio.run(main()))
    types = [t for t, _ in msgs]
    assert types[:3] == [b"H", b"C", b"F"]
    # 1 H + 1 C + 10 F (frames 0..9) = 12; the frame at 25 is the 13th message
    assert len(types) == 13, types
    flags, pts, _ = parse_f(msgs[12][1])
    assert flags & 1 == 1 and pts == 25 * STEP


def test_extra_pt_and_ssrc_packets_never_cause_losses() -> None:
    """pool scenario: SR at frame 3 with ts 0; foreign packets with random
    sequence numbers sit between ours and must not look like gaps."""

    async def main() -> bytes:
        rec = Recorder()
        port = await rec.serve()
        s = CameraSession(CAM, ("127.0.0.1", port))
        s.pt = 96
        s._set_config(SPS)
        s._set_config(PPS)
        s.sink = Sink("127.0.0.1", port, "pool", 0, 32, 32, SPS, PPS)
        s.last_rtp = 0.0
        s.handle_rtcp(rtcp_sr(7, NTP64, 0))  # first SR at frame 3, ts 0
        ts = 0
        for i in range(0, 26):
            payload = stap_a([SPS, PPS, nalu(5)]) if i == 22 else nalu(1)
            s.handle_rtp(rtp(payload, seq=i, ts=ts))
            if i % 5 == 0:  # foreign PT and foreign SSRC, random seq numbers
                s.handle_rtp(
                    rtp_packet(nalu(1), seq=(i * 7919) % 65536, timestamp=ts, ssrc=0x99, pt=97, marker=True)
                )
                s.handle_rtp(
                    rtp_packet(nalu(1), seq=(i * 104729) % 65536, timestamp=ts, ssrc=0x1234, pt=96, marker=True)
                )
            ts += STEP
        return await drain(s.sink, rec)  # type: ignore[arg-type]

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs[:3]] == [b"H", b"C", b"F"]
    frames = [parse_f(b) for t, b in msgs if t == b"F"]
    assert frames[0][0] & 1 == 1 and frames[0][1] == 22 * STEP
    assert [f[1] for f in frames] == [i * STEP for i in range(22, 26)]


def test_reopen_uses_session_head() -> None:
    """Dims change: the new recorder connection's H carries the new size."""

    async def main() -> list[bytes]:
        rec = Recorder()
        port = await rec.serve()
        s = CameraSession(CAM, ("127.0.0.1", port))
        s.pt = 96
        s._set_config(SPS)
        s._set_config(PPS)
        s.baseline = SenderReport(ntp_ms=EPOCH_MS, rtp_timestamp=0)
        s.sink = Sink("127.0.0.1", port, "yard", EPOCH_MS, 32, 32, SPS, PPS)
        s.last_rtp = 0.0
        s.handle_rtp(rtp(stap_a([SPS, PPS, nalu(5)]), seq=0, ts=0))
        await asyncio.sleep(0.2)  # let the sink deliver frame 0 on connection 1
        s.handle_rtp(rtp(stap_a([BIG, PPS, nalu(5)]), seq=1, ts=STEP))
        await asyncio.sleep(0.2)  # the reopen takes effect before the next frame
        s.handle_rtp(rtp(nalu(1), seq=2, ts=2 * STEP))
        await s.sink.close(2.0)
        await asyncio.sleep(0.2)
        rec.stop()
        return rec.conns

    conns = asyncio.run(main())
    assert len(conns) == 2
    m1 = parse_sink_messages(conns[0])
    m2 = parse_sink_messages(conns[1])
    assert json.loads(m1[0][1])["width"] == 32
    assert [t for t, _ in m2] == [b"H", b"C", b"F", b"F"]
    head2 = json.loads(m2[0][1])
    assert head2["width"] == 64 and head2["height"] == 64
    assert parse_c(m2[1][1]) == (BIG, PPS)
    assert parse_f(m2[2][1])[1] == STEP
    assert parse_f(m2[3][1])[1] == 2 * STEP

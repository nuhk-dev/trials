from app import Camera, CameraSession, MAX_PENDING_BYTES, SenderReport
from helpers import (
    build_pps,
    build_sps,
    fu_a_fragments,
    nalu,
    rtcp_sr,
    rtp_packet,
    stap_a,
)

CAM = Camera(name="cam1", url="rtsp://h:554/live", host="h", port=554, username="", password="")


class FakeSink:
    def __init__(self) -> None:
        self.msgs: list = []
        self.reopens = 0
        self.purges = 0
        self.pending = 0

    def enqueue(self, msg) -> None:
        self.msgs.append(msg)

    def pending_bytes(self) -> int:
        return self.pending

    def purge_frames(self) -> None:
        self.purges += 1

    def request_reopen(self) -> None:
        self.reopens += 1

    def set_head(self, epoch: int, width: int, height: int) -> None:
        pass


def make_session(with_sr: bool = True) -> tuple[CameraSession, FakeSink]:
    s = CameraSession(CAM, ("127.0.0.1", 9))
    s.pt = 96
    s.sink = FakeSink()
    s._set_config(build_sps(2, 2))  # 32x32
    s._set_config(build_pps())
    if with_sr:
        s.baseline = SenderReport(ntp_ms=1000, rtp_timestamp=1000)
    s.last_rtp = 0.0
    return s, s.sink  # type: ignore[assignment]


def rtp(payload: bytes, seq: int, ts: int, marker: bool = False, pt: int = 96, ssrc: int = 7) -> bytes:
    return rtp_packet(payload, seq=seq, timestamp=ts, ssrc=ssrc, pt=pt, marker=marker)


def key_payload() -> bytes:
    return stap_a([build_sps(2, 2), build_pps(), nalu(5)])


def feed(s: CameraSession, *packets: bytes) -> None:
    for p in packets:
        s.handle_rtp(p)


def test_key_and_p_frames_delivered_in_order() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(key_payload(), seq=0, ts=1000, marker=True),
        rtp(nalu(1), seq=1, ts=1900, marker=True),
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(0, True), (900, False)]
    # SPS/PPS are taken out of the keyframe
    assert [n[0] & 0x1F for n in sink.msgs[0].nals] == [5]
    assert sink.msgs[0].width == 32 and sink.msgs[0].height == 32
    assert sink.msgs[0].epoch == 1000


def test_nothing_before_sender_report() -> None:
    s, sink = make_session(with_sr=False)
    feed(s, rtp(key_payload(), seq=0, ts=1000, marker=True))
    assert sink.msgs == []
    s.handle_rtcp(rtcp_sr(7, 0x80000000 << 32, 1000))
    feed(s, rtp(key_payload(), seq=1, ts=1000, marker=True))
    assert [m.pts for m in sink.msgs] == [0]


def test_negative_pts_dropped() -> None:
    s, sink = make_session()
    feed(s, rtp(key_payload(), seq=0, ts=100, marker=True))
    assert sink.msgs == []


def test_timestamp_wraps() -> None:
    s, sink = make_session()
    s.baseline = SenderReport(ntp_ms=0, rtp_timestamp=0xFFFFFFFF - 100)
    feed(
        s,
        rtp(key_payload(), seq=0, ts=0xFFFFFFFF - 100, marker=True),
        rtp(nalu(1), seq=1, ts=50, marker=True),  # wrapped: pts 50 + 101
    )
    assert [m.pts for m in sink.msgs] == [0, 151]


def test_gap_loses_in_progress_and_next_frame_and_chain_until_keyframe() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(key_payload(), seq=0, ts=1000, marker=True),      # ok
        rtp(nalu(1), seq=1, ts=1900, marker=True),            # ok
        rtp(nalu(1), seq=3, ts=2800, marker=True),            # gap: this frame lost
        rtp(nalu(1), seq=4, ts=3700, marker=True),            # lost with it
        rtp(nalu(1), seq=5, ts=4600, marker=True),            # lost with it
        rtp(stap_a([nalu(5)]), seq=6, ts=5500, marker=True),  # unlost keyframe: ok
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(0, True), (900, False), (4500, True)]


def test_gap_loses_frame_in_progress_not_complete() -> None:
    s, sink = make_session()
    # frame at ts 1000 spread over two packets, second packet lost (gap)
    feed(
        s,
        rtp(stap_a([build_sps(2, 2), build_pps(), nalu(5)]), seq=0, ts=1000, marker=False),
        rtp(nalu(1), seq=2, ts=1900, marker=True),  # gap: in-progress + this frame lost
        rtp(stap_a([nalu(5)]), seq=3, ts=2800, marker=True),
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(1800, True)]


def test_frame_complete_on_new_timestamp_without_marker() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(stap_a([build_sps(2, 2), build_pps(), nalu(5)]), seq=0, ts=1000, marker=False),
        rtp(nalu(1), seq=1, ts=1900, marker=False),  # completes the frame at 1000
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(0, True)]


def test_sps_pps_only_frame_is_not_a_frame() -> None:
    s, sink = make_session()
    feed(s, rtp(stap_a([build_sps(2, 2), build_pps()]), seq=0, ts=1000, marker=True))
    assert sink.msgs == []


def test_unknown_payload_type_loses_its_frame() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(nalu(31), seq=0, ts=1000, marker=True),
        rtp(key_payload(), seq=1, ts=1900, marker=True),   # keyframe ends the chain
        rtp(nalu(1), seq=2, ts=2800, marker=True),
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(900, True), (1800, False)]


def test_fu_a_reassembly() -> None:
    s, sink = make_session()
    nal = nalu(1) + b"\xaa" * 10
    frags = fu_a_fragments(nal, [5, 4, 4])
    feed(
        s,
        rtp(stap_a([build_sps(2, 2), build_pps(), nalu(5)]), seq=0, ts=1000, marker=True),
        rtp(frags[0], seq=1, ts=1900, marker=False),
        rtp(frags[1], seq=2, ts=1900, marker=False),
        rtp(frags[2], seq=3, ts=1900, marker=True),
    )
    assert len(sink.msgs) == 2
    assert sink.msgs[1].nals == (nal,)


def test_other_payload_type_and_ssrc_ignored() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(key_payload(), seq=0, ts=1000, marker=True),
        rtp(nalu(1), seq=1, ts=1900, marker=True, pt=97),        # other PT: ignored
        rtp(nalu(1), seq=1, ts=2800, marker=True, ssrc=8),       # other SSRC: ignored
        rtp(nalu(1), seq=2, ts=3700, marker=True),               # gap in our SSRC: lost
        rtp(stap_a([nalu(5)]), seq=3, ts=4600, marker=True),     # keyframe: recovered
    )
    assert [(m.pts, m.key) for m in sink.msgs] == [(0, True), (3600, True)]


def test_config_replaced_and_dims_change_reopens_sink() -> None:
    s, sink = make_session()
    feed(
        s,
        rtp(stap_a([build_sps(2, 2), build_pps(), nalu(5)]), seq=0, ts=1000, marker=True),
    )
    feed(
        s,
        rtp(stap_a([build_sps(4, 4), nalu(5)]), seq=1, ts=1900, marker=True),
        rtp(nalu(1), seq=2, ts=2800, marker=True),
    )
    assert sink.reopens == 1  # 32x32 -> 64x64
    assert [m.width for m in sink.msgs] == [32, 64, 64]


def test_overflow_drops_non_keyframes_until_keyframe_that_fits() -> None:
    s, sink = make_session()
    feed(s, rtp(key_payload(), seq=0, ts=1000, marker=True))
    sink.pending = MAX_PENDING_BYTES + 1
    feed(
        s,
        rtp(nalu(1), seq=1, ts=1900, marker=True),
        rtp(stap_a([nalu(5)]), seq=2, ts=2800, marker=True),
    )
    assert sink.purges == 1
    assert [m.pts for m in sink.msgs] == [0, 1800]  # the P frame was dropped

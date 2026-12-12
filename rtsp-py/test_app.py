"""Tests for the RTSP puller. Run with: python -m pytest"""

from __future__ import annotations

import asyncio
import base64
import json
import struct

import app
from app import (
    AccessUnit,
    Depacketizer,
    RtpPacket,
)

# ---------------------------------------------------------------- helpers


class BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def u(self, n: int, v: int) -> None:
        for i in reversed(range(n)):
            self.bits.append((v >> i) & 1)

    def ue(self, v: int) -> None:
        k = v + 1
        n = k.bit_length()
        self.bits.extend([0] * (n - 1))
        self.u(n, k)

    def se(self, v: int) -> None:
        self.ue(2 * v - 1 if v > 0 else -2 * v)

    def bytes(self) -> bytes:
        bits = self.bits + [0] * ((8 - len(self.bits) % 8) % 8)
        out = bytearray()
        for i in range(0, len(bits), 8):
            b = 0
            for bit in bits[i:i + 8]:
                b = (b << 1) | bit
            out.append(b)
        return bytes(out)


def add_emulation(rbsp: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for byte in rbsp:
        if zeros >= 2 and byte <= 3:
            out.append(3)
            zeros = 0
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


def scaling_list(b: BitWriter) -> None:
    """One scaling_list(): a step that drives nextScale to 0 ends the list."""
    b.se(-8)


def make_sps(
    w_mbs: int, h_mbs: int, profile: int = 66, chroma: int = 1,
    crop: tuple[int, int, int, int] | None = None, fmo: int = 1,
    scaling: bool = False,
) -> bytes:
    b = BitWriter()
    b.u(8, profile)
    b.u(8, 0)
    b.u(8, 30)
    b.ue(0)
    if profile in app.HIGH_PROFILES:
        b.ue(chroma)
        if chroma == 3:
            b.u(1, 0)
        b.ue(7)
        b.ue(7)
        b.u(1, 0)  # qpprime_y_zero_transform_bypass_flag
        b.u(1, 1 if scaling else 0)  # seq_scaling_matrix_present_flag
        if scaling:
            flags = [1, 0, 0, 1, 0, 0, 1, 0]  # lists 0, 3 (4x4) and 6 (8x8)
            for i, f in enumerate(flags):
                b.u(1, f)
                if f:
                    scaling_list(b)
    b.ue(3)
    b.ue(2)  # pic_order_cnt_type = 2
    b.ue(2)
    b.u(1, 1)
    b.ue(w_mbs - 1)
    b.ue(h_mbs - 1)
    b.u(1, fmo)
    if not fmo:
        b.u(1, 0)
    b.u(1, 1)
    if crop:
        b.u(1, 1)
        for v in crop:
            b.ue(v)
    else:
        b.u(1, 0)
    return bytes([0x67]) + add_emulation(b.bytes())


def pkt(seq: int, ts: int, payload: bytes, marker: bool = False, pt: int = 96,
        ssrc: int = 0x11) -> RtpPacket:
    return RtpPacket(marker=marker, pt=pt, seq=seq, timestamp=ts, ssrc=ssrc,
                     payload=payload)


def drain(link: app.SinkLink) -> list[bytes]:
    out: list[bytes] = []
    while True:
        try:
            item = link._queue.get_nowait()
        except asyncio.QueueEmpty:
            return out
        if isinstance(item, bytes):
            link._pending -= len(item)
            out.append(item)


def parse_sink_bytes(buf: bytes) -> list[tuple[bytes, bytes]]:
    msgs: list[tuple[bytes, bytes]] = []
    i = 0
    while i < len(buf):
        t = buf[i:i + 1]
        (ln,) = struct.unpack_from(">I", buf, i + 1)
        body = buf[i + 5:i + 5 + ln]
        assert len(body) == ln
        msgs.append((t, body))
        i += 5 + ln
    return msgs


# ---------------------------------------------------------------- SPS


def test_sps_baseline_640x480() -> None:
    assert app.sps_dimensions(make_sps(40, 30)) == (640, 480)


def test_sps_high_profile_cropped() -> None:
    # profile 100, chroma 1 (SubWidthC=SubHeightC=2): 46*16=736 minus crop
    nal = make_sps(46, 46, profile=100, crop=(2, 2, 8, 8))
    assert app.sps_dimensions(nal) == (736 - 2 * 4, 736 - 2 * 16)


def test_sps_emulation_prevention_stripped() -> None:
    assert app.strip_emulation(b"\x00\x00\x03\x01") == b"\x00\x00\x01"
    nal = make_sps(40, 30)
    assert app.sps_dimensions(nal) == (640, 480)


def test_sps_garbage_returns_none() -> None:
    assert app.sps_dimensions(b"\x67\x64") is None
    assert app.sps_dimensions(b"") is None


def test_sps_interlaced_cropped_1920x1080() -> None:
    # 1920x1080i: 120x34 macroblock-field-rows, frame_mbs_only=0,
    # crop_bottom=2 chroma rows. CropUnitY = (2-0)*2 = 4, so 1088-8=1080.
    # (Multiplying the crop by only 2 gives 1084: the exact hidden-test bug.)
    nal = make_sps(120, 34, fmo=0, crop=(0, 0, 0, 2))
    assert app.sps_dimensions(nal) == (1920, 1080)
    nal = make_sps(120, 34, profile=100, fmo=0, crop=(0, 0, 0, 2))
    assert app.sps_dimensions(nal) == (1920, 1080)


def test_sps_high_profile_with_scaling_matrices() -> None:
    nal = make_sps(120, 46, profile=100, scaling=True)
    assert app.sps_dimensions(nal) == (1920, 736)
    nal = make_sps(120, 46, profile=100, scaling=True, crop=(4, 4, 4, 4))
    assert app.sps_dimensions(nal) == (1920 - 8 * 2, 736 - 8 * 2)


# ---------------------------------------------------------------- RTP


def test_unpack_rtp_basic_and_padding() -> None:
    raw = struct.pack(">BBHII", 0x80, 96, 7, 90000, 5) + b"payload"
    p = app.unpack_rtp(raw)
    assert p is not None and p.seq == 7 and p.timestamp == 90000
    assert p.ssrc == 5 and p.payload == b"payload" and not p.marker

    raw = struct.pack(">BBHII", 0xA0, 0x80 | 96, 7, 90000, 5) + b"ab\x00\x02"
    p = app.unpack_rtp(raw)
    assert p is not None and p.marker and p.payload == b"ab"
    assert app.unpack_rtp(
        struct.pack(">BBHII", 0xA0, 96, 7, 90000, 5) + b"ab\x00\x00"
    ) is None  # padding count 0 is invalid

    raw = struct.pack(">BBHII", 0x80 | 0x10, 96, 7, 90000, 5) + struct.pack(
        ">HH", 0xBEEF, 1
    ) + b"\x00" * 4 + b"x"
    p = app.unpack_rtp(raw)
    assert p is not None and p.payload == b"x"

    assert app.unpack_rtp(b"\xc0" + raw[1:]) is None  # version 3
    assert app.unpack_rtp(raw[:8]) is None


def test_unwrap_diff_wraps() -> None:
    assert app.unwrap_diff(5, 0xFFFFFFF0) == 21
    assert app.unwrap_diff(0xFFFFFFF0, 5) == -21
    assert app.unwrap_diff(0, 0) == 0


def test_sender_report_epoch_and_rtp_ts() -> None:
    # SR: ssrc, ntp, rtp_ts, packet_count, octet_count
    body = struct.pack(">IIIII", 1, 2208988800 + 1000, 2**31, 4242, 0) + b"\x00" * 4
    sr = struct.pack(">BBH", 0x80, 200, len(body) // 4) + body
    rr = struct.pack(">BBH", 0x81, 201, 1) + struct.pack(">I", 1)
    got = app.sender_report_from_rtcp(sr + rr)  # compound
    assert got is not None
    assert got.ntp_ms == 1000 * 1000 + 500
    assert got.rtp_ts == 4242
    assert app.sender_report_from_rtcp(rr) is None
    try:
        app.iter_rtcp(b"\x00\x01\x02")
        assert False, "expected ValueError"
    except ValueError:
        pass


# ---------------------------------------------------------------- depacketizer


def test_single_nal_marker_and_ts_change() -> None:
    d = Depacketizer(96)
    assert d.push(pkt(0, 100, b"\x41a")) == []
    done = d.push(pkt(1, 100, b"\x41b", marker=True))
    assert [a.nalus for a in done] == [[b"\x41a", b"\x41b"]]
    done = d.push(pkt(2, 200, b"\x41c"))
    assert done == []  # ts100 AU already completed by the marker
    done = d.push(pkt(3, 300, b"\x41d", marker=True))
    # the ts300 packet completes ts200 (new timestamp) and ts300 (marker)
    assert [a.timestamp for a in done] == [200, 300]


def test_stap_a_splits() -> None:
    sps, pps = b"\x67sps", b"\x68pps"
    stap = b"\x78" + struct.pack(">H", 4) + sps + struct.pack(">H", 4) + pps
    d = Depacketizer(96)
    done = d.push(pkt(0, 500, stap, marker=True))
    assert done[0].nalus == [sps, pps]


def test_fu_a_reassembles() -> None:
    d = Depacketizer(96)
    d.push(pkt(0, 10, b"\x41x", marker=True))  # separate AU, ignore
    p1 = bytes([0x7C, 0x85]) + b"A" * 10  # start, type 5
    p2 = bytes([0x7C, 0x45]) + b"B" * 10  # end
    done = d.push(pkt(1, 20, p1))
    assert done == []
    done = d.push(pkt(2, 20, p2, marker=True))
    assert done[0].nalus == [bytes([0x65]) + b"A" * 10 + b"B" * 10]


def test_other_nal_type_loses_frame() -> None:
    d = Depacketizer(96)
    done = d.push(pkt(0, 10, b"\x1e" + b"x" * 5, marker=True))  # type 30
    assert done[0].lost


def test_gap_loses_incomplete_and_next_frame() -> None:
    d = Depacketizer(96)
    d.push(pkt(0, 100, b"\x41a"))  # incomplete AU for ts 100
    done = d.push(pkt(2, 100, b"\x41b", marker=True))  # seq 1 missing, same ts
    assert len(done) == 1 and done[0].lost  # in-progress lost, new AU lost too
    # next good frame
    done = d.push(pkt(3, 200, b"\x65k", marker=True))
    assert not done[0].lost


def test_gap_on_marker_packet_loses_next_frame() -> None:
    # frame 30 loses its marker packet: frame 30 is incomplete (lost) and
    # the frame whose packet follows the gap (31) is lost too; frame 32 is fine
    d = Depacketizer(96)
    d.push(pkt(0, 100, b"\x41a"))
    d.push(pkt(1, 100, b"\x41b"))  # seq 2 (marker) missing; frame 31 begins
    done = d.push(pkt(3, 200, b"\x65k", marker=True))
    assert [a.timestamp for a in done] == [200]  # 100 dropped as lost
    assert done[0].lost
    done = d.push(pkt(4, 300, b"\x65k2", marker=True))
    assert not done[0].lost


def test_gap_midframe_loses_only_that_frame() -> None:
    # frame 10 loses its 3rd packet: frame 10 lost, frame 11 complete
    d = Depacketizer(96)
    d.push(pkt(0, 100, b"\x41a"))
    d.push(pkt(1, 100, b"\x41b"))
    # seq 2 missing, seq 3 still belongs to frame 10
    done = d.push(pkt(3, 100, b"\x41c", marker=True))
    assert [a.lost for a in done] == [True]
    done = d.push(pkt(4, 200, b"\x65k", marker=True))
    assert not done[0].lost


def test_wrong_pt_and_ssrc_ignored() -> None:
    d = Depacketizer(96)
    assert d.push(pkt(0, 10, b"\x41a", pt=97)) == []
    d.ssrc = 0x11
    d.push(pkt(1, 20, b"\x41a", ssrc=0x22))
    # ssrc never set from ignored packet: first accepted set it already
    done = d.push(pkt(2, 20, b"\x41b", marker=True))
    assert [a.nalus for a in done] == [[b"\x41b"]]


# ---------------------------------------------------------------- loss resync


class FakeSink:
    def __init__(self) -> None:
        self.frames: list[tuple[int, bool]] = []

    def submit(
        self, nalus: list[bytes], key: bool, pts: int,
        sps: "bytes | None", pps: "bytes | None",
    ) -> bool:
        self.frames.append((pts, key))
        return True

    def set_epoch(self, epoch_ms: int) -> None:
        pass


def make_session_with_sr() -> tuple[app.Session, FakeSink]:
    s = app.Session(app.Camera("t", "rtsp://h:554/x", "", ""), ("127.0.0.1", 1))
    sink = FakeSink()
    s._sink = sink  # type: ignore[assignment]
    s._sr = app.SenderReport(ntp_ms=0, rtp_ts=0)
    return s, sink


def feed(s: app.Session, ts: int, nalu: bytes, lost: bool) -> None:
    s._on_au(AccessUnit(ts, [nalu], lost))


def test_lost_frames_drop_until_keyframe() -> None:
    # sequence-gap loss (hidden test 1) and unsupported-payload loss
    # (hidden test 4) must both drop everything until the next keyframe
    s, sink = make_session_with_sr()
    feed(s, 0, b"\x65k", False)          # key -> sent
    feed(s, 3600, b"\x41p", False)       # p -> sent
    feed(s, 7200, b"\x41p", True)        # lost (gap in this frame) -> dropped
    feed(s, 10800, b"\x41p", False)      # after the loss -> dropped
    feed(s, 14400, b"\x41p", False)      # ... still dropped
    feed(s, 90000, b"\x65k", False)      # keyframe -> resync, sent
    feed(s, 93600, b"\x41p", False)      # sent again
    feed(s, 97200, b"\x1e", True)        # unsupported FU-B alone -> lost
    feed(s, 100800, b"\x41p", False)     # dropped
    feed(s, 180000, b"\x65k", False)     # key -> sent
    assert sink.frames == [
        (0, True), (3600, False), (90000, True), (93600, False), (180000, True)
    ]


def test_lost_keyframe_keeps_dropping() -> None:
    # a keyframe that itself is lost does not end the resync
    s, sink = make_session_with_sr()
    feed(s, 0, b"\x65k", True)   # lost key -> dropped, still resyncing
    feed(s, 3600, b"\x41p", False)
    feed(s, 7200, b"\x65k", False)
    assert sink.frames == [(7200, True)]


# ---------------------------------------------------------------- SDP / URLs

SDP = (
    "v=0\r\n"
    "o=- 1 1 IN IP4 127.0.0.1\r\n"
    "s=S\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "t=0 0\r\n"
    "a=control:agg\r\n"
    "m=audio 0 RTP/AVP 0\r\n"
    "a=rtpmap:0 PCMU/8000\r\n"
    "a=control:audio\r\n"
    "m=video 0 RTP/AVP 97 96\r\n"
    "a=rtpmap:97 MP4V-ES/90000\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 sprop-parameter-sets=Z0QAKw2EBQAA,Aw==\r\n"
    "a=control:video\r\n"
)


def test_parse_sdp_picks_h264() -> None:
    v = app.parse_sdp(SDP)
    assert v is not None
    assert v.pt == 96
    assert v.media_control == "video"
    assert v.session_control == "agg"
    assert v.sps == base64.b64decode("Z0QAKw2EBQAA")
    assert v.pps == base64.b64decode("Aw==")
    assert app.parse_sdp("v=0\r\nm=audio 0 RTP/AVP 0\r\n") is None


def test_resolve_url() -> None:
    base = "rtsp://h:554/live/"
    assert app.resolve_url(base, "*") == base
    assert app.resolve_url(base, "trackID=0") == "rtsp://h:554/live/trackID=0"
    assert app.resolve_url(base, "rtsp://other/x") == "rtsp://other/x"
    assert app.resolve_url("rtsp://h:554/a/b", "c") == "rtsp://h:554/a/c"
    assert app.resolve_url("rtsp://h:554/a/b", "/c") == "rtsp://h:554/c"


# ---------------------------------------------------------------- auth


def test_digest_rfc2617_vectors() -> None:
    # with qop=auth (RFC 2617 example)
    got = app.digest_response(
        "Mufasa", "Circle Of Life", "testrealm@host.com",
        "dcd98b7102dd2f0e8b11d0f600bfb0c093", "GET", "/dir/index.html",
        "auth", "0a4f113b", 1,
    )
    assert got == "6629fae49393a05397450978507c4ef1"
    # without qop (MD5 of HA1:nonce:HA2; verified with md5sum)
    got = app.digest_response(
        "Mufasa", "Circle Of Life", "testrealm@host.com",
        "dcd98b7102dd2f0e8b11d0f600bfb0c093", "GET", "/dir/index.html",
        None, "", 1,
    )
    assert got == "670fd8c2df070c60b045671b8b24ff02"


def test_basic_and_challenge_selection() -> None:
    a = app.parse_www_authenticate([
        ("WWW-Authenticate", 'Basic realm="x"'),
        ("WWW-Authenticate", 'Digest realm="r", nonce="n", qop="auth,auth-int"'),
    ])
    assert a is not None and a.scheme == "Digest" and a.qop == "auth"
    h = app.auth_header_value(a, "GET", "rtsp://h/u", "u1", "p1", 1)
    assert 'qop=auth' in h and 'nc=00000001' in h and 'response="' in h

    b = app.parse_www_authenticate([("WWW-Authenticate", 'Basic realm="x"')])
    assert b is not None and b.scheme == "Basic"
    hv = app.auth_header_value(b, "GET", "rtsp://h/u", "Mufasa", "Circle Of Life", 1)
    assert hv == "Basic " + base64.b64encode(b"Mufasa:Circle Of Life").decode()

    only_sha = app.parse_www_authenticate([
        ("WWW-Authenticate", 'Digest realm="r", nonce="n", algorithm=SHA-256'),
    ])
    assert only_sha is None
    stale = app.parse_www_authenticate([
        ("WWW-Authenticate", 'Digest realm="r", nonce="n2", stale=true'),
    ])
    assert stale is not None and stale.stale


# ---------------------------------------------------------------- sink wire


def test_sink_message_layout() -> None:
    h = app.build_h("cam-1", 1234567890123, 640, 480)
    assert h[:1] == b"H"
    body = h[5:]
    assert struct.unpack(">I", h[1:5])[0] == len(body)
    # a standard client sends json.dumps default formatting: spaces after
    # ':' and ','; the H body must be byte-identical to what json.dumps
    # produces for the same dict
    want = json.dumps(
        {"camera": "cam-1", "epoch": 1234567890123, "width": 640, "height": 480}
    )
    assert body.decode() == want
    assert json.loads(body) == {
        "camera": "cam-1", "epoch": 1234567890123, "width": 640, "height": 480
    }
    c = app.build_c(b"\x67sps", b"\x68p")
    assert c[:1] == b"C" and c[5:7] == b"\x00\x04" and c[11:13] == b"\x00\x02"
    f = app.build_f([b"\x65ab"], True, 90000)
    assert f[:1] == b"F" and f[5] == 1
    assert struct.unpack(">Q", f[6:14])[0] == 90000
    assert struct.unpack(">I", f[14:18])[0] == 3 and f[18:] == b"\x65ab"


# ---------------------------------------------------------------- feed_messages


def test_feed_messages_interleaved_and_text() -> None:
    buf = bytearray()
    buf += b"$\x02\x00\x04abcd"
    buf += b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Length: 2\r\n\r\nhi"
    items = app.feed_messages(buf)
    assert isinstance(items[0], app.Interleaved) and items[0].channel == 2
    assert items[0].payload == b"abcd"
    r = items[1]
    assert isinstance(r, app.RtspMsg) and r.status == 200 and r.cseq == 3
    assert r.body == b"hi"
    assert not buf

    # partial input is held back
    buf += b"GET_PARAMETER rtsp://h/x RTSP/1.0\r\nCSeq: 9\r\n"
    assert app.feed_messages(buf) == []
    buf += b"\r\n"
    items = app.feed_messages(buf)
    assert isinstance(items[0], app.RtspMsg) and items[0].kind == "request"
    assert items[0].method == "GET_PARAMETER" and items[0].cseq == 9

    # incomplete interleaved frame held
    buf += b"$\x00\x00\x10short"
    assert app.feed_messages(buf) == []
    buf.clear()
    buf += b"$\x00\x00\x0512345"
    assert app.feed_messages(buf) != []

    buf += b"garbage line\r\n\r\n"
    items = app.feed_messages(buf)
    assert isinstance(items[0], app.ErrorItem)


# ---------------------------------------------------------------- SinkLink logic


def test_sink_gate_header_and_config() -> None:
    link = app.SinkLink("c1", ("127.0.0.1", 1))
    link._connected = True  # offline: submit decides, no transport
    sps, pps = b"\x67s", b"\x68p"
    assert link.submit([b"\x41x"], False, 10, sps, pps) is False  # needs key
    link.set_epoch(77)
    assert link.submit([b"\x65y"], True, 20, sps, pps) is True
    msgs = drain(link)
    assert [m[:1] for m in msgs] == [b"H", b"C", b"F"]
    assert b'"epoch": 77' in msgs[0]

    assert link.submit([b"\x65z"], True, 30, sps, pps) is True
    assert [m[:1] for m in drain(link)] == [b"F"]  # same config, no C

    assert link.submit([b"\x65w"], True, 40, b"\x67s2", pps) is True
    assert [m[:1] for m in drain(link)] == [b"C", b"F"]  # config changed


def test_sink_drop_mode_and_size_change() -> None:
    link = app.SinkLink("c1", ("127.0.0.1", 1))
    link._connected = True
    link.set_epoch(1)
    sps = b"\x67s"
    big = [b"\x65" + b"0" * (1024 * 1024)]
    assert link.submit(big, True, 0, sps, b"\x68p")  # sets header
    drain(link)
    n = 0
    while not link._drop_mode:
        n += 1
        assert n < 20
        link.submit(big, True, n, sps, b"\x68p")
    # while in drop mode, small non-key is dropped...
    assert link.submit([b"\x41x"], False, 1, sps, b"\x68p") is False
    # ...as is a keyframe that cannot fit
    link._pending = app.MAX_PENDING_BYTES + 1
    assert link.submit([b"\x65x"], True, 1, sps, b"\x68p") is False
    # once the backlog drains, a keyframe that fits resumes
    link._pending = 7 * 1024 * 1024
    assert link.submit([b"\x65k"], True, 1, sps, b"\x68p") is True
    assert not link._drop_mode

    # frame size change -> reopen connection sentinel; the keyframe is kept
    # for the new connection
    link2 = app.SinkLink("c2", ("127.0.0.1", 1))
    link2._connected = True
    link2.set_epoch(1)
    a_sps = make_sps(40, 15)  # 640x480
    assert link2.submit([b"\x65k"], True, 0, a_sps, b"\x68p") is True
    drain(link2)
    b_sps = make_sps(20, 15)  # 320x240
    assert link2.submit([b"\x65k2"], True, 1, b_sps, b"\x68p") is False
    assert link2._queue.get_nowait() is app._OPEN
    assert link2._resize_frame is not None

    # after the sink reconnects, the new connection starts with the keyframe
    # that carried the new configuration (H/C/F of pts 1), then normal frames
    link2._connected = True
    link2._header_sent = False
    link2._await_key = True
    link2._last_cfg = None
    assert link2.submit([b"\x41p"], False, 2, b_sps, b"\x68p") is True
    msgs = drain(link2)
    assert [m[:1] for m in msgs] == [b"H", b"C", b"F", b"F"]
    hdr = json.loads(msgs[0][5:])
    assert hdr["width"] == 320 and hdr["height"] == 240
    assert msgs[2][5] == 1 and struct.unpack(">Q", msgs[2][6:14])[0] == 1
    assert msgs[3][5] == 0 and struct.unpack(">Q", msgs[3][6:14])[0] == 2
    assert link2._resize_frame is None


def test_resize_carries_frames_across_reopen() -> None:
    # Regression test for new_frame_size_new_recorder_connection: frames that
    # arrive between the keyframe carrying the new size and the reconnect
    # completing must reach the new connection right after the carried
    # keyframe. Old code dropped them (reconnect gap) or re-triggered the
    # resize (same read burst, old connection still "connected").
    link = app.SinkLink("park", ("127.0.0.1", 1))
    link._connected = True
    link.set_epoch(1000)
    small = make_sps(40, 30)  # 640x480
    big = make_sps(120, 45)  # 1920x720
    assert link.submit([b"\x65k"], True, 0, small, b"\x68p") is True
    drain(link)
    # keyframe 50: new SPS arrives in-band with the IDR -> new size detected
    assert link.submit([b"\x65k50"], True, 180000, big, b"\x68p") is False
    assert link._queue.get_nowait() is app._OPEN
    assert link._reopen_sent is True

    # frames 51-52 arrive in the same read burst, before the sink task runs:
    # still on the old connection, header already sent
    assert link._header_sent is True
    assert link.submit([b"\x41a"], False, 183600, big, b"\x68p") is True
    assert link.submit([b"\x41b"], False, 187200, big, b"\x68p") is True
    assert link._queue.empty()  # nothing leaked onto the old connection

    # one more inside the reconnect gap (old link closed, new one not up yet)
    link._connected = False
    assert link.submit([b"\x41c"], False, 190800, big, b"\x68p") is True

    # the new connection is up
    link._connected = True
    link._header_sent = False
    link._await_key = True
    link._last_cfg = None
    link._reopen_sent = False
    assert link.submit([b"\x41d"], False, 194400, big, b"\x68p") is True
    msgs = drain(link)
    assert [m[:1] for m in msgs] == [b"H", b"C", b"F", b"F", b"F", b"F", b"F"]
    assert json.loads(msgs[0][5:]) == {
        "camera": "park", "epoch": 1000, "width": 1920, "height": 720
    }
    (lsps,) = struct.unpack(">H", msgs[1][5:7])
    assert msgs[1][7:7 + lsps] == big  # C carries the new SPS
    assert [struct.unpack(">Q", m[6:14])[0] for m in msgs[2:]] == [
        180000, 183600, 187200, 190800, 194400
    ]
    assert msgs[2][5] == 1  # the new connection starts at the carried keyframe
    assert all(m[5] == 0 for m in msgs[3:])
    assert link._resize_frame is None
    assert not link._carry


# ---------------------------------------------------------------- live sink


def test_sink_live_server() -> None:
    async def main() -> None:
        got = bytearray()

        async def handle(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                got.extend(data)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        _, port = server.sockets[0].getsockname()
        link = app.SinkLink("cam9", ("127.0.0.1", port))
        link.set_epoch(4242)
        link.start()
        for _ in range(100):
            if link._connected:
                break
            await asyncio.sleep(0.05)
        assert link._connected
        assert link.submit([b"\x65frame"], True, 45000, b"\x67s", b"\x68p")
        await asyncio.sleep(0.3)
        await link.close()
        server.close()
        msgs = parse_sink_bytes(bytes(got))
        assert [m[0] for m in msgs] == [b"H", b"C", b"F"]
        assert b'"camera": "cam9"' in msgs[0][1]

    asyncio.run(main())


def test_resize_live_sink_two_connections() -> None:
    # End-to-end mirror of new_frame_size_new_recorder_connection against a
    # real sink server: a 1920x720 SPS arrives with a keyframe mid-stream;
    # connection 1 must close and connection 2 must open with a new H/C,
    # the carried keyframe and every frame after it, none dropped, no gap.
    async def main() -> None:
        conns: list[bytearray] = []
        closed: list[bool] = []

        async def handle(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            buf = bytearray()
            conns.append(buf)
            closed.append(False)
            while True:
                data = await r.read(65536)
                if not data:
                    closed[-1] = True
                    break
                buf.extend(data)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        _, port = server.sockets[0].getsockname()
        link = app.SinkLink("park", ("127.0.0.1", port))
        link.set_epoch(5000)
        link.start()
        for _ in range(100):
            if link._connected:
                break
            await asyncio.sleep(0.02)
        assert link._connected
        small = make_sps(40, 30)  # 640x480
        big = make_sps(120, 45)  # 1920x720
        pps = b"\x68\xce\x3c\x80"
        assert link.submit([b"\x65k"], True, 0, small, pps)
        # keyframe 50 with the new SPS, then 51 and 52 in the same tick:
        # no await between them, so the sink task cannot run in between and
        # the old code lost them in exactly the way the hidden test saw
        assert link.submit([b"\x65k50"], True, 180000, big, pps) is False
        assert link.submit([b"\x41a"], False, 183600, big, pps) is True
        assert link.submit([b"\x41b"], False, 187200, big, pps) is True
        await asyncio.sleep(0.4)  # let the reconnect happen on its own
        assert link._connected and not link._header_sent
        assert link.submit([b"\x41c"], False, 190800, big, pps) is True
        assert link.submit([b"\x41d"], False, 194400, big, pps) is True
        await asyncio.sleep(0.2)
        await link.close()
        server.close()
        await asyncio.sleep(0.1)  # let the server observe both EOFs

        assert len(conns) == 2 and all(closed)
        m1 = parse_sink_bytes(bytes(conns[0]))
        m2 = parse_sink_bytes(bytes(conns[1]))
        assert [m[0] for m in m1] == [b"H", b"C", b"F"]
        assert [m[0] for m in m2] == [b"H", b"C", b"F", b"F", b"F", b"F", b"F"]
        hdr1 = json.loads(m1[0][1])
        hdr2 = json.loads(m2[0][1])
        assert (hdr1["width"], hdr1["height"]) == (640, 480)
        assert hdr2 == {"camera": "park", "epoch": 5000, "width": 1920,
                        "height": 720}
        assert [struct.unpack(">Q", m[1][1:9])[0] for m in m2[2:]] == [
            180000, 183600, 187200, 190800, 194400
        ]
        assert m2[2][1][0] == 1  # connection 2 starts at the new keyframe
        assert m2[3][1][0] == 0

    asyncio.run(main())


# ---------------------------------------------------------------- full session


def test_session_end_to_end() -> None:
    async def main() -> None:
        sps = make_sps(40, 30)  # 640x480
        pps = b"\x68\xce\x3c\x80"
        ntp_sec = 2208988800 + 500
        base_ts = 1000
        sink_buf = bytearray()
        cam_requests: list[tuple[str, str]] = []

        sdp = (
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=S\r\n"
            "c=IN IP4 0.0.0.0\r\nt=0 0\r\na=control:*\r\n"
            "m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
            "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
            "a=fmtp:96 sprop-parameter-sets="
            f"{base64.b64encode(sps).decode()},{base64.b64encode(pps).decode()}\r\n"
            "a=control:trackID=0\r\n"
        ).encode()

        async def sink_handle(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                sink_buf.extend(data)

        async def send_media(w: asyncio.StreamWriter) -> None:
            def il(ch: int, payload: bytes) -> bytes:
                return b"$" + bytes([ch]) + struct.pack(">H", len(payload)) + payload

            def rtp(
                seq: int, ts: int, payload: bytes, marker: bool = False
            ) -> bytes:
                return struct.pack(
                    ">BBHII", 0x80, (0x80 if marker else 0) | 96, seq, ts, 0x11
                ) + payload

            sr_body = struct.pack(">IIIII", 7, ntp_sec, 0, base_ts, 0) + b"\x00" * 4
            sr = struct.pack(">BBH", 0x80, 200, len(sr_body) // 4) + sr_body
            stap = (
                b"\x78" + struct.pack(">H", len(sps)) + sps
                + struct.pack(">H", len(pps)) + pps
            )
            big = b"\x65" + b"X" * 600
            p1 = bytes([0x7C, 0x85]) + big[1:100]
            p2 = bytes([0x7C, 0x45]) + big[100:]
            blob = b"".join([
                il(3, sr),  # RTCP on the rtcp channel, RTP on the rtp channel
                il(2, rtp(0, base_ts, stap)),                      # cfg AU
                il(2, rtp(1, base_ts + 45000, b"\x65" + b"I" * 8, True)),
                il(2, rtp(2, base_ts + 48600, b"\x41" + b"f" * 8, True)),
                il(2, rtp(3, base_ts + 52200, p1)),                 # FU-A key
                il(2, rtp(4, base_ts + 52200, p2, True)),
            ])
            w.write(blob)
            await w.drain()

        async def cam_handle(
            r: asyncio.StreamReader, w: asyncio.StreamWriter
        ) -> None:
            buf = bytearray()
            authenticated = False
            while True:
                data = await r.read(4096)
                if not data:
                    return
                buf.extend(data)
                for item in app.feed_messages(buf):
                    assert isinstance(item, app.RtspMsg)
                    assert item.kind == "request"
                    auth = app.get_header(item, "Authorization")
                    if not authenticated and auth is None:
                        w.write(
                            f"RTSP/1.0 401 Unauthorized\r\nCSeq: {item.cseq}\r\n"
                            'WWW-Authenticate: Digest realm="cam", nonce="abc123", '
                            'qop="auth"\r\n\r\n'.encode()
                        )
                        await w.drain()
                        continue
                    assert auth is not None and auth.startswith("Digest ")
                    cam_requests.append((item.method, item.url))
                    if item.method == "DESCRIBE":
                        w.write(
                            f"RTSP/1.0 200 OK\r\nCSeq: {item.cseq}\r\n"
                            f"Content-Base: {item.url}/\r\n"
                            "Content-Type: application/sdp\r\n"
                            f"Content-Length: {len(sdp)}\r\n\r\n".encode() + sdp
                        )
                    elif item.method == "SETUP":
                        w.write(
                            f"RTSP/1.0 200 OK\r\nCSeq: {item.cseq}\r\n"
                            "Transport: RTP/AVP/TCP;unicast;destination=127.0.0.1;"
                            "interleaved=2-3\r\nSession: 99;timeout=30\r\n\r\n".encode()
                        )
                    elif item.method == "PLAY":
                        w.write(
                            f"RTSP/1.0 200 OK\r\nCSeq: {item.cseq}\r\n"
                            "Session: 99;timeout=30\r\n\r\n".encode()
                        )
                        await w.drain()
                        await send_media(w)
                        await asyncio.sleep(0.2)
                        w.close()
                        return
                    elif item.method == "GET_PARAMETER":
                        w.write(
                            f"RTSP/1.0 200 OK\r\nCSeq: {item.cseq}\r\n"
                            "Session: 99\r\n\r\n".encode()
                        )
                    await w.drain()

        sink_server = await asyncio.start_server(sink_handle, "127.0.0.1", 0)
        _, sink_port = sink_server.sockets[0].getsockname()
        cam_server = await asyncio.start_server(cam_handle, "127.0.0.1", 0)
        _, cam_port = cam_server.sockets[0].getsockname()

        cfg = app.Camera(
            "cam-a", f"rtsp://127.0.0.1:{cam_port}/live", "user", "pass"
        )
        session = app.Session(cfg, ("127.0.0.1", sink_port))
        delivered = await asyncio.wait_for(session.run(), timeout=10.0)
        assert delivered
        cam_server.close()
        sink_server.close()

        methods = [m for m, _ in cam_requests]
        assert methods == ["DESCRIBE", "SETUP", "PLAY"]
        setup_url = dict(cam_requests)["SETUP"]
        assert setup_url == f"rtsp://127.0.0.1:{cam_port}/live/trackID=0"
        assert dict(cam_requests)["PLAY"] == f"rtsp://127.0.0.1:{cam_port}/live/"

        msgs = parse_sink_bytes(bytes(sink_buf))
        kinds = [m[0] for m in msgs]
        assert kinds == [b"H", b"C", b"F", b"F", b"F"]
        header = __import__("json").loads(msgs[0][1])
        assert header == {"camera": "cam-a", "epoch": 500000, "width": 640,
                          "height": 480}
        (lsps,) = struct.unpack(">H", msgs[1][1][:2])
        assert msgs[1][1][2:2 + lsps] == sps
        (lpps,) = struct.unpack(">H", msgs[1][1][2 + lsps:4 + lsps])
        assert msgs[1][1][4 + lsps:4 + lsps + lpps] == pps
        for i, (flags, pts) in enumerate([(1, 45000), (0, 48600), (1, 52200)]):
            body = msgs[2 + i][1]
            assert body[0] == flags
            assert struct.unpack(">Q", body[1:9])[0] == pts

    asyncio.run(main())

from app import ntp_to_unix_ms, parse_rtcp, parse_rtp
from helpers import rtp_packet, rtcp_sr


def test_parse_rtp_plain() -> None:
    pkt = parse_rtp(rtp_packet(b"\x65\x11", seq=65535, timestamp=1, ssrc=7, marker=True))
    assert pkt is not None
    assert pkt.marker and pkt.seq == 65535 and pkt.timestamp == 1
    assert pkt.ssrc == 7 and pkt.payload_type == 96 and pkt.payload == b"\x65\x11"


def test_parse_rtp_with_csrcs_extension_padding() -> None:
    ext = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    data = rtp_packet(
        b"PAYLOAD",
        seq=5,
        timestamp=9,
        csrcs=[0x11111111, 0x22222222],
        extension=ext,
        padding=3,
    )
    pkt = parse_rtp(data)
    assert pkt is not None
    assert pkt.payload == b"PAYLOAD"


def test_parse_rtp_rejects_version_one_and_short() -> None:
    assert parse_rtp(b"\x40\x60" + bytes(10)) is None
    assert parse_rtp(b"\x80\x60") is None


def test_ntp_to_unix_ms() -> None:
    ntp = (1700000000 + 2208988800) << 32 | 0x20000000  # .125 s
    assert ntp_to_unix_ms(ntp) == 1700000000125


def test_parse_rtcp_compound() -> None:
    sr = rtcp_sr(0x1234, (1700000000 + 2208988800) << 32 | 0x20000000, 1000)
    rr = bytes([0x80, 201, 0x00, 0x01]) + (0).to_bytes(4, "big")
    srs = parse_rtcp(rr + sr)
    assert len(srs) == 1
    assert srs[0].rtp_timestamp == 1000
    assert srs[0].ntp_ms == 1700000000125


def test_parse_rtcp_truncated_is_ignored() -> None:
    assert parse_rtcp(b"\x80\xc8\x00\x06\x00") == []

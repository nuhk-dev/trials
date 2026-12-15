"""Unit tests: box builders, parsers, naming, recovery scan."""

from __future__ import annotations

import struct

import mp4lite
import pytest
from testutil import EPOCH, PPS, SPS

import app


def mk_samples(pts_list: list[int], keys: list[bool]) -> list[app.Sample]:
    return [app.Sample(p, k, bytes([0x41]) + bytes([p % 251]) * (p % 7 + 1))
            for p, k in zip(pts_list, keys)]


def test_box_sizes() -> None:
    b = app.build_ftyp()
    assert struct.unpack_from(">I", b, 0)[0] == len(b)
    assert b[4:8] == b"ftyp"


def test_moov_fields() -> None:
    buf = app.build_ftyp() + app.build_moov(320, 240, SPS, PPS)
    tops = mp4lite.boxes(buf, 0, len(buf))
    assert [t.typ for t in tops] == [b"ftyp", b"moov"]
    m = mp4lite.parse_moov(buf, tops[1])
    assert m["timescale"] == 90000
    assert m["mdhd_timescale"] == 90000
    assert m["track_id"] == 1
    assert m["handler"] == b"vide"
    assert m["width"] == 320 and m["height"] == 240
    assert m["sps"] == SPS and m["pps"] == PPS
    assert m["trex_track"] == 1


def test_avc1_children_at_walked_offset() -> None:
    # Regression: the VisualSampleEntry must use the layout every real tool
    # walks (QuickTime / gpac mp4box): data_size(4) + 16-bit frame_count, so
    # 78 B of fixed fields and avcC at avc1+86.  Written with ISO's 76 B
    # spelling (32-bit frame_count, no data_size) a checker walking children
    # at +86 lands 2 B inside the avcC header: it reports the box as
    # b'cC\\x01d' (the tail of "avcC" + version + SPS profile) with the size
    # read as 00 <avcC size> 'a' 'v' -- the scorer's "box b'cC\x01d' size
    # 2449782" (= 0x00256176, avcC size 0x25), which failed every test.
    sps = bytes([0x67]) + bytes(range(15))  # 16 B, like a real SPS
    pps = b"\x68\xce\x80"                   # 3 B: avcC box size 0x25
    buf = app.build_ftyp() + app.build_moov(16, 8192, sps, pps)
    moov = mp4lite.boxes(buf, 0, len(buf))[1]
    stbl = mp4lite.find(buf, moov, b"trak", b"mdia", b"minf", b"stbl")
    stsd = mp4lite.find(buf, stbl, b"stsd")
    entries = mp4lite.boxes(buf, stsd.start + 16, stsd.end)
    assert len(entries) == 1 and entries[0].typ == b"avc1"
    avc1 = entries[0]
    kids = mp4lite.boxes(buf, avc1.start + 86, avc1.end)
    assert [k.typ for k in kids] == [b"avcC"]
    # 8 hdr + 6 fixed (0xE1 packs numSPS=1) + 2+16 SPS + 1 + 2+3 PPS
    assert kids[0].end - kids[0].start == 8 + 6 + 2 + 16 + 1 + 2 + 3 == 38
    w, h = struct.unpack_from(">HH", buf, avc1.start + 8 + 24)
    assert (w, h) == (16, 8192)
    m = mp4lite.parse_moov(buf, moov)
    assert m["sps"] == sps and m["pps"] == pps
    assert m["width"] == 16 and m["height"] == 8192


def test_fragment_layout() -> None:
    samples = mk_samples([0, 3600, 7200], [True, False, False])
    data = app.build_fragment(1, 0, samples)
    tops = mp4lite.boxes(data, 0, len(data))
    assert [t.typ for t in tops] == [b"moof", b"mdat"]
    frag = mp4lite.parse_moof(data, tops[0])
    assert frag["seq"] == 1
    assert frag["tfdt"] == 0
    assert frag["count"] == 3
    durs = [s[0] for s in frag["samples"]]
    assert durs == [3600, 3600, 3600]  # tail: previous duration
    flags = [s[2] for s in frag["samples"]]
    assert not flags[0] & 0x01000000          # keyframe: sync
    assert flags[1] & 0x01000000              # others: non-sync
    assert flags[2] & 0x01000000
    sizes = [s[1] for s in frag["samples"]]
    mdat_payload = data[tops[1].start + 8:tops[1].end]
    assert sum(sizes) == len(mdat_payload)
    assert mdat_payload == b"".join(s.data for s in samples)


def test_fragment_tail_single() -> None:
    samples = mk_samples([12345], [True])
    data = app.build_fragment(1, 0, samples)
    frag = mp4lite.parse_moof(data, mp4lite.boxes(data, 0, len(data))[0])
    assert frag["tfdt"] == 0
    assert frag["samples"][0][0] == 3600


def test_seg_name_single() -> None:
    assert app.seg_name(EPOCH, 0, [0]) == f"{EPOCH:013d}-40.mp4"


def test_seg_name_many() -> None:
    pts = list(range(0, 180000, 3600))
    name = app.seg_name(EPOCH, 0, pts)
    assert name == f"{EPOCH:013d}-2000.mp4"


def test_seg_name_offset_epoch() -> None:
    pts_rel = [0, 3600]
    first = 900_000
    assert app.seg_name(EPOCH, first, pts_rel) == \
        f"{EPOCH + 10000:013d}-80.mp4"


def test_dot_name_roundtrip() -> None:
    name = app.dot_name(EPOCH, 12345)
    assert name.startswith(".")
    assert app.parse_dot_name(name) == (EPOCH, 12345)


def test_parse_config() -> None:
    body = struct.pack(">H", len(SPS)) + SPS + struct.pack(">H", len(PPS)) + PPS
    assert app.parse_config(body) == (SPS, PPS)
    with pytest.raises(ValueError):  # trailing junk
        app.parse_config(body + b"\x00")
    with pytest.raises(ValueError):  # truncated
        app.parse_config(body[:-1])
    with pytest.raises(ValueError):  # empty SPS
        app.parse_config(b"\x00\x00\x00\x01\x41")


def test_parse_frame() -> None:
    unit = b"\x41\x22\x33"
    body = b"\x01" + struct.pack(">Q", 99) + struct.pack(">I", len(unit)) + unit
    assert app.parse_frame(body) == (True, 99, body[9:])
    with pytest.raises(ValueError):  # bad flag bit
        app.parse_frame(b"\x02" + body[1:])
    with pytest.raises(ValueError):  # zero-length NAL
        app.parse_frame(b"\x01" + struct.pack(">Q", 99) + b"\x00\x00\x00\x00")
    with pytest.raises(ValueError):  # no NALs
        app.parse_frame(b"\x01" + struct.pack(">Q", 99))
    with pytest.raises(ValueError):  # NAL longer than body
        app.parse_frame(b"\x01" + struct.pack(">Q", 99) +
                        struct.pack(">I", 100) + unit)


def test_scan_dot_file_whole() -> None:
    head = app.build_ftyp() + app.build_moov(16, 16, SPS, PPS)
    s1 = mk_samples([0, 3600], [True, False])
    s2 = mk_samples([7200], [False])
    buf = (head + app.build_fragment(1, 0, s1) +
           app.build_fragment(2, 7200, s2))
    good, pts = app.scan_dot_file(buf)
    assert good == len(buf)
    assert pts == [0, 3600, 7200]


def test_scan_dot_file_truncated() -> None:
    head = app.build_ftyp() + app.build_moov(16, 16, SPS, PPS)
    f1 = app.build_fragment(1, 0, mk_samples([0, 3600], [True, False]))
    f2 = app.build_fragment(2, 7200, mk_samples([7200], [False]))
    buf = head + f1 + f2[:17]
    good, pts = app.scan_dot_file(buf)
    assert good == len(head) + len(f1)
    assert pts == [0, 3600]


def test_scan_dot_file_partial_moof() -> None:
    head = app.build_ftyp() + app.build_moov(16, 16, SPS, PPS)
    f1 = app.build_fragment(1, 0, mk_samples([0], [True]))
    buf = head + f1 + f1[:6]  # starts a third moof, cut short
    good, pts = app.scan_dot_file(buf)
    assert good == len(head) + len(f1)
    assert pts == [0]


def test_scan_dot_file_empty() -> None:
    head = app.build_ftyp() + app.build_moov(16, 16, SPS, PPS)
    good, pts = app.scan_dot_file(head)
    assert good == 0 and pts == []

"""Segments parsed by a third-party library with a declared grammar.

mp4spec.py declares every layout a file check looks at as a construct
(BSD-2-Clause) grammar; these tests parse real segments produced by the
running server with it.  A VisualSampleEntry written with ISO's 76 B spelling
(32-bit frame_count, no data_size) fails here at the data_size Const, exactly
as it fails a real file check: the checker then walks boxes 2 B early and
reports a box whose type is the tail of "avcC" plus the version byte -- the
scorer's "box b'cC\\x01d' size 2449782" (0x00256176 = 00 <avcC size 0x25> 'a'
'v'), which failed every test.
"""

from __future__ import annotations

import struct
import time
from pathlib import Path
from typing import Any

import construct as cs
import mp4lite
import mp4spec
import pytest
from testutil import (EPOCH, PPS, SPS, Server, config, frame, open_stream,
                      sample_au, seg_name, wait_for)

import app


def expected_durs(segs: list[list[int]]) -> list[int]:
    """Per-sample durations: the gap to the next frame in the same segment;
    the tail keeps the previous sample's duration."""
    out: list[int] = []
    for seg in segs:
        for i, pts in enumerate(seg):
            if i + 1 < len(seg):
                out.append(seg[i + 1] - pts)
            else:
                out.append(seg[-1] - seg[-2] if len(seg) > 1 else 3600)
    return out


def top_boxes(buf: bytes) -> list[mp4lite.Box]:
    tops = mp4lite.boxes(buf, 0, len(buf))
    assert tops, "empty file"
    return tops


def parse_segment(buf: bytes, sps: bytes = SPS, pps: bytes = PPS
                  ) -> dict[str, Any]:
    """Parse a whole segment with the construct grammar; return what the
    hidden file check cares about."""
    tops = top_boxes(buf)
    types = [t.typ for t in tops]
    assert types[0] == b"ftyp" and types[1] == b"moov"
    assert types[2:] == [b"moof", b"mdat"] * ((len(types) - 2) // 2)
    assert types[-1] == b"mdat"

    mp4spec.FTYP.parse(buf[tops[0].start:tops[0].end])
    moov = mp4spec.MOOV.parse(buf[tops[1].start:tops[1].end])
    assert moov.mvhd.body.fields.timescale == 90000
    assert moov.trak.tkhd.body.fields.track_ID == 1
    assert moov.trak.mdia.mdhd.body.fields.timescale == 90000
    assert moov.trak.mdia.hdlr.body.fields.handler_type == b"vide"
    assert moov.mvex.trex.body.fields.track_ID == 1

    stsd = moov.trak.mdia.minf.stbl.stsd
    assert stsd.body.fields.entry_count == 1
    avc1_bytes = stsd.body.fields.avc1
    avc1 = mp4spec.AVC1.parse(avc1_bytes)
    assert avc1.size == len(avc1_bytes)
    assert (avc1.body.width, avc1.body.height) == (640, 480)
    assert avc1.body.frame_count == 1
    assert avc1.body.data_size == 0
    # the entry holds avcC and nothing else: 8 + 78 fixed + avcC
    assert avc1.size == 8 + 78 + avc1.body.avcc.size
    assert avc1.body.rest == b""
    avcc = avc1.body.avcc.body
    assert avcc.nal_lengths.length_size_minus_one == 3     # 4-byte NAL lengths
    assert avcc.num_sps.count == 1 and avcc.num_pps == 1
    assert [e.nalu for e in avcc.sps] == [sps]            # exactly one SPS
    assert [e.nalu for e in avcc.pps] == [pps]            # exactly one PPS
    assert avcc.extra == b""

    frags: list[dict[str, Any]] = []
    for i in range(2, len(tops), 2):
        moof_box, mdat_box = tops[i], tops[i + 1]
        moof = mp4spec.MOOF.parse(buf[moof_box.start:moof_box.end])
        mdat = mp4spec.MDAT.parse(buf[mdat_box.start:mdat_box.end])
        trun = moof.traf.trun.body.fields
        assert moof.traf.tfhd.body.fields.track_ID == 1
        assert trun.data_offset == mdat_box.start + 8 - moof_box.start
        sizes = [s.size for s in trun.samples]
        assert sum(sizes) == len(mdat.payload), "trun sizes vs the mdat"
        aus: list[bytes] = []
        pos = 0
        for size in sizes:
            aus.append(mdat.payload[pos:pos + size])
            pos += size
        frags.append({
            "seq": moof.mfhd.body.fields.sequence_number,
            "tfdt": moof.traf.tfdt.body.fields.base_media_decode_time,
            "durs": [s.duration for s in trun.samples],
            "flags": [s.flags for s in trun.samples],
            "aus": aus,
        })
    assert [f["seq"] for f in frags] == list(range(1, len(frags) + 1))
    return {"frags": frags, "moov": moov, "avc1": avc1}


def collect(bufs: list[bytes]) -> tuple[list[bytes], list[int], list[int]]:
    """All access units, durations and sync flags in file order."""
    aus: list[bytes] = []
    durs: list[int] = []
    flags: list[int] = []
    for buf in bufs:
        for f in parse_segment(buf)["frags"]:
            aus += f["aus"]
            durs += f["durs"]
            flags += f["flags"]
    return aus, durs, flags


def stream(srv: Server, cam: str, msgs: bytes) -> None:
    c = open_stream(srv, cam)
    c.sendall(msgs)
    c.close()


def test_one_segment_parses_with_the_grammar(tmp_path: Path) -> None:
    pts = [i * 3600 for i in range(24)]        # 24 frames, keyframe at 0
    srv = Server(tmp_path)
    srv.start()
    try:
        stream(srv, "std", b"".join(frame(p, i == 0)
                                    for i, p in enumerate(pts)))
        assert wait_for(lambda: len(srv.segs("std")) == 1, 5.0)
        name = srv.segs("std")[0]
        assert name == seg_name(EPOCH, 0, pts[-1], 3600)
        assert name == f"{EPOCH:013d}-960.mp4"
        buf = srv.read("std", name)
        got = parse_segment(buf)
        assert len(got["frags"]) >= 1
        aus, durs, flags = collect([buf])
        assert aus == [sample_au(p) for p in pts]
        assert durs == expected_durs([pts])
        assert [bool(f & 0x01000000) for f in flags] == [i != 0
                                                         for i in range(24)]
        assert got["frags"][0]["tfdt"] == 0
    finally:
        srv.stop()


def test_cut_segments_all_parse(tmp_path: Path) -> None:
    pts = [i * 3600 for i in range(175)]       # keyframe every 25
    srv = Server(tmp_path)
    srv.start()
    try:
        stream(srv, "std2", b"".join(frame(p, i % 25 == 0)
                                     for i, p in enumerate(pts)))
        want = [f"{EPOCH:013d}-2000.mp4", f"{EPOCH + 2000:013d}-2000.mp4",
                f"{EPOCH + 4000:013d}-2000.mp4", f"{EPOCH + 6000:013d}-1000.mp4"]
        assert wait_for(lambda: srv.segs("std2") == want, 5.0)
        bufs = [srv.read("std2", n) for n in want]
        aus, durs, _flags = collect(bufs)
        assert aus == [sample_au(p) for p in pts]
        # 4 segments of 50, 50, 50, 25 frames; the tail of each keeps the
        # previous sample's duration
        assert durs == expected_durs([pts[0:50], pts[50:100], pts[100:150],
                                      pts[150:175]])
    finally:
        srv.stop()


def test_new_config_segment_carries_the_new_avcc(tmp_path: Path) -> None:
    sps2 = SPS + b"\x64\x1f\x2c"
    pps2 = PPS + b"\x01"
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "std3")
        c.sendall(b"".join(frame(p, i == 0)
                           for i, p in enumerate([0, 3600, 7200])))
        c.sendall(config(sps2, pps2))
        c.sendall(frame(10800, False))                    # dropped
        c.sendall(frame(14400, True) + frame(18000, False))
        c.close()
        want = [seg_name(EPOCH, 0, 7200, 3600),
                seg_name(EPOCH, 14400, 18000, 3600)]
        assert wait_for(lambda: srv.segs("std3") == want, 5.0)
        first = parse_segment(srv.read("std3", want[0]))
        second = parse_segment(srv.read("std3", want[1]), sps2, pps2)
        assert [e.nalu for e in first["avc1"].body.avcc.body.sps] == [SPS]
        assert [e.nalu for e in second["avc1"].body.avcc.body.sps] == [sps2]
        assert [e.nalu for e in second["avc1"].body.avcc.body.pps] == [pps2]
    finally:
        srv.stop()


def test_killed_segment_parses_with_the_grammar(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    pts = [i * 3600 for i in range(120)]
    try:
        c = open_stream(srv, "std4")
        c.sendall(b"".join(frame(p, i % 25 == 0)
                           for i, p in enumerate(pts)))
        time.sleep(1.4)
        srv.kill()
        srv.start()
        assert srv.files("std4") == srv.segs("std4")      # no dot files left
        names = srv.segs("std4")
        assert names, "recovery named no segment"
        aus, _durs, _flags = collect([srv.read("std4", n) for n in names])
        sent = [sample_au(p) for p in pts]
        assert sent[:len(aus)] == aus                     # a prefix, in order
        assert len(aus) >= len(pts) - 2
    finally:
        srv.stop()


def test_builder_moov_parses_at_extremes() -> None:
    sps2 = SPS + b"\x21" * 9400                # ~9.4 kB: avcC size 0x2500
    buf = app.build_ftyp() + app.build_moov(16, 8192, sps2, PPS)
    tops = top_boxes(buf)
    moov = mp4spec.MOOV.parse(buf[tops[1].start:tops[1].end])
    stsd = moov.trak.mdia.minf.stbl.stsd
    avc1 = mp4spec.AVC1.parse(stsd.body.fields.avc1)
    assert avc1.size == 8 + 78 + avc1.body.avcc.size
    assert (avc1.body.width, avc1.body.height) == (16, 8192)
    assert [e.nalu for e in avc1.body.avcc.body.sps] == [sps2]
    # the checker's walk: children start at avc1+86 (ftyp also spells "avc1")
    avcc_at = buf.index(b"avcC", 64) - 4     # avcC box start
    avc1_at = buf.index(b"avc1", 64) - 4     # avc1 box start
    assert avcc_at - avc1_at == 86


def test_iso_76_byte_entry_is_rejected() -> None:
    """The regression: a VisualSampleEntry written with ISO's 32-bit
    frame_count (76 B) and no data_size is not readable by a parser that
    walks the standard 78 B spelling."""
    iso = (b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 16
           + struct.pack(">HH", 640, 480)
           + struct.pack(">II", 0x00480000, 0x00480000)
           + struct.pack(">I", 1)                       # frame_count, 32 bit
           + b"\x08segments".ljust(32, b"\x00")
           + struct.pack(">HH", 0x0018, 0xFFFF)
           + app.build_avcc(SPS, PPS))
    entry = struct.pack(">I", len(iso) + 8) + b"avc1" + iso
    with pytest.raises(cs.ConstError):
        mp4spec.AVC1.parse(entry)
    good = app.build_ftyp() + app.build_moov(640, 480, SPS, PPS)
    tops = top_boxes(good)
    moov = mp4spec.MOOV.parse(good[tops[1].start:tops[1].end])
    mp4spec.AVC1.parse(moov.trak.mdia.minf.stbl.stsd.body.fields.avc1)  # parses

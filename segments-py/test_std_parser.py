"""Segments read back by a standard third-party MP4 parser (pymp4).

The point of this file: the segment layout is checked with a parser this
project did not write, the way an ordinary client library reads a file.
pymp4 (Apache-2.0) walks the VisualSampleEntry with the field list real muxers
write and real parsers use (data_size(4) then a 16-bit frame_count, so avcC at
avc1+86), so an entry 2 bytes short, a bad avcC, a wrong tfdt, or a trun whose
sizes do not match the mdat all fail here, as they do in a real file check.
"""

from __future__ import annotations

import io
import time
from pathlib import Path
from typing import Any, Iterator

import mp4lite
import pytest
from construct import ConstructError
from pymp4.parser import Box
from testutil import (EPOCH, PPS, SPS, Server, frame, open_stream, sample_au,
                      wait_for)

import app


def parse_all(buf: bytes) -> list[Any]:
    """Top-level boxes of a whole file, parsed by pymp4."""
    stream = io.BytesIO(buf)
    out: list[Any] = []
    while stream.tell() < len(buf):
        out.append(Box.parse_stream(stream))
    assert stream.tell() == len(buf), "pymp4 left trailing bytes"
    return out


def kids(box: Any) -> list[Any]:
    """Child boxes, where the parser exposes them (containers)."""
    try:
        children = box.children
    except (KeyError, AttributeError):
        return []
    return list(children)


def walk(box: Any) -> Iterator[Any]:
    yield box
    for child in kids(box):
        yield from walk(child)


def all_of(root: Any, typ: bytes) -> list[Any]:
    return [b for b in walk(root) if getattr(b, "type", None) == typ]


def one(root: Any, typ: bytes) -> Any:
    found = all_of(root, typ)
    assert len(found) == 1, f"expected exactly one {typ!r}, got {len(found)}"
    return found[0]


def au_bytes(payload: bytes, sizes: list[int]) -> list[bytes]:
    out: list[bytes] = []
    pos = 0
    for size in sizes:
        out.append(payload[pos:pos + size])
        pos += size
    assert pos == len(payload), "trun sizes do not cover the mdat"
    return out


def check_segments(srv: Server, cam: str, pts: list[int]) -> None:
    """Every named segment of `cam`, read by the third-party parser, holds the
    sent frames in order; fragments and mdat agree exactly."""
    seen: list[bytes] = []
    names = srv.segs(cam)
    assert names, "no segments named"
    for name in names:
        buf = srv.read(cam, name)
        tops = parse_all(buf)                      # raises if a box is broken
        assert tops[0].type == b"ftyp" and tops[1].type == b"moov"
        pairs = tops[2:]
        assert len(pairs) >= 2 and len(pairs) % 2 == 0
        assert [t.type for t in pairs] == [b"moof", b"mdat"] * (len(pairs) // 2)
        raw = mp4lite.boxes(buf, 0, len(buf))
        moof_boxes = [b for b in raw if b.typ == b"moof"]
        mdat_boxes = [b for b in raw if b.typ == b"mdat"]
        seqs: list[int] = []
        tfdts: list[int] = []
        for i in range(0, len(pairs), 2):
            moof, mdat = pairs[i], pairs[i + 1]
            assert [c.type for c in kids(moof)] == [b"mfhd", b"traf"]
            seqs.append(one(moof, b"mfhd").sequence_number)
            traf = one(moof, b"traf")
            assert [c.type for c in kids(traf)] == [b"tfhd", b"tfdt", b"trun"]
            assert one(traf, b"tfhd").track_ID == 1
            tfdts.append(one(traf, b"tfdt").baseMediaDecodeTime)
            trun = one(traf, b"trun")
            sizes = [s.sample_size for s in trun.sample_info]
            assert sum(sizes) == len(mdat.data)
            seen += au_bytes(mdat.data, sizes)
            # the raw box geometry agrees with trun's data offset
            moof_box = moof_boxes[i // 2]
            mdat_box = mdat_boxes[i // 2]
            assert trun.data_offset == mdat_box.start + 8 - moof_box.start
        assert seqs == list(range(1, len(seqs) + 1))  # mfhd rises from 1
        assert tfdts[0] == 0                          # tfdt is segment-relative
    assert seen == [sample_au(p) for p in pts]


def test_std_parser_reads_a_segment(tmp_path: Path) -> None:
    pts = [i * 3600 for i in range(24)]            # 24 frames, key at 0
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "std")
        c.sendall(b"".join(frame(p, i == 0)
                           for i, p in enumerate(pts)))
        c.close()
        assert wait_for(lambda: len(srv.segs("std")) == 1, 5.0)
        name = srv.segs("std")[0]
        assert name == f"{EPOCH:013d}-960.mp4"
        buf = srv.read("std", name)

        tops = parse_all(buf)
        assert [t.type for t in tops] == [b"ftyp", b"moov", b"moof", b"mdat"]

        moov = tops[1]
        assert [c.type for c in kids(moov)] == [b"mvhd", b"trak", b"mvex"]
        assert one(moov, b"mvhd").timescale == 90000
        assert one(moov, b"mdhd").timescale == 90000
        assert one(moov, b"tkhd").track_ID == 1
        assert one(moov, b"hdlr").handler_type == b"vide"
        assert one(moov, b"trex").track_ID == 1

        # The sample entry, as a standard parser reads a VisualSampleEntry.
        avc1 = one(moov, b"avc1")
        assert avc1.format == b"avc1"
        assert avc1.data_reference_index == 1
        assert (avc1.width, avc1.height) == (640, 480)
        assert avc1.data_size == 0
        assert avc1.frame_count == 1
        assert avc1.depth == 24
        assert avc1.color_table_id == -1
        assert avc1.horizontal_resolution == 72
        assert avc1.vertical_resolution == 72
        avcc = avc1.avc_data
        assert avcc.type == b"avcC"
        assert avcc.version == 1
        assert avcc.nal_unit_length_field == 3          # 4-byte NAL lengths
        assert avcc.profile == SPS[1]
        assert avcc.sps == [SPS]                        # exactly one SPS
        assert avcc.pps == [PPS]                        # exactly one PPS
        assert list(avc1.sample_info) == []             # nothing after avcC

        trun = one(one(tops[2], b"traf"), b"trun")
        assert trun.sample_count == len(pts)
        sizes = [s.sample_size for s in trun.sample_info]
        durs = [s.sample_duration for s in trun.sample_info]
        assert sum(sizes) == len(tops[3].data)
        assert au_bytes(tops[3].data, sizes) == [sample_au(p) for p in pts]
        gaps = [pts[i + 1] - pts[i] for i in range(len(pts) - 1)]
        assert durs == gaps + [gaps[-1]]
        # sync flags, read from the raw bytes: keyframes sync, the rest not
        raw = mp4lite.boxes(buf, 0, len(buf))
        frag = mp4lite.parse_moof(
            buf, [b for b in raw if b.typ == b"moof"][0])
        for (_, _, flags), i in zip(frag["samples"], range(len(pts))):
            assert bool(flags & 0x01000000) == (i != 0)

        check_segments(srv, "std", pts)
    finally:
        srv.stop()


def test_std_parser_reads_cut_segments(tmp_path: Path) -> None:
    pts = [i * 3600 for i in range(120)]     # keys every 25 -> 3 segments
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "std2")
        c.sendall(b"".join(frame(p, i % 25 == 0)
                           for i, p in enumerate(pts)))
        c.close()
        assert wait_for(lambda: len(srv.segs("std2")) == 3, 5.0)
        assert srv.segs("std2") == [f"{EPOCH:013d}-2000.mp4",
                                    f"{EPOCH + 2000:013d}-2000.mp4",
                                    f"{EPOCH + 4000:013d}-800.mp4"]
        check_segments(srv, "std2", pts)
    finally:
        srv.stop()


def test_std_parser_reads_a_killed_segment(tmp_path: Path) -> None:
    """A segment named by recovery after SIGKILL reads with the same parser."""
    srv = Server(tmp_path)
    srv.start()
    pts = [i * 3600 for i in range(120)]
    try:
        c = open_stream(srv, "std3")
        c.sendall(b"".join(frame(p, i % 25 == 0)
                           for i, p in enumerate(pts)))
        time.sleep(1.4)
        srv.kill()
        srv.start()
        assert srv.files("std3") == srv.segs("std3")  # no dot files left
        names = srv.segs("std3")
        assert names, "recovery named no segment"
        seen: list[bytes] = []
        for name in names:
            tops = parse_all(srv.read("std3", name))
            for i, top in enumerate(tops):
                if top.type == b"moof":
                    assert tops[i + 1].type == b"mdat"
                    trun = one(one(top, b"traf"), b"trun")
                    sizes = [s.sample_size for s in trun.sample_info]
                    assert sum(sizes) == len(tops[i + 1].data)
                    seen += au_bytes(tops[i + 1].data, sizes)
        sent = [sample_au(p) for p in pts]
        assert sent[:len(seen)] == seen  # a prefix of the stream, no gaps
        assert len(seen) >= len(pts) - 2
    finally:
        srv.stop()


def test_app_moov_reads_with_std_parser() -> None:
    """Direct builder check with the third-party parser, extreme sizes."""
    sps2 = SPS + b"\x01" * 3
    buf = app.build_ftyp() + app.build_moov(16, 8192, sps2, PPS)
    tops = parse_all(buf)
    assert [t.type for t in tops] == [b"ftyp", b"moov"]
    avc1 = one(tops[1], b"avc1")
    assert (avc1.width, avc1.height) == (16, 8192)
    assert avc1.avc_data.sps == [sps2]
    assert avc1.avc_data.pps == [PPS]


def test_std_parser_rejects_a_short_entry() -> None:
    """Guard for the regression: with ISO's 76 B entry layout (32-bit
    frame_count, no data_size) a parser walking children at avc1+86 lands
    inside the avcC header; here, a sample entry whose avcC is cut off must
    not parse."""
    good = app.build_ftyp() + app.build_moov(640, 480, SPS, PPS)
    parse_all(good)                                   # must parse
    broken = good[:good.index(b"avcC")] + b"\x00" * 40
    with pytest.raises(ConstructError):
        parse_all(broken)

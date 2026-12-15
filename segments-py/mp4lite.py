"""A minimal MP4 box reader, used only by the tests."""

from __future__ import annotations

import struct
from typing import NamedTuple


class Box(NamedTuple):
    typ: bytes
    start: int
    end: int


def boxes(buf: bytes, start: int, end: int) -> list[Box]:
    """Direct child boxes of the region (start, end); asserts it is intact."""
    out: list[Box] = []
    pos = start
    while pos + 8 <= end:
        size = struct.unpack_from(">I", buf, pos)[0]
        typ = buf[pos + 4:pos + 8]
        assert size >= 8, f"bad box size {size} at {pos}"
        assert pos + size <= end, f"truncated box {typ!r} at {pos}"
        out.append(Box(typ, pos, pos + size))
        pos += size
    assert pos == end, "trailing bytes at end of box region"
    return out


def kids(buf: bytes, b: Box) -> list[Box]:
    return boxes(buf, b.start + 8, b.end)


def find(buf: bytes, b: Box, *path: bytes) -> Box:
    cur = b
    for want in path:
        found = [x for x in kids(buf, cur) if x.typ == want]
        assert found, f"no {want!r} under {cur.typ!r}"
        cur = found[0]
    return cur


def fullhdr(buf: bytes, b: Box) -> tuple[int, int]:
    return buf[b.start + 8], int.from_bytes(buf[b.start + 9:b.start + 12],
                                            "big")


def parse_trun(buf: bytes, b: Box) -> tuple[int, list[tuple[int, int, int]]]:
    ver, flags = fullhdr(buf, b)
    p = b.start + 12
    if ver == 1:
        p += 4
    count = struct.unpack_from(">I", buf, p)[0]
    p += 4
    data_offset = None
    if flags & 0x01:
        data_offset = struct.unpack_from(">I", buf, p)[0]
        p += 4
    if flags & 0x04:
        p += 4
    samples: list[tuple[int, int, int]] = []
    for _ in range(count):
        dur = struct.unpack_from(">I", buf, p)[0] if flags & 0x100 else 0
        size = struct.unpack_from(">I", buf, p + 4)[0] if flags & 0x200 else 0
        fl = struct.unpack_from(">I", buf, p + 8)[0] if flags & 0x400 else 0
        samples.append((dur, size, fl))
        p += 12
    return count, samples


def parse_moof(buf: bytes, b: Box) -> dict:
    """seq, tfdt, trun samples; asserts mfhd/traf with tfhd,tfdt,trun only."""
    assert [x.typ for x in kids(buf, b)] == [b"mfhd", b"traf"]
    mfhd = find(buf, b, b"mfhd")
    seq = struct.unpack_from(">I", buf, mfhd.start + 12)[0]
    traf = find(buf, b, b"traf")
    assert [x.typ for x in kids(buf, traf)] == [b"tfhd", b"tfdt", b"trun"]
    tfdt_b = find(buf, traf, b"tfdt")
    ver, _ = fullhdr(buf, tfdt_b)
    tfdt = struct.unpack_from(">Q" if ver == 1 else ">I", buf, tfdt_b.start +
                              12)[0]
    count, samples = parse_trun(buf, find(buf, traf, b"trun"))
    return {"seq": seq, "tfdt": tfdt, "count": count, "samples": samples}


def parse_moov(buf: bytes, b: Box) -> dict:
    assert [x.typ for x in kids(buf, b)] == [b"mvhd", b"trak", b"mvex"]
    mvhd = find(buf, b, b"mvhd")
    timescale = struct.unpack_from(">I", buf, mvhd.start + 20)[0]
    trak = find(buf, b, b"trak")
    assert [x.typ for x in kids(buf, trak)] == [b"tkhd", b"mdia"]
    tkhd = find(buf, trak, b"tkhd")
    track_id = struct.unpack_from(">I", buf, tkhd.start + 20)[0]
    mdia = find(buf, trak, b"mdia")
    assert [x.typ for x in kids(buf, mdia)] == [b"mdhd", b"hdlr", b"minf"]
    mdhd = find(buf, mdia, b"mdhd")
    mdhd_timescale = struct.unpack_from(">I", buf, mdhd.start + 20)[0]
    hdlr = find(buf, mdia, b"hdlr")
    handler = buf[hdlr.start + 16:hdlr.start + 20]
    minf = find(buf, mdia, b"minf")
    stbl = find(buf, minf, b"stbl")
    # stsd is a full box with an entry_count: its sample entries start at +16
    stsd = find(buf, stbl, b"stsd")
    entries = boxes(buf, stsd.start + 16, stsd.end)
    assert len(entries) == 1 and entries[0].typ == b"avc1"
    avc1 = entries[0]
    width, height = struct.unpack_from(">HH", buf, avc1.start + 8 + 24)
    # avc1 is a VisualSampleEntry: 78 B of fixed fields after the 8 B header
    # (QuickTime / gpac spelling: data_size(4) then a 16-bit frame_count), so
    # child boxes start at avc1+86.  A checker that walks children there sees
    # garbage if the entry is written with ISO's 76 B spelling.
    avcc_children = boxes(buf, avc1.start + 86, avc1.end)
    assert struct.unpack_from(">I", buf, avc1.start + 8 + 36)[0] == 0, \
        "avc1 data_size must be 0"
    assert struct.unpack_from(">H", buf, avc1.start + 8 + 40)[0] == 1, \
        "avc1 frame_count must be 1"
    assert struct.unpack_from(">H", buf, avc1.start + 8 + 74)[0] == 0x18, \
        "avc1 depth must be 0x18"
    assert struct.unpack_from(">h", buf, avc1.start + 8 + 76)[0] == -1, \
        "avc1 color_table_id must be -1"
    assert [b.typ for b in avcc_children] == [b"avcC"]
    avcc = avcc_children[0]
    p = avcc.start + 8
    sps_len = struct.unpack_from(">H", buf, p + 6)[0]
    sps = buf[p + 8:p + 8 + sps_len]
    pps_len = struct.unpack_from(">H", buf, p + 9 + sps_len)[0]
    pps = buf[p + 11 + sps_len:p + 11 + sps_len + pps_len]
    trex = find(buf, b, b"mvex", b"trex")
    trex_track = struct.unpack_from(">I", buf, trex.start + 12)[0]
    return {
        "timescale": timescale,
        "track_id": track_id,
        "mdhd_timescale": mdhd_timescale,
        "handler": handler,
        "width": width,
        "height": height,
        "sps": sps,
        "pps": pps,
        "avcc_profile": buf[p + 1],
        "trex_track": trex_track,
    }

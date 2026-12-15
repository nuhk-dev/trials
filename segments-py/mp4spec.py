"""The MP4/AVC layouts we must produce, declared as a construct grammar.

Used by the tests only (app.py is stdlib-only).  Every struct here is a
third-party parser (construct, BSD-2-Clause) reading bytes with a fixed
grammar, so the segment files are checked against declared layouts, not
against hand-indexed offsets in this project's own reader.

The field lists follow ISO/IEC 14496-12 and 14496-15 in the spelling real
muxers write and real parsers walk.  The one place the two standards'
spellings differ is VisualSampleEntry: ISO writes a 32-bit frame_count and no
data_size (76 B of fixed fields), QuickTime/gpac/pymp4 write data_size(4) = 0
and a 16-bit frame_count (78 B).  This module -- like the writer and every
tool that reads these files -- uses the 78 B spelling, so avcC sits at avc1+86.
"""

from __future__ import annotations

import construct as cs
from construct import this

# --- boxes ------------------------------------------------------------------


def box(typ: bytes, body: cs.Construct) -> cs.Construct:
    """A box of exactly `size` bytes whose body parses with `body`."""
    return cs.Struct(
        "size" / cs.Int32ub,
        "type" / cs.Const(typ),
        "body" / cs.FixedSized(this.size - 8, body),
    )


def fullbody(fields: cs.Construct) -> cs.Construct:
    """Fields of a full box, after its version and 3 flag bytes."""
    return cs.Struct(
        "version" / cs.Int8ub,
        "flags" / cs.Int24ub,
        "fields" / fields,
    )


# --- moov -------------------------------------------------------------------

MATRIX = cs.Array(9, cs.Int32sb)

MVHD = box(b"mvhd", fullbody(cs.Struct(
    "creation_time" / cs.Int32ub,
    "modification_time" / cs.Int32ub,
    "timescale" / cs.Int32ub,
    "duration" / cs.Int32ub,
    "rate" / cs.Const(0x00010000, cs.Int32ub),
    "volume" / cs.Const(0x0100, cs.Int16ub),
    "reserved" / cs.Padding(10),
    "matrix" / MATRIX,
    "pre_defined" / cs.Padding(24),
    "next_track_ID" / cs.Int32ub,
)))

TKHD = box(b"tkhd", fullbody(cs.Struct(
    "creation_time" / cs.Int32ub,
    "modification_time" / cs.Int32ub,
    "track_ID" / cs.Int32ub,
    "reserved" / cs.Padding(4),
    "duration" / cs.Int32ub,
    "reserved2" / cs.Padding(8),
    "layer" / cs.Int16ub,
    "alternate_group" / cs.Int16ub,
    "volume" / cs.Int16ub,
    "reserved3" / cs.Padding(2),
    "matrix" / MATRIX,
    "width" / cs.Int32ub,
    "height" / cs.Int32ub,
)))

MDHD = box(b"mdhd", fullbody(cs.Struct(
    "creation_time" / cs.Int32ub,
    "modification_time" / cs.Int32ub,
    "timescale" / cs.Int32ub,
    "duration" / cs.Int32ub,
    "language" / cs.Int16ub,
    "pre_defined" / cs.Int16ub,
)))

HDLR = box(b"hdlr", fullbody(cs.Struct(
    "pre_defined" / cs.Int32ub,
    "handler_type" / cs.Const(b"vide"),
    "reserved" / cs.Padding(12),
    "name" / cs.GreedyBytes,
)))

VMHD = box(b"vmhd", fullbody(cs.Struct(
    "graphicsmode" / cs.Int16ub,
    "opcolor" / cs.Array(3, cs.Int16ub),
)))

DREF = box(b"dref", fullbody(cs.Struct(
    "entry_count" / cs.Const(1, cs.Int32ub),
    "url" / box(b"url ", fullbody(cs.GreedyBytes)),
)))

STSD = box(b"stsd", fullbody(cs.Struct(
    "entry_count" / cs.Const(1, cs.Int32ub),
    "avc1" / cs.GreedyBytes,      # parsed on its own, see AVC1
)))


def avcc_entries(n: object) -> cs.Construct:
    """The SPS/PPS lists of an avcC box: count byte, then 2-byte lengths."""
    entry = cs.Struct("length" / cs.Int16ub, "nalu" / cs.Bytes(this.length))
    return cs.Array(n, entry)  # type: ignore[arg-type]


AVCC = box(b"avcC", cs.Struct(
    "version" / cs.Const(1, cs.Int8ub),
    "profile" / cs.Int8ub,
    "compatibility" / cs.Int8ub,
    "level" / cs.Int8ub,
    "nal_lengths" / cs.BitStruct(
        cs.Padding(6),
        "length_size_minus_one" / cs.Const(3, cs.BitsInteger(2)),
    ),
    # the SPS count byte carries 3 reserved bits set (11100000 | count)
    "num_sps" / cs.BitStruct(
        cs.Padding(3),
        "count" / cs.BitsInteger(5),
    ),
    "sps" / avcc_entries(this.num_sps.count),
    "num_pps" / cs.Int8ub,
    "pps" / avcc_entries(this.num_pps),
    "extra" / cs.GreedyBytes,
))

# VisualSampleEntry, 78 B of fixed fields (see the module docstring).
AVC1_BODY = cs.Struct(
    "reserved" / cs.Padding(6),
    "data_reference_index" / cs.Const(1, cs.Int16ub),
    "pre_defined" / cs.Int16ub,
    "reserved2" / cs.Padding(2),
    "vendor" / cs.Bytes(4),
    "temporal_quality" / cs.Int32ub,
    "spatial_quality" / cs.Int32ub,
    "width" / cs.Int16ub,
    "height" / cs.Int16ub,
    "horizresolution" / cs.Const(0x00480000, cs.Int32ub),
    "vertresolution" / cs.Const(0x00480000, cs.Int32ub),
    "data_size" / cs.Const(0, cs.Int32ub),
    "frame_count" / cs.Int16ub,
    "compressorname" / cs.Bytes(32),
    "depth" / cs.Const(0x0018, cs.Int16ub),
    "color_table_id" / cs.Const(-1, cs.Int16sb),
    "avcc" / AVCC,
    "rest" / cs.GreedyBytes,
)

AVC1 = box(b"avc1", AVC1_BODY)

STTS = box(b"stts", fullbody(cs.Struct("entry_count" / cs.Int32ub)))
STSC = box(b"stsc", fullbody(cs.Struct("entry_count" / cs.Int32ub)))
STSZ = box(b"stsz", fullbody(cs.Struct(
    "sample_size" / cs.Int32ub, "sample_count" / cs.Int32ub)))
STCO = box(b"stco", fullbody(cs.Struct("entry_count" / cs.Int32ub)))
STBL = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"stbl"),
    "stsd" / STSD,
    "stts" / STTS,
    "stsc" / STSC,
    "stco" / STCO,
    "stsz" / STSZ,
)
MINF = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"minf"),
    "vmhd" / VMHD,
    "dinf" / cs.Struct(
        "size" / cs.Int32ub, "type" / cs.Const(b"dinf"), "dref" / DREF),
    "stbl" / STBL,
)
MDIA = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"mdia"),
    "mdhd" / MDHD,
    "hdlr" / HDLR,
    "minf" / MINF,
)
TRAK = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"trak"),
    "tkhd" / TKHD,
    "mdia" / MDIA,
)
TREX = box(b"trex", fullbody(cs.Struct(
    "track_ID" / cs.Int32ub,
    "default_sample_description_index" / cs.Int32ub,
    "default_sample_duration" / cs.Int32ub,
    "default_sample_size" / cs.Int32ub,
    "default_sample_flags" / cs.Int32ub,
)))
MVEX = cs.Struct(
    "size" / cs.Int32ub, "type" / cs.Const(b"mvex"), "trex" / TREX)
MOOV = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"moov"),
    "mvhd" / MVHD,
    "trak" / TRAK,
    "mvex" / MVEX,
)

# --- fragments --------------------------------------------------------------

MFHD = box(b"mfhd", fullbody(cs.Struct("sequence_number" / cs.Int32ub)))
TFHD = box(b"tfhd", fullbody(cs.Struct(
    "track_ID" / cs.Int32ub,
    "default_sample_duration" / cs.Int32ub,
)))
TFDT = box(b"tfdt", fullbody(cs.Struct(
    "base_media_decode_time" / cs.Int32ub,
)))
TRUN = box(b"trun", fullbody(cs.Struct(
    "sample_count" / cs.Int32ub,
    "data_offset" / cs.Int32ub,
    "samples" / cs.Array(this.sample_count, cs.Struct(
        "duration" / cs.Int32ub,
        "size" / cs.Int32ub,
        "flags" / cs.Int32ub,
    )),
)))
TRAF = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"traf"),
    "tfhd" / TFHD,
    "tfdt" / TFDT,
    "trun" / TRUN,
)
MOOF = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"moof"),
    "mfhd" / MFHD,
    "traf" / TRAF,
)
MDAT = cs.Struct(
    "size" / cs.Int32ub,
    "type" / cs.Const(b"mdat"),
    "payload" / cs.Bytes(this.size - 8),
)
FTYP = box(b"ftyp", cs.Struct(
    "major_brand" / cs.Bytes(4),
    "minor_version" / cs.Int32ub,
    "compatible_brands" / cs.GreedyBytes,
))

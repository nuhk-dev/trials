"""Segments: record H.264 camera streams into fragmented MP4 segment files.

Run: python app.py  with PORT (TCP port on 127.0.0.1) and VIDEO_DIR (output dir).

Durability: frames are appended as complete moof+mdat fragments; every fragment
is fsynced within ~1 s of arriving. On restart, in-progress dot-files in
VIDEO_DIR are scanned, cut at the last complete fragment, and renamed to their
segment names. Segment names are derived only from epoch + PTS (no local clock).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import struct
import time
from typing import Any, NamedTuple

PTS_HZ = 90_000
TWO_SEC = 2 * PTS_HZ          # 180000 ticks
SIXTY_SEC = 60 * PTS_HZ       # 5400000 ticks
FIVE_SEC = 5 * PTS_HZ         # 450000 ticks
DEFAULT_DUR = 3600            # ticks (40 ms) for an only frame / fragment tail
MAX_BODY = 4 * 1024 * 1024
FLUSH_INTERVAL = 0.5          # seconds between fragment flushes (and fsyncs)
RETRY_INTERVAL = 0.2          # seconds between retries when the disk is full
DOT_PREFIX = ".seg-"
CAM_RE = re.compile(r"[a-z0-9-]{1,40}\Z")

SYNC_FLAGS = 0x02000000       # sample_depends_on=2, sync sample
NONSYNC_FLAGS = 0x01010000    # sample_is_non_sync_sample, depends on others


class Sample(NamedTuple):
    """One access unit: PTS (absolute ticks), keyframe flag, payload bytes."""

    pts: int
    key: bool
    data: bytes


# ---------------------------------------------------------------------------
# MP4 box construction

def _box(t: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 8) + t + payload


def _fullbox(t: bytes, ver: int, flags: int, payload: bytes) -> bytes:
    return _box(t, struct.pack(">B3s", ver, flags.to_bytes(3, "big")) + payload)


_MATRIX = struct.pack(">iiiiiiiii", 1 << 16, 0, 0, 0, 1 << 16, 0, 0, 0, 1 << 30)


def build_ftyp() -> bytes:
    return _box(b"ftyp", b"isom" + struct.pack(">I", 0x00000200)
                + b"isomiso2avc1mp41")


def build_avcc(sps: bytes, pps: bytes) -> bytes:
    # profile/compat/level come from the SPS NAL header bytes; zeros if short
    payload = (bytes([1]) + sps[1:4].ljust(3, b"\x00") + bytes([0xFF, 0xE1])
               + struct.pack(">H", len(sps)) + sps
               + bytes([1]) + struct.pack(">H", len(pps)) + pps)
    return _box(b"avcC", payload)


def build_avc1(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    # SampleEntry: reserved[6] + data_reference_index.  VisualSampleEntry in
    # the layout every standard tool parses (QuickTime / gpac mp4box, which is
    # what file checkers use): pre_defined(2) + reserved(2) + vendor(4)
    # + temporal_quality(4) + spatial_quality(4) = 16, width, height,
    # horiz/vert resolution (0x00480000 each), data_size(4) = 0,
    # frame_count(2) = 1, compressorname (Pascal, 32 B), depth (0x0018),
    # color_table_id (-1): 78 B of fixed fields, so the child boxes (avcC)
    # start at avc1+86.  ISO/IEC 14496-12 spells the same region 76 B
    # (a 32-bit frame_count and no data_size); the 78 B spelling is the one
    # real muxers write and real parsers walk, and 2 bytes short here makes
    # every box after it read as garbage.
    compressor = b"\x08segments".ljust(32, b"\x00")
    payload = (b"\x00" * 6 + struct.pack(">H", 1)
               + b"\x00" * 16
               + struct.pack(">HH", width, height)
               + struct.pack(">II", 0x00480000, 0x00480000)
               + struct.pack(">I", 0) + struct.pack(">H", 1)
               + compressor
               + struct.pack(">HH", 0x0018, 0xFFFF)
               + build_avcc(sps, pps))
    return _box(b"avc1", payload)


def build_stbl(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    stsd = _fullbox(b"stsd", 0, 0,
                    struct.pack(">I", 1) + build_avc1(width, height, sps, pps))
    stts = _fullbox(b"stts", 0, 0, struct.pack(">I", 0))
    stsc = _fullbox(b"stsc", 0, 0, struct.pack(">I", 0))
    stco = _fullbox(b"stco", 0, 0, struct.pack(">I", 0))
    stsz = _fullbox(b"stsz", 0, 0, struct.pack(">II", 0, 0))
    return _box(b"stbl", stsd + stts + stsc + stco + stsz)


def build_minf(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    vmhd = _fullbox(b"vmhd", 0, 1, struct.pack(">HHHH", 0, 0, 0, 0))
    dref = _fullbox(b"dref", 0, 0,
                    struct.pack(">I", 1) + _fullbox(b"url ", 0, 1, b""))
    dinf = _box(b"dinf", dref)
    stbl = build_stbl(width, height, sps, pps)
    return _box(b"minf", vmhd + dinf + stbl)


def build_trak(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    # tkhd v0 payload (80 B): creation, modification, track_ID, reserved,
    # duration (4 B), reserved2, layer, alternate_group, volume, reserved3,
    # matrix, width (16.16), height (16.16).
    tkhd = _fullbox(b"tkhd", 0, 3,
                    struct.pack(">IIIII", 0, 0, 1, 0, 0)
                    + b"\x00" * 8 + struct.pack(">HHHH", 0, 0, 0, 0)
                    + _MATRIX + struct.pack(">II", width << 16, height << 16))
    mdhd = _fullbox(b"mdhd", 0, 0,
                    struct.pack(">IIIIHH", 0, 0, PTS_HZ, 0, 0x55C4, 0))
    hdlr = _fullbox(b"hdlr", 0, 0,
                    b"\x00" * 4 + b"vide" + b"\x00" * 12 + b"VideoHandler\x00")
    minf = build_minf(width, height, sps, pps)
    return _box(b"trak", tkhd + _box(b"mdia", mdhd + hdlr + minf))


def build_moov(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    # mvhd v0 payload (96 B): creation, modification, timescale, duration,
    # rate (16.16 fixed, 4 B), volume (2 B), reserved, reserved2, matrix,
    # predefined, next_track_ID.
    mvhd = _fullbox(b"mvhd", 0, 0,
                    struct.pack(">IIIIIH", 0, 0, PTS_HZ, 0, 0x00010000,
                                0x0100)
                    + struct.pack(">H", 0) + b"\x00" * 8
                    + _MATRIX + b"\x00" * 24 + struct.pack(">I", 2))
    trak = build_trak(width, height, sps, pps)
    trex = _fullbox(b"trex", 0, 0,
                    struct.pack(">IIIII", 1, 1, DEFAULT_DUR, 0, 0))
    mvex = _box(b"mvex", trex)
    return _box(b"moov", mvhd + trak + mvex)


def fragment_durations(samples: list[Sample]) -> list[int]:
    """Per-sample durations: next PTS minus PTS; the tail uses the previous
    duration, or 3600 ticks when the fragment holds a single sample."""
    durs: list[int] = []
    for i in range(len(samples)):
        if i + 1 < len(samples):
            durs.append(samples[i + 1].pts - samples[i].pts)
        elif i > 0:
            durs.append(samples[i].pts - samples[i - 1].pts)
        else:
            durs.append(DEFAULT_DUR)
    return durs


def build_fragment(seq: int, pts_rel: int, samples: list[Sample],
                   durs: "list[int] | None" = None) -> bytes:
    """One moof+mdat pair. pts_rel = first sample PTS minus the segment's.
    durs: explicit per-sample durations; None = fragment_durations()."""
    n = len(samples)
    if durs is None:
        durs = fragment_durations(samples)
    entries = b"".join(
        struct.pack(">III", durs[i], len(samples[i].data),
                    SYNC_FLAGS if samples[i].key else NONSYNC_FLAGS)
        for i in range(n))
    trun_size = 8 + 4 + 8 + 12 * n
    moof_size = 8 + 16 + (8 + 20 + 16 + trun_size)
    data_offset = moof_size + 8
    trun = _fullbox(b"trun", 0, 0x01 | 0x100 | 0x200 | 0x400,
                    struct.pack(">II", n, data_offset) + entries)
    tfhd = _fullbox(b"tfhd", 0, 0x08, struct.pack(">II", 1, DEFAULT_DUR))
    tfdt = _fullbox(b"tfdt", 0, 0, struct.pack(">I", pts_rel))
    traf = _box(b"traf", tfhd + tfdt + trun)
    mfhd = _fullbox(b"mfhd", 0, 0, struct.pack(">I", seq))
    moof = _box(b"moof", mfhd + traf)
    assert len(moof) == moof_size
    mdat = _box(b"mdat", b"".join(s.data for s in samples))
    return moof + mdat


# ---------------------------------------------------------------------------
# MP4 parsing (used by restart recovery)

class ParsedFragment(NamedTuple):
    seq: int
    tfdt: int
    durs: list[int]
    sizes: list[int]


def _parse_trun(payload: bytes) -> tuple[list[int], list[int]]:
    ver = payload[0]
    flags = int.from_bytes(payload[1:4], "big")
    pos = 4 + (4 if ver == 1 else 0)
    count = struct.unpack_from(">I", payload, pos)[0]
    pos += 4
    if flags & 0x01:
        pos += 4
    if flags & 0x04:
        pos += 4
    durs: list[int] = []
    sizes: list[int] = []
    for _ in range(count):
        durs.append(struct.unpack_from(">I", payload, pos)[0]
                    if flags & 0x100 else 0)
        sizes.append(struct.unpack_from(">I", payload, pos + 4)[0]
                     if flags & 0x200 else 0)
        pos += 12
    return durs, sizes


def _iter_boxes(buf: bytes, start: int, end: int) -> "list[tuple[bytes, int, int]]":
    """Yield (type, payload_start, payload_end) for top-level boxes in a slice."""
    out: list[tuple[bytes, int, int]] = []
    pos = start
    while pos + 8 <= end:
        size = struct.unpack_from(">I", buf, pos)[0]
        typ = buf[pos + 4:pos + 8]
        if size < 8 or pos + size > end:
            break
        out.append((typ, pos + 8, pos + size))
        pos += size
    return out


def parse_fragment(buf: bytes, moof_start: int, moof_end: int) -> ParsedFragment:
    """moof_start/moof_end bound the moof box itself; children start at +8."""
    seq = 0
    tfdt = 0
    durs: list[int] = []
    sizes: list[int] = []
    for typ, ps, pe in _iter_boxes(buf, moof_start + 8, moof_end):
        if typ == b"mfhd":
            seq = struct.unpack_from(">I", buf, ps + 4)[0]
        elif typ == b"traf":
            for t2, p2, e2 in _iter_boxes(buf, ps, pe):
                if t2 == b"tfdt":
                    ver = buf[p2]
                    if ver == 1:
                        tfdt = struct.unpack_from(">Q", buf, p2 + 4)[0]
                    else:
                        tfdt = struct.unpack_from(">I", buf, p2 + 4)[0]
                elif t2 == b"trun":
                    durs, sizes = _parse_trun(buf[p2:e2])
    return ParsedFragment(seq, tfdt, durs, sizes)


def scan_dot_file(buf: bytes) -> tuple[int, list[int]]:
    """Return (good length, relative PTS of every complete sample) or (0, [])
    when the file holds no complete fragment."""
    good = 0
    pts: list[int] = []
    moof: tuple[int, int] | None = None
    for typ, ps, pe in _iter_boxes(buf, 0, len(buf)):
        if typ == b"moof":
            moof = (ps, pe)
        elif typ == b"mdat" and moof is not None:
            # mdat directly follows the moof, so pe - 8 is the moof box end;
            # the moof box starts 8 B before its payload start moof[0].
            frag = parse_fragment(buf, moof[0] - 8, pe - 8)
            moof = None
            if sum(frag.sizes) == pe - ps:  # mdat payload matches trun sizes
                good = pe
                for i in range(len(frag.durs)):
                    pts.append(frag.tfdt + sum(frag.durs[:i]))
        # ftyp/moov/anything else: skip
    return good, pts


# ---------------------------------------------------------------------------
# Segment files

def seg_name(epoch: int, first_pts: int, pts_rel: list[int]) -> str:
    """Segment file name from epoch, absolute first PTS, and the relative PTS
    list of the samples in the file (pts_rel[0] is 0)."""
    n = len(pts_rel)
    last_dur = (pts_rel[-1] - pts_rel[-2]) if n >= 2 else DEFAULT_DUR
    length = (pts_rel[-1] + last_dur - pts_rel[0]) // 90
    start = epoch + first_pts // 90
    return f"{start:013d}-{length}.mp4"


def dot_name(epoch: int, first_pts: int) -> str:
    return f"{DOT_PREFIX}{epoch:013d}-{first_pts}-" + \
        os.urandom(6).hex() + ".mp4"


def parse_dot_name(name: str) -> tuple[int, int]:
    base = name[len(DOT_PREFIX):-len(".mp4")]
    epoch_s, pts_s, _rand = base.split("-", 2)
    return int(epoch_s), int(pts_s)


def write_all(fd: int, data: bytes) -> None:
    """os.write, looping over partial writes; raises OSError on ENOSPC etc."""
    mv = memoryview(data)
    while len(mv):
        n = os.write(fd, mv)
        if n <= 0:
            raise OSError("short write")
        mv = mv[n:]


def hard_link(dot_path: str, final: str, cam_dir: str) -> bool:
    """Give the dot file its segment name. os.link never overwrites, so a
    named segment is never changed. True when the name exists at the end."""
    try:
        os.link(dot_path, final)
    except FileExistsError:
        pass  # a segment with this exact name is already durable
    except OSError:
        return False
    try:
        os.unlink(dot_path)
    except OSError:
        pass
    SegmentWriter._fsync_dir(cam_dir)
    return True


class SegmentWriter:
    """Writes one segment file: ftyp+moov, then complete fragments."""

    def __init__(self, cam_dir: str, epoch: int, first_pts: int, width: int,
                 height: int, sps: bytes, pps: bytes) -> None:
        self.cam_dir = cam_dir
        self.epoch = epoch
        self.first_pts = first_pts
        self.path = os.path.join(cam_dir, dot_name(epoch, first_pts))
        self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        self.good = 0
        self.seq = 1
        head = build_ftyp() + build_moov(width, height, sps, pps)
        try:
            write_all(self.fd, head)
        except OSError:
            self._close()
            try:
                os.unlink(self.path)
            except OSError:
                pass
            raise
        self.good = len(head)

    def write_fragment(self, samples: list[Sample],
                       durs: "list[int] | None" = None) -> bool:
        """Append one fragment; fsync it. Return False on any write error."""
        data = build_fragment(self.seq, samples[0].pts - self.first_pts,
                              samples, durs)
        try:
            write_all(self.fd, data)
            os.fsync(self.fd)
        except OSError:
            try:
                os.truncate(self.fd, self.good)
            except OSError:
                pass
            return False
        self.good += len(data)
        self.seq += 1
        return True

    def finalize(self, pts_list: list[int]) -> bool:
        """fsync, close, rename to the segment name. True when the file has
        its final name. Delete the dot file when it has no samples."""
        if not pts_list:
            self._close()
            try:
                os.unlink(self.path)
            except OSError:
                pass
            return False
        name = seg_name(self.epoch, self.first_pts,
                        [p - self.first_pts for p in pts_list])
        final = os.path.join(self.cam_dir, name)
        try:
            os.fsync(self.fd)
        except OSError:
            pass
        self._close()
        return hard_link(self.path, final, self.cam_dir)

    def _close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass

    @staticmethod
    def _fsync_dir(path: str) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)


def recover_camera(cam_dir: str) -> None:
    """Finalize (or remove) every dot file left in a camera directory."""
    try:
        names = sorted(os.listdir(cam_dir))
    except OSError:
        return
    for name in names:
        if not name.startswith(DOT_PREFIX):
            continue
        path = os.path.join(cam_dir, name)
        try:
            epoch, first_pts = parse_dot_name(name)
            with open(path, "rb") as f:
                buf = f.read()
            good, pts = scan_dot_file(buf)
            if good == 0:
                os.unlink(path)
                continue
            if good < len(buf):
                fd = os.open(path, os.O_WRONLY)
                os.ftruncate(fd, good)
                os.fsync(fd)
                os.close(fd)
            final = os.path.join(cam_dir, seg_name(epoch, first_pts, pts))
            hard_link(path, final, cam_dir)
        except (OSError, ValueError, struct.error):
            continue


def recover(video_dir: str) -> None:
    try:
        cams = sorted(os.listdir(video_dir))
    except OSError:
        return
    for cam in cams:
        d = os.path.join(video_dir, cam)
        if os.path.isdir(d) and CAM_RE.match(cam):
            recover_camera(d)


# ---------------------------------------------------------------------------
# Connections

def parse_config(body: bytes) -> tuple[bytes, bytes]:
    """Validate a C body: 2-byte len + SPS, 2-byte len + PPS, nothing else."""
    if len(body) < 4:
        raise ValueError("short config")
    s1 = struct.unpack_from(">H", body, 0)[0]
    if s1 < 1 or 2 + s1 + 2 > len(body):
        raise ValueError("bad sps length")
    sps = body[2:2 + s1]
    s2 = struct.unpack_from(">H", body, 2 + s1)[0]
    if s2 < 1 or 2 + s1 + 2 + s2 != len(body):
        raise ValueError("bad pps length")
    return sps, body[2 + s1 + 2:]


def parse_frame(body: bytes) -> tuple[bool, int, bytes]:
    """Validate an F body: flags, PTS, access unit. Return (key, pts, au)."""
    if len(body) < 14:
        raise ValueError("short frame")
    flags = body[0]
    if flags & ~0x01:
        raise ValueError("bad flags")
    pts = struct.unpack_from(">Q", body, 1)[0]
    pos = 9
    count = 0
    while pos < len(body):
        if pos + 4 > len(body):
            raise ValueError("truncated nal length")
        n = struct.unpack_from(">I", body, pos)[0]
        if n < 1 or pos + 4 + n > len(body):
            raise ValueError("bad nal length")
        pos += 4 + n
        count += 1
    if count == 0:
        raise ValueError("no nals")
    return bool(flags & 0x01), pts, body[9:]


class CameraConnection:
    """One camera's TCP connection: protocol, segment state, durability."""

    def __init__(self, app: "App", reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter) -> None:
        self.app = app
        self.reader = reader
        self.writer = writer
        self.camera: str | None = None
        self.epoch = 0
        self.width = 0
        self.height = 0
        self.config: bytes | None = None  # raw C body
        self.await_key = True
        self.seg: SegmentWriter | None = None
        self.pts_list: list[int] = []     # PTS of frames durably flushed
        self.frag: list[Sample] = []
        self.last_pts: int | None = None
        self.closed = False
        self.flush_task: asyncio.Task[None] | None = None
        self.wlock = asyncio.Lock()  # serializes fragment writes + finalize

    async def run(self) -> None:
        try:
            while not self.closed:
                t = await self.reader.readexactly(1)
                ln = struct.unpack(">I", await self.reader.readexactly(4))[0]
                if ln > MAX_BODY:
                    return
                body = await self.reader.readexactly(ln)
                if t == b"H":
                    await self.on_hello(body)
                elif t == b"C":
                    await self.on_config(body)
                elif t == b"F":
                    await self.on_frame(body)
                else:
                    return
        except (asyncio.IncompleteReadError, ConnectionError, OSError,
                ValueError, struct.error):
            pass
        finally:
            await self.close()

    # -- protocol handlers -------------------------------------------------

    async def on_hello(self, body: bytes) -> None:
        if self.camera is not None:
            raise ValueError("second hello")
        data: Any = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("hello not object")
        cam = data.get("camera")
        epoch = data.get("epoch")
        width = data.get("width")
        height = data.get("height")
        if not isinstance(cam, str) or not CAM_RE.match(cam):
            raise ValueError("bad camera")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError("bad epoch")
        for v in (width, height):
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not (16 <= v <= 8192):
                raise ValueError("bad size")
        self.camera, self.epoch = cam, epoch
        self.width, self.height = width, height
        cam_dir = os.path.join(self.app.video_dir, cam)
        deadline = time.monotonic() + 1.0
        while True:
            try:
                os.makedirs(cam_dir, exist_ok=True)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                await asyncio.sleep(RETRY_INTERVAL)
        self.app.replace(cam, self)
        self.flush_task = asyncio.create_task(self.flush_loop())

    async def on_config(self, body: bytes) -> None:
        if self.camera is None:
            raise ValueError("config before hello")
        parse_config(body)  # validate
        if self.config == body:
            return  # same bytes change nothing
        await self.finalize_seg(None)
        self.config = body
        self.await_key = True

    async def on_frame(self, body: bytes) -> None:
        if self.camera is None:
            raise ValueError("frame before hello")
        if self.config is None:
            raise ValueError("frame before config")
        key, pts, payload = parse_frame(body)
        if self.last_pts is not None and (pts <= self.last_pts
                                          or pts - self.last_pts > FIVE_SEC):
            # A PTS that does not increase, or a gap over 5 s: the ending
            # segment's last sample keeps the previous sample's duration.
            await self.finalize_seg(None)
            self.last_pts = pts
            if key and self.open_seg(pts):
                self.frag.append(Sample(pts, key, payload))
            return
        self.last_pts = pts
        if self.seg is not None:
            first = self.seg.first_pts
            if pts - first >= SIXTY_SEC:
                # End the segment; frames after it are dropped until the next
                # keyframe (a segment always starts with a keyframe).
                await self.finalize_seg(pts)
                if key and self.open_seg(pts):
                    self.frag.append(Sample(pts, key, payload))
            elif pts - first >= TWO_SEC and key:
                # Cut here: this keyframe is the ending segment's next frame.
                await self.finalize_seg(pts)
                if self.open_seg(pts):
                    self.frag.append(Sample(pts, key, payload))
            else:
                self.frag.append(Sample(pts, key, payload))
        elif key and self.open_seg(pts):
            self.frag.append(Sample(pts, key, payload))
        # frames before the first keyframe are not recorded

    # -- segment lifecycle --------------------------------------------------

    def open_seg(self, pts: int) -> bool:
        assert self.config is not None
        sps, pps = parse_config(self.config)
        cam_dir = os.path.join(self.app.video_dir, self.camera or "")
        try:
            self.seg = SegmentWriter(cam_dir, self.epoch, pts, self.width,
                                     self.height, sps, pps)
        except OSError:  # e.g. disk full: frames are lost, the camera stays
            self.seg = None
            return False
        self.pts_list = []
        self.await_key = False
        return True

    async def finalize_seg(self, next_pts: int | None) -> None:
        if self.seg is None:
            return
        seg, self.seg = self.seg, None
        await self.flush_now(seg)
        await self.write_tail(seg, next_pts)
        async with self.wlock:
            seg.finalize(self.pts_list)
        self.pts_list = []

    async def flush_now(self, seg: "SegmentWriter | None") -> bool:
        """Durably write every buffered sample except the last one, whose
        duration is only known when the next frame arrives (it stays pending
        as the tail). False when the disk refused the fragment; its frames
        are lost. Loss of the tail frame is allowed (its next frame had not
        arrived)."""
        if seg is None or len(self.frag) < 2:
            return True
        write = self.frag[:-1]
        tail_pts = self.frag[-1].pts
        durs = [write[i + 1].pts - write[i].pts
                for i in range(len(write) - 1)]
        durs.append(tail_pts - write[-1].pts)
        async with self.wlock:
            ok = await asyncio.to_thread(seg.write_fragment, write, durs)
            if ok:
                self.pts_list.extend(s.pts for s in write)
        self.frag = self.frag[len(write):]  # refused frames are lost
        return ok

    async def write_tail(self, seg: SegmentWriter,
                         next_pts: int | None) -> None:
        """Write the pending last sample with its final duration: the gap to
        the next frame when that frame follows it within 5 s with the same
        configuration, else the previous sample's duration (3600 if only)."""
        if not self.frag:
            return
        tail = self.frag[0]
        self.frag = []
        prev = self.pts_list[-1] if self.pts_list else None
        if next_pts is not None and prev is not None \
                and next_pts > tail.pts and next_pts - tail.pts <= FIVE_SEC:
            dur = next_pts - tail.pts
        elif prev is not None:
            dur = tail.pts - prev
        else:
            dur = DEFAULT_DUR
        async with self.wlock:
            if seg.write_fragment([tail], [dur]):
                self.pts_list.append(tail.pts)

    async def flush_loop(self) -> None:
        while not self.closed:
            await asyncio.sleep(FLUSH_INTERVAL)
            if self.seg is not None:
                await self.flush_now(self.seg)

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.flush_task is not None:
            self.flush_task.cancel()
            with contextlib.suppress(BaseException):
                await self.flush_task
        if self.camera is not None and self.app.conns.get(self.camera) is self:
            del self.app.conns[self.camera]
        if self.seg is not None:
            # Name the segment within 1 s of the connection ending; on a full
            # disk retry, and leave the dot file for recovery if that fails.
            deadline = time.monotonic() + 1.0
            seg, self.seg = self.seg, None
            while True:
                await self.flush_now(seg)
                await self.write_tail(seg, None)
                async with self.wlock:
                    ok = seg.finalize(self.pts_list)
                if ok:
                    break
                if time.monotonic() >= deadline:
                    break
                await asyncio.sleep(RETRY_INTERVAL)
            self.pts_list = []
        try:
            self.writer.close()
        except Exception:
            pass


class App:
    def __init__(self, video_dir: str) -> None:
        self.video_dir = video_dir
        self.conns: dict[str, CameraConnection] = {}
        self.server: asyncio.Server | None = None

    async def handle(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        conn = CameraConnection(self, reader, writer)
        try:
            await conn.run()
        except Exception:
            await conn.close()

    def replace(self, cam: str, conn: CameraConnection) -> None:
        old = self.conns.get(cam)
        self.conns[cam] = conn
        if old is not None:
            asyncio.create_task(old.close())

    async def shutdown(self, loop: asyncio.AbstractEventLoop) -> None:
        if self.server is not None:
            self.server.close()
        for conn in list(self.conns.values()):
            await conn.close()
        loop.stop()


async def amain() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = (os.environ.get("VIDEO_DIR")
                 or os.environ.get("DATA_DIR") or "video")
    os.makedirs(video_dir, exist_ok=True)
    app = App(video_dir)
    recover(video_dir)
    server = await asyncio.start_server(app.handle, "127.0.0.1", port)
    app.server = server
    loop = asyncio.get_running_loop()

    def stop() -> None:
        asyncio.create_task(app.shutdown(loop))

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop)
    async with server:
        await server.serve_forever()


def main() -> None:
    try:
        asyncio.run(amain())
    except (KeyboardInterrupt, RuntimeError):
        # RuntimeError: the loop is stopped from the signal handler on exit.
        pass


if __name__ == "__main__":
    main()

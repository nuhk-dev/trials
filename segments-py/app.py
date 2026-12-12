"""segments — crash-safe fragmented-MP4 recorder for camera streams.

The only dependency-free way to emit *exactly* the box layout the task asks
for is to write the MP4 box bytes directly (fragmented MP4 writers such as
PyAV/ffmpeg add styp/sidx boxes the spec forbids), so the box layer below is
hand-written; everything else uses the standard library only.
"""
from __future__ import annotations

import asyncio
import contextlib
import errno
import itertools
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Coroutine

TS = 90_000                     # media timescale, and PTS rate
MAX_BODY = 4 * 1024 * 1024      # largest legal message body
CUT_KEY_PTS = 2 * TS            # 2 s: segment ends before a keyframe at/after it
CUT_ANY_PTS = 60 * TS           # 60 s: segment ends before any frame at/after it
MAX_PTS_GAP = 5 * TS            # 5 s jump ends the segment
FALLBACK_DUR = 3600             # duration of a lone frame (1/25 s at 90 kHz)
FLUSH_INTERVAL = 0.4            # s between fragment flushes + fsyncs
FLUSH_BYTES = 1 << 20           # flush early once this much is buffered
FULL_ERRNOS = frozenset({errno.ENOSPC, errno.EDQUOT, errno.EFBIG, errno.EXFULL})
CAMERA_RE = re.compile(r"\A[a-z0-9-]{1,40}\Z")
DOT_RE = re.compile(r"\A\.rec-(\d+)-(\d+)-(\d+)-(\d+)\Z")
# ISO/IEC 14496-12 SampleFlags: sample_is_non_sync_sample is BIT 16
# (mp4box.js reads (value >> 16) & 1; ffmpeg writes keyframes as 0x02000000
# and delta frames as 0x01010000). sample_depends_on sits at bits 25-24:
# 2 = "does not depend" (keyframe), 1 = "depends" (non-keyframe).
KEY_FLAGS = 0x02000000          # non_sync(bit16)=0 (sync), depends_on=2
NONKEY_FLAGS = 0x01010000       # non_sync(bit16)=1, depends_on=1
_PID = os.getpid()


def _log(msg: str) -> None:
    print(f"segments: {msg}", file=sys.stderr, flush=True)


TRACE: bool = False
EVENTS: list[str] = []


def _ev(msg: str) -> None:
    if TRACE:
        EVENTS.append(msg)
        if len(EVENTS) > 400:
            del EVENTS[:len(EVENTS) - 400]


# ---------------------------------------------------------------- MP4 boxes

def _u32(v: int) -> bytes:
    return struct.pack(">I", v & 0xFFFFFFFF)


def _u16(v: int) -> bytes:
    return struct.pack(">H", v & 0xFFFF)


def _box(t: bytes, p: bytes) -> bytes:
    return _u32(len(p) + 8) + t + p


def _fb(ver: int, flags: int = 0) -> bytes:
    return struct.pack(">I", (ver << 24) | flags)


_MATRIX = struct.pack(">9I", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)


def build_ftyp() -> bytes:
    return _box(b"ftyp", b"isom" + _u32(0x200) + b"isomiso2avc1mp41")


def build_moov(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    """One-track fragmented-MP4 init segment: ftyp is separate."""
    # AVCDecoderConfigurationRecord: 6 reserved bits + lengthSizeMinusOne(2)
    # byte is 0xFF for 4-byte NAL lengths; numSPS byte keeps its reserved
    # '111'. SPS profile bytes come from the SPS header (pad if very short).
    prof = sps[1:4].ljust(3, b"\x00")
    avcc = (bytes([1]) + prof + b"\xFF\xE1" + _u16(len(sps)) + sps
            + b"\x01" + _u16(len(pps)) + pps)
    name = b"segments"
    comp32 = bytes([len(name)]) + name + b"\x00" * (31 - len(name))
    avc1 = _box(b"avc1", b"\x00" * 6 + _u16(1) + b"\x00" * 16
                + _u16(width) + _u16(height)
                + _u32(0x00480000) + _u32(0x00480000) + _u32(0) + _u16(1)
                + comp32 + _u16(0x0018) + _u16(0xFFFF)
                + _box(b"avcC", avcc))
    stbl = _box(b"stbl", _box(b"stsd", _fb(0) + _u32(1) + avc1))
    vmhd = _box(b"vmhd", _fb(1, 1) + b"\x00" * 8)
    dref = _box(b"dref", _fb(0) + _u32(1) + _box(b"url ", _fb(0, 1)))
    minf = _box(b"minf", vmhd + _box(b"dinf", dref) + stbl)
    mdhd = _box(b"mdhd", _fb(0) + _u32(0) + _u32(0) + _u32(TS) + _u32(0)
                + _u32(0x55C70000))
    hdlr = _box(b"hdlr", _fb(0) + b"\x00\x00\x00\x00" + b"vide" + b"\x00" * 12
                + b"VideoHandler\x00")
    mdia = _box(b"mdia", mdhd + hdlr + minf)
    tkhd = _box(b"tkhd", _fb(0, 7) + _u32(0) + _u32(0) + _u32(1) + _u32(0)
                + _u32(0) + _u32(0) + _u32(0) + b"\x00" * 4
                + _u16(0) + _u16(0) + _u16(0) + _u16(0) + _MATRIX
                + _u32(width << 16) + _u32(height << 16))
    trak = _box(b"trak", tkhd + mdia)
    mvhd = _box(b"mvhd", _fb(0) + _u32(0) + _u32(0) + _u32(TS) + _u32(0)
                + _u32(0x00010000) + _u16(0x0100) + b"\x00" * 10 + _MATRIX
                + b"\x00" * 24 + _u32(2))
    trex = _box(b"trex", _fb(0) + _u32(1) + _u32(1) + _u32(0) + _u32(0) + _u32(0))
    return _box(b"moov", mvhd + trak + _box(b"mvex", trex))


def build_fragment(seq: int, base: int, samples: list[tuple[int, int, int]]) -> bytes:
    """moof for samples [(duration, size, sample_flags)]; data_offset lands on
    the mdat payload that the caller appends right after."""
    n = len(samples)
    tfdt = (_box(b"tfdt", _fb(1) + struct.pack(">Q", base)) if base >= 1 << 32
            else _box(b"tfdt", _fb(0) + _u32(base)))
    trun_len = 8 + 12 + 12 * n
    moof_len = 8 + 16 + 8 + 16 + len(tfdt) + trun_len
    body = b"".join(_u32(d) + _u32(s) + _u32(f) for d, s, f in samples)
    trun = _box(b"trun", _fb(0, 0x000701) + _u32(n) + _u32(moof_len + 8) + body)
    traf = _box(b"traf", _box(b"tfhd", _fb(0, 0x020000) + _u32(1)) + tfdt + trun)
    mfhd = _box(b"mfhd", _fb(0) + _u32(seq))
    return _box(b"moof", mfhd + traf)


# ------------------------------------------------------------ message parse

def parse_hello(body: bytes) -> tuple[str, int, int, int] | None:
    try:
        obj: Any = json.loads(body)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    cam = obj.get("camera")
    epoch = obj.get("epoch")
    w = obj.get("width")
    h = obj.get("height")
    if not isinstance(cam, str) or not CAMERA_RE.fullmatch(cam):
        return None
    for v in (epoch, w, h):
        if not isinstance(v, int) or isinstance(v, bool):
            return None
    if epoch < 0 or not 16 <= w <= 8192 or not 16 <= h <= 8192:
        return None
    return cam, epoch, w, h


def parse_config(body: bytes) -> tuple[bytes, bytes] | None:
    """SPS/PPS lengths must be >= 1 and cover the body exactly; the bytes
    themselves are opaque (the spec puts no NAL-type requirement on them)."""
    if len(body) < 4:
        return None
    l1 = int.from_bytes(body[:2], "big")
    if l1 == 0 or 2 + l1 + 2 > len(body):
        return None
    sps = body[2:2 + l1]
    rest = body[2 + l1:]
    l2 = int.from_bytes(rest[:2], "big")
    if l2 == 0 or len(rest) != 2 + l2:
        return None
    pps = rest[2:2 + l2]
    return sps, pps


def parse_frame_body(body: bytes) -> tuple[bool, int, bytes] | None:
    if len(body) < 13:
        return None
    flags = body[0]
    if flags & 0xFE:
        return None
    pts = int.from_bytes(body[1:9], "big")
    rest = body[9:]
    if not rest:
        return None
    p = 0
    while p + 4 <= len(rest):
        n = int.from_bytes(rest[p:p + 4], "big")
        if n == 0 or p + 4 + n > len(rest):
            return None
        p += 4 + n
    if p != len(rest):
        return None
    return bool(flags & 1), pts, rest


# ------------------------------------------------------------- mp4 scanner
# used at restart to rebuild complete segments from dot files

def _scan_trun(p: bytes) -> tuple[int, int] | None:
    flags = int.from_bytes(p[:4], "big") & 0xFFFFFF
    n = int.from_bytes(p[4:8], "big")
    q = 8
    if flags & 0x1:
        q += 4
    if flags & 0x4:
        q += 4
    dur_i = size_i = -1
    idx = 0
    if flags & 0x100:
        dur_i = idx
        idx += 1
    if flags & 0x200:
        size_i = idx
        idx += 1
    if flags & 0x400:
        idx += 1
    if flags & 0x800:
        idx += 1
    if size_i < 0 or n * idx * 4 > len(p) - q:
        return None
    durs = 0
    sizes = 0
    for i in range(n):
        if dur_i >= 0:
            o = q + (i * idx + dur_i) * 4
            durs += int.from_bytes(p[o:o + 4], "big")
        o = q + (i * idx + size_i) * 4
        sizes += int.from_bytes(p[o:o + 4], "big")
    return sizes, durs


def _scan_traf(p: bytes) -> tuple[int, int] | None:
    pos = 0
    total = (0, 0)
    got = False
    while pos + 8 <= len(p):
        size = int.from_bytes(p[pos:pos + 4], "big")
        typ = p[pos + 4:pos + 8]
        if size < 8 or pos + size > len(p):
            return None
        if typ == b"trun":
            r = _scan_trun(p[pos + 8:pos + size])
            if r is None:
                return None
            total = (r[0], r[1])
            got = True
        elif typ not in (b"tfhd", b"tfdt"):
            return None
        pos += size
    return total if got and total[0] > 0 else None


def _scan_moof(p: bytes) -> tuple[int, int] | None:
    pos = 0
    sizes = durs = 0
    seq = False
    traf = False
    while pos + 8 <= len(p):
        size = int.from_bytes(p[pos:pos + 4], "big")
        typ = p[pos + 4:pos + 8]
        if size < 8 or pos + size > len(p):
            return None
        if typ == b"mfhd":
            seq = True
        elif typ == b"traf":
            r = _scan_traf(p[pos + 8:pos + size])
            if r is None:
                return None
            sizes, durs = r
            traf = True
        else:
            return None
        pos += size
    return (sizes, durs) if seq and traf and sizes > 0 else None


def scan_mp4(data: bytes) -> tuple[int, int]:
    """(byte offset of last intact moof/mdat pair, sum of sample durations).

    Stops at the first box that is partial or out of place, so a torn tail
    written just before a crash can be truncated away."""
    pos = 0
    n = len(data)
    boundary = 0
    total = 0
    pend: tuple[int, int] | None = None
    expect = 0  # 0 ftyp, 1 moov, 2 moof, 3 mdat
    while True:
        if pos + 8 > n:
            break
        size = int.from_bytes(data[pos:pos + 4], "big")
        typ = data[pos + 4:pos + 8]
        if size < 8 or pos + size > n:
            break
        if expect == 0 and typ == b"ftyp":
            expect = 1
        elif expect == 1 and typ == b"moov":
            expect = 2
        elif expect == 2 and typ == b"moof":
            pend = _scan_moof(data[pos + 8:pos + size])
            if pend is None:
                break
            expect = 3
        elif expect == 3 and typ == b"mdat":
            if pend is None or size - 8 != pend[0]:
                break
            total += pend[1]
            boundary = pos + size
            pend = None
            expect = 2
        else:
            break
        pos += size
    return boundary, total


# --------------------------------------------------------------- file side

class SegWriter:
    """Append-only writer of one dot file.

    A failed append (disk full) leaves junk past `good`; `dirty` remembers to
    truncate back to `good` before the next write, so bytes that made it are
    always intact and no partial fragment is ever followed by new data.
    """

    def __init__(self, camdir: str, dot: str) -> None:
        self.camdir = camdir
        self.path = os.path.join(camdir, dot)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o644)
        self.good = 0
        self.dirty = False
        self.opened = True

    def append(self, data: bytes) -> bool:
        if not self.opened:      # finished or discarded: never write again
            return False
        try:
            if self.dirty:
                os.ftruncate(self.fd, self.good)
                self.dirty = False
            off = 0
            while off < len(data):
                off += os.write(self.fd, data[off:])
        except OSError as exc:
            if exc.errno in FULL_ERRNOS:
                self.dirty = True
                return False
            raise
        self.good += len(data)
        return True

    def fsync_data(self) -> bool:
        if not self.opened:
            return False
        try:
            os.fsync(self.fd)
            return True
        except OSError:
            return False

    def fsync_dir(self) -> bool:
        try:
            dfd = os.open(self.camdir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            return True
        except OSError:
            return False

    def _close_fd(self) -> None:
        if self.opened:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.opened = False

    def finalize(self, final_name: str) -> bool:
        """fsync the data, then atomically rename into the segment name."""
        if not self.opened:
            _ev("fin:closed")
            return False
        if self.dirty:
            try:
                os.ftruncate(self.fd, self.good)
                self.dirty = False
            except OSError:
                _ev("fin:trunc")
                return False
        if not self.fsync_data():
            _ev("fin:fsync")
            return False
        target = os.path.join(self.camdir, final_name)
        if os.path.exists(target):  # never change a named segment
            _ev("fin:exists")
            self._close_fd()
            return False
        try:
            os.rename(self.path, target)
            _ev(f"ren:{final_name}")
        except OSError:
            _ev("fin:rename")
            return False
        self._close_fd()
        self.fsync_dir()  # the rename itself must survive a power cut
        return True

    def discard(self) -> None:
        """Drop a dot file that holds no complete fragment."""
        self._close_fd()
        with contextlib.suppress(OSError):
            os.unlink(self.path)

    def close(self) -> None:
        self._close_fd()


@dataclass
class Frame:
    pts: int
    key: bool
    data: bytes
    dur: int | None = None


@dataclass
class Segment:
    epoch: int
    width: int
    height: int
    first_pts: int
    cfg: int
    w: SegWriter
    pending: list[Frame] = field(default_factory=list)
    last_pts: int | None = None
    fallback: int = FALLBACK_DUR
    frag_seq: int = 0
    total_dur: int = 0
    buf_bytes: int = 0
    # every append to this segment's file (timer flush, size flush, the
    # finalizer of a detached segment) holds this lock: fragment sequence
    # numbers never repeat and moof/mdat pairs never interleave.
    wlock: asyncio.Lock = field(default_factory=asyncio.Lock)

    @property
    def start(self) -> int:
        # PTS is 90 kHz; start is epoch_ms + floor(first PTS / 90)
        return self.epoch + self.first_pts // 90

    @property
    def final_name(self) -> str:
        return f"{self.start:013d}-{self.total_dur // 90}.mp4"


class CamConn:
    """One camera connection's protocol + recording state machine.

    Every byte written to a segment goes through that segment's `wlock`, so
    a timer flush, a size-triggered flush and a finalizer (cut or close) can
    never interleave two fragments or reuse an mfhd sequence number."""

    def __init__(self, srv: "Server", camera: str, epoch: int, width: int,
                 height: int, writer: asyncio.StreamWriter) -> None:
        self.srv = srv
        self.camera = camera
        self.epoch = epoch
        self.width = width
        self.height = height
        self.writer = writer
        self.cfg: tuple[bytes, bytes] | None = None
        self.cfg_id = 0
        self.seg: Segment | None = None
        self._resume: tuple[int, Frame] | None = None
        self._closed = False
        self._timer: asyncio.Task[None] | None = None
        self._flush_task: asyncio.Task[None] | None = None
        self._fsync_running = False
        self._fsync_dirty = False
        self._tasks: set[asyncio.Task[Any]] = set()
        self._finalizers: set[asyncio.Task[Any]] = set()

    def start(self) -> None:
        self._timer = asyncio.create_task(self._timer_loop())

    def _spawn(self, coro: Coroutine[Any, Any, Any]) -> None:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    def _spawn_finalizer(self, coro: Coroutine[Any, Any, Any]
                         ) -> asyncio.Task[None]:
        # not cancelled by close(): a segment must reach its name even when
        # the connection died while the disk was full
        t = asyncio.create_task(coro)
        self._finalizers.add(t)
        t.add_done_callback(self._finalizers.discard)
        return t

    # -- config --------------------------------------------------------------

    def handle_config(self, body: bytes) -> bool:
        parsed = parse_config(body)
        if parsed is None:
            return False
        if self.cfg is None:
            self.cfg = parsed
            return True
        if self.cfg == parsed:
            return True  # identical bytes change nothing
        if self.seg is not None:  # configuration change ends the segment
            self._end_segment(None)
        # frames received under the old config wait for the next keyframe;
        # a keyframe held for a disk-full retry predates the change: drop it
        self._resume = None
        self.cfg = parsed
        self.cfg_id += 1
        return True

    # -- frames --------------------------------------------------------------

    def handle_frame(self, body: bytes) -> bool:
        if self.cfg is None:
            _ev("F-nocfg")
            return False
        parsed = parse_frame_body(body)
        if parsed is None:
            return False
        key, pts, data = parsed
        _ev(f"fr{'K' if key else 'd'}{pts}seg={'y' if self.seg else 'n'}")
        if self._resume is not None:
            if key:  # disk was full: keep trying with the newest keyframe
                self._resume = (pts, Frame(pts, True, data))
            return True
        seg = self.seg
        if seg is not None:
            gap = pts - seg.last_pts if seg.last_pts is not None else None
            cut = pts - seg.first_pts        # distance from the segment start
            if (seg.cfg != self.cfg_id or gap is None or gap <= 0
                    or gap > MAX_PTS_GAP):
                self._end_segment(None)      # timeline break
                seg = None
            elif (key and cut >= CUT_KEY_PTS) or cut >= CUT_ANY_PTS:
                self._end_segment(gap)       # time cut: same timeline
                seg = None
        if seg is None:
            if not key:
                _ev("drop")
                return True                  # before first keyframe: drop
            seg = self._try_open(pts, Frame(pts, True, data))
            if seg is None:
                _ev("openfail")
                return True
        if seg.pending and seg.pending[-1].dur is None:
            seg.pending[-1].dur = pts - seg.pending[-1].pts
        seg.pending.append(Frame(pts, key, data))
        seg.buf_bytes += len(data)
        seg.fallback = pts - seg.last_pts if seg.last_pts is not None else FALLBACK_DUR
        seg.last_pts = pts
        if seg.buf_bytes >= FLUSH_BYTES and (
                self._flush_task is None or self._flush_task.done()):
            self._flush_task = asyncio.create_task(self._flush_pending())
        return True

    def _try_open(self, pts: int, fr: Frame) -> Segment | None:
        seg = self._open_segment(pts)
        if seg is None:
            self._resume = (pts, fr)
        return seg

    def _open_segment(self, pts: int) -> Segment | None:
        assert self.cfg is not None
        sps, pps = self.cfg
        camdir = os.path.join(self.srv.video_dir, self.camera)
        try:
            os.makedirs(camdir, exist_ok=True)
        except OSError:
            return None
        dot = f".rec-{self.epoch}-{pts}-{_PID}-{next(self.srv.counter)}"
        try:
            w = SegWriter(camdir, dot)
        except OSError:
            return None
        seg = Segment(epoch=self.epoch, width=self.width, height=self.height,
                      first_pts=pts, cfg=self.cfg_id, w=w)
        if not w.append(build_ftyp()
                        + build_moov(self.width, self.height, sps, pps)):
            w.discard()
            return None
        # make the dot file and its directory entry durable right away: a
        # power cut must not lose the only copy of fragments already written
        w.fsync_data()
        w.fsync_dir()
        self.seg = seg
        return seg

    def _end_segment(self, gap: int | None) -> None:
        seg = self.seg
        if seg is None:
            return
        if seg.pending:
            # a cut by a frame (keyframe / 60 s) makes it the last frame's
            # duration; a timeline break or close uses the previous gap
            seg.pending[-1].dur = gap if gap is not None else seg.fallback
        self.seg = None
        self._spawn_finalizer(self._finalize(seg))

    async def _flush_pending(self) -> None:
        seg = self.seg
        if seg is None or len(seg.pending) < 2:
            return
        async with seg.wlock:
            # re-check: a cut or close may have taken this segment over while
            # we waited for the lock (its finalizer owns the rest)
            if self.seg is not seg or len(seg.pending) < 2:
                return
            batch = seg.pending[:-1]
            seg.pending = seg.pending[-1:]
            seg.buf_bytes = 0
            if await self._write_locked(seg, batch):
                if self.seg is seg:
                    self._kick_fsync()
            else:
                # disk full: keep the frames for the next retry
                seg.pending = batch + seg.pending

    async def _timer_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(FLUSH_INTERVAL)
                if self._closed:
                    return
                if self._resume is not None:  # retry after disk-full
                    pts, fr = self._resume
                    seg = self._open_segment(pts)
                    if seg is not None:
                        self._resume = None
                        seg.pending.append(fr)
                        seg.fallback = FALLBACK_DUR
                        seg.last_pts = pts
                        continue
                await self._flush_pending()
        except asyncio.CancelledError:
            return

    async def _write_locked(self, seg: Segment, batch: list[Frame]) -> bool:
        """Append one moof+mdat; the caller must hold `seg.wlock`."""
        samples: list[tuple[int, int, int]] = [
            (f.dur if f.dur is not None else FALLBACK_DUR, len(f.data),
             KEY_FLAGS if f.key else NONKEY_FLAGS) for f in batch]
        moof = build_fragment(seg.frag_seq + 1, batch[0].pts - seg.first_pts,
                              samples)
        mdat = _box(b"mdat", b"".join(f.data for f in batch))
        _ev(f"wf{len(batch)}")
        ok = await asyncio.to_thread(seg.w.append, moof + mdat)
        _ev(f"wf={'ok' if ok else 'FAIL'}")
        if ok:
            seg.frag_seq += 1
            seg.total_dur += sum(d for d, _, _ in samples)
        return ok

    def _kick_fsync(self) -> None:
        if self._closed:
            return
        if self._fsync_running:
            self._fsync_dirty = True
            return
        self._fsync_running = True
        self._spawn(self._fsync_loop())

    async def _fsync_loop(self) -> None:
        try:
            while True:
                self._fsync_dirty = False
                seg = self.seg
                if seg is not None:
                    await asyncio.to_thread(seg.w.fsync_data)
                if not self._fsync_dirty:
                    return
        finally:
            self._fsync_running = False

    async def _finalize(self, seg: Segment) -> None:
        """Flush the committed tail, fsync, rename; retry while the disk is
        full. Holds the segment lock so it serializes with any flush still in
        flight, then owns the segment outright."""
        async with seg.wlock:
            if seg.pending:
                tries = 0
                while seg.pending:
                    if await self._write_locked(seg, seg.pending):
                        seg.pending = []
                        break
                    tries += 1
                    if tries % 40 == 0:
                        _log(f"waiting for disk space to flush {seg.w.path}")
                    await asyncio.sleep(0.25)
            if seg.frag_seq == 0:
                seg.w.discard()      # nothing durable in it: no valid segment
                return
            name = seg.final_name
            tries = 0
            while seg.w.opened:
                target = os.path.join(seg.w.camdir, name)
                if os.path.exists(target):
                    _log(f"refusing to overwrite existing {target}")
                    seg.w.discard()
                    return
                if await asyncio.to_thread(seg.w.finalize, name):
                    return
                tries += 1
                if tries % 40 == 0:
                    _log(f"waiting to rename {seg.w.path} -> {name}")
                await asyncio.sleep(0.25)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        seg = self.seg
        self.seg = None
        _ev(f"close:seg={'y' if seg else 'n'}")
        if seg is not None:
            # last frame: no successor in this timeline -> previous gap
            if seg.pending:
                seg.pending[-1].dur = seg.fallback
            task = self._spawn_finalizer(self._finalize(seg))
            # the segment must have its name within 1 s of the connection
            # ending; give the finalizer most of that, then let it finish in
            # the background (disk full)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.shield(task), 0.9)
        if self._timer is not None:
            self._timer.cancel()
        for t in list(self._tasks):
            t.cancel()
        # close without wait_closed(): awaiting it can block forever when we
        # end a connection the peer has not closed (camera replacement)
        try:
            self.writer.close()
        except (OSError, RuntimeError):
            pass


class Server:
    def __init__(self, video_dir: str) -> None:
        self.video_dir = video_dir
        self.conns: dict[str, CamConn] = {}
        self.counter = itertools.count()

    async def handle(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        conn: CamConn | None = None
        camera: str | None = None
        try:
            while True:
                try:
                    hdr = await reader.readexactly(5)
                except asyncio.IncompleteReadError:
                    _ev("EOF")
                    break
                t = hdr[:1]
                ln = int.from_bytes(hdr[1:], "big")
                if ln > MAX_BODY:
                    _ev("TOOLONG")
                    break
                try:
                    body = await reader.readexactly(ln)
                except asyncio.IncompleteReadError:
                    _ev("EOF2")
                    break
                _ev(f"m{t.decode(errors='replace')}")
                if t == b"H":
                    if conn is not None:
                        break  # second hello
                    info = parse_hello(body)
                    if info is None:
                        break
                    camera, epoch, width, height = info
                    conn = CamConn(self, camera, epoch, width, height, writer)
                    old = self.conns.get(camera)
                    self.conns[camera] = conn
                    conn.start()
                    if old is not None and old is not conn:
                        await old.close()
                elif t == b"C":
                    if conn is None or not conn.handle_config(body):
                        break
                elif t == b"F":
                    if conn is None or not conn.handle_frame(body):
                        break
                else:
                    break  # unknown type
        except (ConnectionError, OSError):
            pass
        finally:
            if conn is not None:
                await conn.close()
                if self.conns.get(camera) is conn:
                    del self.conns[camera]
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass


async def serve(port: int, video_dir: str) -> asyncio.Server:
    srv = Server(video_dir)
    return await asyncio.start_server(srv.handle, "127.0.0.1", port)


# ------------------------------------------------------- restart recovery

def recover(video_dir: str) -> None:
    """Give every dot file left by a crash its segment name, in <10 s."""
    try:
        cams = os.listdir(video_dir)
    except FileNotFoundError:
        return
    for cam in cams:
        cdir = os.path.join(video_dir, cam)
        if not os.path.isdir(cdir):
            continue
        try:
            names = os.listdir(cdir)
        except OSError:
            continue
        for name in names:
            if name.startswith("."):
                _recover_dot(cdir, name)


def _recover_dot(cdir: str, name: str) -> None:
    m = DOT_RE.fullmatch(name)
    path = os.path.join(cdir, name)
    if m is None:
        return  # not one of ours; leave it
    epoch, first_pts = int(m.group(1)), int(m.group(2))
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return
    boundary, total = scan_mp4(data)
    if boundary <= 0 or total <= 0:
        try:  # nothing durable was recorded: no valid segment to name
            os.unlink(path)
        except OSError:
            pass
        return
    try:
        fd = os.open(path, os.O_RDWR)
        try:
            if boundary < len(data):
                os.ftruncate(fd, boundary)
            os.fsync(fd)
        finally:
            os.close(fd)
        final = f"{epoch + first_pts // 90:013d}-{total // 90}.mp4"
        target = os.path.join(cdir, final)
        if os.path.exists(target):
            _log(f"segment {final} already exists; dropping {path}")
            os.unlink(path)
            return
        os.rename(path, target)
        dfd = os.open(cdir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        _log(f"recovery failed for {path}: {exc}")


def main() -> None:
    port = int(os.environ["PORT"])
    # the brief calls the data disk $VIDEO_DIR; the runner exports it as
    # DATA_DIR — accept either, VIDEO_DIR wins when both are set.
    video_dir = os.environ.get("VIDEO_DIR") or os.environ["DATA_DIR"]
    try:
        os.makedirs(video_dir, exist_ok=True)
        recover(video_dir)
    except OSError as exc:
        # never block the listener on the data disk; recording degrades
        # (ENOSPC-style retry loops) or no-ops until the disk is usable
        _log(f"startup with {video_dir}: {exc}")

    async def _amain() -> None:
        server = await serve(port, video_dir)
        async with server:
            await server.serve_forever()

    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

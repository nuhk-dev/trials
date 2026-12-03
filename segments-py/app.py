#!/usr/bin/env python3
"""Segments: record H.264 camera streams into fragmented MP4 segment files.

One reader thread per connection parses messages, applies the segment rules
and writes fragments straight into a hidden temporary file. One syncer thread
per connection fsyncs those files periodically and gives finished segments
their final name (fsync file, hard link to the final name, unlink the
temporary name, fsync the directory). On start-up, temporary files left by a
kill or power cut are cut back to their last complete fragment and named.
"""

from __future__ import annotations

import errno
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import traceback
from collections import deque
from dataclasses import dataclass
from typing import BinaryIO

MAX_BODY = 4 * 1024 * 1024
TIMESCALE = 90000
SPLIT_TICKS = 2 * TIMESCALE  # keyframe at least 2 s after the first PTS
MAX_SEGMENT_TICKS = 60 * TIMESCALE  # any frame at least 60 s after it
MAX_GAP_TICKS = 5 * TIMESCALE  # a PTS jump of more than 5 s
DEFAULT_DURATION = 3600
FLUSH_AGE = 0.35  # seconds a completed frame may wait before it is written
MAX_BUFFERED = 4 * 1024 * 1024  # bytes buffered before a fragment is forced
POLL_INTERVAL = 0.1  # socket timeout, so timers run without data
SYNC_INTERVAL = 0.3  # seconds between fsyncs of open files
MAX_MOOF = 4 * 1024 * 1024
MAX_MDAT = 64 * 1024 * 1024

CAMERA_RE = re.compile(r"[a-z0-9-]{1,40}")
TEMP_RE = re.compile(r"\.(\d+)-([0-9a-f]+)\.part")

SYNC_SAMPLE_FLAGS = 0x02000000  # depends on no other sample, sync sample
NON_SYNC_SAMPLE_FLAGS = 0x01010000  # depends on others, non-sync sample

MSG_HELLO = ord("H")
MSG_CONFIG = ord("C")
MSG_FRAME = ord("F")

LINK_FALLBACK_ERRNOS = {
    errno.EPERM,
    errno.EXDEV,
    errno.EMLINK,
    errno.ENOSYS,
    getattr(errno, "ENOTSUP", errno.EPERM),
    getattr(errno, "EOPNOTSUPP", errno.EPERM),
}


def log(message: str) -> None:
    try:
        sys.stderr.write(message + "\n")
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# MP4 boxes
# ---------------------------------------------------------------------------

MATRIX = struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)


def box(kind: bytes, *parts: bytes) -> bytes:
    size = 8 + sum(len(p) for p in parts)
    return struct.pack(">I", size) + kind + b"".join(parts)


def full_box(kind: bytes, version: int, flags: int, *parts: bytes) -> bytes:
    return box(kind, struct.pack(">I", (version << 24) | flags), *parts)


def init_segment(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    """ftyp + moov for one H.264 track (track 1, timescale 90000)."""
    ftyp = box(b"ftyp", b"isom", struct.pack(">I", 0x200), b"isom", b"iso6", b"avc1", b"mp41")
    mvhd = full_box(
        b"mvhd", 0, 0,
        struct.pack(">IIIIIH", 0, 0, TIMESCALE, 0, 0x00010000, 0x0100),
        bytes(10), MATRIX, bytes(24), struct.pack(">I", 2),
    )
    tkhd = full_box(
        b"tkhd", 0, 3,
        struct.pack(">IIIII", 0, 0, 1, 0, 0),
        bytes(8), struct.pack(">hhhH", 0, 0, 0, 0), MATRIX,
        struct.pack(">II", width << 16, height << 16),
    )
    mdhd = full_box(b"mdhd", 0, 0, struct.pack(">IIIIHH", 0, 0, TIMESCALE, 0, 0x55C4, 0))
    hdlr = full_box(b"hdlr", 0, 0, struct.pack(">I", 0), b"vide", bytes(12), b"VideoHandler\x00")
    vmhd = full_box(b"vmhd", 0, 1, bytes(8))
    dinf = box(b"dinf", full_box(b"dref", 0, 0, struct.pack(">I", 1), full_box(b"url ", 0, 1)))
    profile = (sps + bytes(4))[1:4]
    avcc = box(
        b"avcC", bytes([1]), profile, bytes([0xFF, 0xE1]),
        struct.pack(">H", len(sps)), sps,
        bytes([1]), struct.pack(">H", len(pps)), pps,
    )
    avc1 = box(
        b"avc1", bytes(6), struct.pack(">H", 1), bytes(16),
        struct.pack(">HHIII", width, height, 0x00480000, 0x00480000, 0),
        struct.pack(">H", 1), bytes(32), struct.pack(">Hh", 0x18, -1), avcc,
    )
    stsd = full_box(b"stsd", 0, 0, struct.pack(">I", 1), avc1)
    stts = full_box(b"stts", 0, 0, struct.pack(">I", 0))
    stsc = full_box(b"stsc", 0, 0, struct.pack(">I", 0))
    stsz = full_box(b"stsz", 0, 0, struct.pack(">II", 0, 0))
    stco = full_box(b"stco", 0, 0, struct.pack(">I", 0))
    stbl = box(b"stbl", stsd, stts, stsc, stsz, stco)
    minf = box(b"minf", vmhd, dinf, stbl)
    mdia = box(b"mdia", mdhd, hdlr, minf)
    trak = box(b"trak", tkhd, mdia)
    mvex = box(b"mvex", full_box(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 0, 0, 0)))
    moov = box(b"moov", mvhd, trak, mvex)
    return ftyp + moov


@dataclass(slots=True)
class Sample:
    dur: int
    data: bytes
    key: bool
    recv: float  # monotonic time the frame arrived


def build_fragment(seq: int, dts: int, samples: list[Sample]) -> bytes:
    """moof + mdat holding the samples."""
    n = len(samples)
    entries = b"".join(
        struct.pack(">III", s.dur, len(s.data), SYNC_SAMPLE_FLAGS if s.key else NON_SYNC_SAMPLE_FLAGS)
        for s in samples
    )
    # moof(8) + mfhd(16) + traf(8) + tfhd(16) + tfdt v1(20) + trun(20 + 12 n)
    moof_size = 88 + 12 * n
    trun = full_box(b"trun", 0, 0x000701, struct.pack(">Ii", n, moof_size + 8), entries)
    tfhd = full_box(b"tfhd", 0, 0x020000, struct.pack(">I", 1))
    tfdt = full_box(b"tfdt", 1, 0, struct.pack(">Q", dts))
    traf = box(b"traf", tfhd, tfdt, trun)
    moof = box(b"moof", full_box(b"mfhd", 0, 0, struct.pack(">I", seq)), traf)
    if len(moof) != moof_size:
        raise RuntimeError("moof size mismatch")
    payload = sum(len(s.data) for s in samples)
    mdat_header = struct.pack(">I", 8 + payload) + b"mdat"
    return b"".join([moof, mdat_header, *(s.data for s in samples)])


def valid_access_unit(buf: bytes | bytearray | memoryview, start: int, end: int) -> bool:
    """At least one NAL unit, each with a 4-byte length, none empty, exact fit."""
    if end - start < 5:
        return False
    p = start
    while p < end:
        if p + 4 > end:
            return False
        n = int.from_bytes(buf[p:p + 4], "big")
        if n == 0 or p + 4 + n > end:
            return False
        p += 4 + n
    return True


# ---------------------------------------------------------------------------
# Files and durability
# ---------------------------------------------------------------------------

def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[n:]


def place(temp: str, final: str) -> None:
    """Give temp the final name without ever replacing an existing segment."""
    try:
        os.link(temp, final)
        return
    except FileExistsError:
        return  # a segment already has this name; it is never changed
    except OSError as e:
        if e.errno not in LINK_FALLBACK_ERRNOS:
            raise
    if os.path.exists(final):
        return
    os.rename(temp, final)


def segment_name(start: int, ticks: int) -> str:
    return f"{start:013d}-{ticks // 90}.mp4"


@dataclass(eq=False, slots=True)
class OpenFile:
    fd: int
    temp: str
    cam_dir: str
    video_dir: str
    sync_parent: bool
    dirty: bool = True
    dir_synced: bool = False


@dataclass(eq=False, slots=True)
class Job:
    finalize: bool  # True: name it; False: delete it
    of: OpenFile
    final: str
    size: int
    stage: int = 0


class Syncer(threading.Thread):
    """Owns the file descriptors of one connection once they are opened."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.cond = threading.Condition()
        self.files: list[OpenFile] = []
        self.jobs: deque[Job] = deque()
        self.retry: list[Job] = []
        self.closing = False

    def register(self, of: OpenFile) -> None:
        with self.cond:
            self.files.append(of)

    def finalize(self, of: OpenFile, final: str, size: int) -> None:
        with self.cond:
            self.jobs.append(Job(True, of, final, size))
            self.cond.notify()

    def discard(self, of: OpenFile) -> None:
        with self.cond:
            self.jobs.append(Job(False, of, "", 0))
            self.cond.notify()

    def close(self) -> None:
        with self.cond:
            self.closing = True
            self.cond.notify()

    def run(self) -> None:
        next_sync = time.monotonic() + SYNC_INTERVAL
        while True:
            with self.cond:
                while True:
                    if self.jobs:
                        break
                    if self.closing and not self.files and not self.retry:
                        break
                    now = time.monotonic()
                    if now >= next_sync:
                        break
                    self.cond.wait(next_sync - now)
                jobs = list(self.jobs)
                self.jobs.clear()
                for job in jobs:
                    if job.of in self.files:
                        self.files.remove(job.of)
                files = list(self.files)
                finished = self.closing and not self.files and not self.retry and not jobs
            if finished:
                return
            for job in jobs:
                self.run_job(job)
            if time.monotonic() >= next_sync:
                for of in files:
                    self.sync_file(of)
                pending = self.retry
                self.retry = []
                for job in pending:
                    self.run_job(job)
                next_sync = time.monotonic() + SYNC_INTERVAL

    def sync_file(self, of: OpenFile) -> None:
        if not of.dirty and of.dir_synced:
            return
        of.dirty = False
        try:
            os.fsync(of.fd)
            if not of.dir_synced:
                fsync_dir(of.cam_dir)
                if of.sync_parent:
                    fsync_dir(of.video_dir)
                of.dir_synced = True
        except OSError as e:
            of.dirty = True
            log(f"fsync {of.temp}: {e}")

    def run_job(self, job: Job) -> None:
        try:
            if job.finalize:
                self.finalize_now(job)
            else:
                self.discard_now(job)
        except Exception as e:
            log(f"finishing {job.of.temp}: {e}")
            self.retry.append(job)

    @staticmethod
    def finalize_now(job: Job) -> None:
        of = job.of
        if job.stage == 0:
            os.ftruncate(of.fd, job.size)  # drop any partly written fragment
            os.fsync(of.fd)
            job.stage = 1
        if job.stage == 1:
            place(of.temp, job.final)
            job.stage = 2
        if job.stage == 2:
            try:
                os.unlink(of.temp)
            except FileNotFoundError:
                pass
            job.stage = 3
        if job.stage == 3:
            fsync_dir(of.cam_dir)
            if of.sync_parent and not of.dir_synced:
                fsync_dir(of.video_dir)
            job.stage = 4
        if job.stage == 4:
            try:
                os.close(of.fd)
            except OSError:
                pass
            job.stage = 5

    @staticmethod
    def discard_now(job: Job) -> None:
        of = job.of
        if job.stage == 0:
            try:
                os.close(of.fd)
            except OSError:
                pass
            job.stage = 1
        if job.stage == 1:
            try:
                os.unlink(of.temp)
            except FileNotFoundError:
                pass
            job.stage = 2
        if job.stage == 2:
            fsync_dir(of.cam_dir)
            job.stage = 3


# ---------------------------------------------------------------------------
# Segments
# ---------------------------------------------------------------------------

class Segment:
    """One segment being recorded: buffered samples and its temporary file."""

    def __init__(
        self, video_dir: str, camera: str, start: int, first_pts: int,
        width: int, height: int, sps: bytes, pps: bytes, syncer: Syncer, sync_parent: bool,
    ) -> None:
        self.video_dir = video_dir
        self.cam_dir = os.path.join(video_dir, camera)
        self.start = start
        self.first_pts = first_pts
        self.width = width
        self.height = height
        self.sps = sps
        self.pps = pps
        self.syncer = syncer
        self.sync_parent = sync_parent
        self.samples: list[Sample] = []
        self.buffered = 0
        self.of: OpenFile | None = None
        self.written = 0  # bytes of complete fragments in the file
        self.seq = 1
        self.frags = 0
        self.dts = 0  # ticks of samples already written
        self.dead = False

    def final_path(self) -> str:
        return os.path.join(self.cam_dir, segment_name(self.start, self.dts))

    def due(self, now: float) -> bool:
        if not self.samples:
            return False
        return self.buffered >= MAX_BUFFERED or now - self.samples[0].recv >= FLUSH_AGE

    def add(self, sample: Sample) -> None:
        self.samples.append(sample)
        self.buffered += len(sample.data)

    def open_file(self) -> OpenFile:
        os.makedirs(self.cam_dir, exist_ok=True)
        temp = os.path.join(self.cam_dir, f".{self.start:013d}-{os.urandom(8).hex()}.part")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o644)
        of = OpenFile(fd, temp, self.cam_dir, self.video_dir, self.sync_parent)
        self.syncer.register(of)
        return of

    def flush(self) -> bool:
        """Write buffered samples as one fragment. False: the segment failed."""
        if self.dead:
            return False
        if not self.samples:
            return True
        try:
            fragment = build_fragment(self.seq, self.dts, self.samples)
            if self.of is None:
                self.of = self.open_file()
                data = init_segment(self.width, self.height, self.sps, self.pps) + fragment
            else:
                data = fragment
            write_all(self.of.fd, data)
        except OSError as e:
            log(f"write failed for {self.cam_dir}: {e}")
            self.fail()
            return False
        self.written += len(data)
        self.seq += 1
        self.frags += 1
        self.dts += sum(s.dur for s in self.samples)
        self.samples.clear()
        self.buffered = 0
        self.of.dirty = True
        return True

    def fail(self) -> None:
        """Keep the fragments already written; lose the rest of this segment."""
        self.samples.clear()
        self.buffered = 0
        self.dead = True
        of = self.of
        self.of = None
        if of is None:
            return
        if self.frags > 0:
            self.syncer.finalize(of, self.final_path(), self.written)
        else:
            self.syncer.discard(of)

    def finish(self) -> None:
        if self.dead:
            return
        if not self.flush():
            return
        self.dead = True
        of = self.of
        self.of = None
        if of is not None:
            if self.frags > 0:
                self.syncer.finalize(of, self.final_path(), self.written)
            else:
                self.syncer.discard(of)


# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------

class ProtocolError(Exception):
    pass


class MsgReader:
    """Incremental message reader over a socket with a timeout."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.header = bytearray(5)
        self.hpos = 0
        self.body: bytearray | None = None
        self.bpos = 0
        self.kind = 0

    def _recv(self, view: memoryview) -> int | None:
        try:
            n = self.sock.recv_into(view)
        except TimeoutError:
            return None
        if n == 0:
            raise EOFError()
        return n

    def poll(self) -> tuple[int, bytearray] | None:
        """At most one recv; returns a complete message or None."""
        if self.body is None:
            n = self._recv(memoryview(self.header)[self.hpos:])
            if n is None:
                return None
            self.hpos += n
            if self.hpos < 5:
                return None
            kind = self.header[0]
            length = int.from_bytes(self.header[1:5], "big")
            if kind not in (MSG_HELLO, MSG_CONFIG, MSG_FRAME):
                raise ProtocolError("unknown message type")
            if length > MAX_BODY:
                raise ProtocolError("body too long")
            self.kind = kind
            self.body = bytearray(length)
            self.bpos = 0
            self.hpos = 0
        else:
            n = self._recv(memoryview(self.body)[self.bpos:])
            if n is None:
                return None
            self.bpos += n
        body = self.body
        if body is None or self.bpos < len(body):
            return None
        self.body = None
        return self.kind, body


class Registry:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cameras: dict[str, Connection] = {}

    def claim(self, camera: str, conn: Connection) -> None:
        with self.lock:
            old = self.cameras.get(camera)
            self.cameras[camera] = conn
        if old is not None and old is not conn:
            old.kick()

    def release(self, camera: str, conn: Connection) -> None:
        with self.lock:
            if self.cameras.get(camera) is conn:
                del self.cameras[camera]


@dataclass(slots=True)
class Pending:
    pts: int
    key: bool
    data: bytes
    recv: float
    recorded: bool


def is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class Connection(threading.Thread):
    def __init__(self, sock: socket.socket, video_dir: str, registry: Registry) -> None:
        super().__init__(daemon=True)
        self.sock = sock
        self.video_dir = video_dir
        self.registry = registry
        self.syncer = Syncer()
        self.stopped = False
        self.camera: str | None = None
        self.epoch = 0
        self.width = 0
        self.height = 0
        self.config: tuple[bytes, bytes] | None = None
        self.seg: Segment | None = None
        self.prev: Pending | None = None
        self.prev_dur: int | None = None
        self.sync_parent = True  # fsync $VIDEO_DIR for this connection's first file

    def kick(self) -> None:
        self.stopped = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def run(self) -> None:
        self.syncer.start()
        try:
            self.sock.settimeout(POLL_INTERVAL)
            reader = MsgReader(self.sock)
            while not self.stopped:
                msg = reader.poll()
                if msg is not None:
                    self.handle(msg[0], msg[1])
                self.tick()
        except (ProtocolError, EOFError, OSError):
            pass
        except Exception:
            log(traceback.format_exc())
        finally:
            try:
                self.close_timeline()
            except Exception:
                log(traceback.format_exc())
            if self.camera is not None:
                self.registry.release(self.camera, self)
            self.syncer.close()
            try:
                self.sock.close()
            except OSError:
                pass

    # -- messages ----------------------------------------------------------

    def handle(self, kind: int, body: bytearray) -> None:
        if self.camera is None:
            if kind != MSG_HELLO:
                raise ProtocolError("expected hello")
            self.on_hello(body)
        elif kind == MSG_HELLO:
            raise ProtocolError("second hello")
        elif kind == MSG_CONFIG:
            self.on_config(body)
        elif kind == MSG_FRAME:
            self.on_frame_message(body)
        else:
            raise ProtocolError("unknown message type")

    def on_hello(self, body: bytearray) -> None:
        # A valid hello has exactly one object and no arrays; refusing deep
        # nesting keeps the JSON parser's recursion shallow.
        if body.count(b"{") + body.count(b"[") > 8:
            raise ProtocolError("bad hello")
        try:
            obj = json.loads(bytes(body))
        except (ValueError, RecursionError) as e:
            raise ProtocolError("bad hello") from e
        if not isinstance(obj, dict):
            raise ProtocolError("bad hello")
        camera = obj.get("camera")
        epoch = obj.get("epoch")
        width = obj.get("width")
        height = obj.get("height")
        if not isinstance(camera, str) or CAMERA_RE.fullmatch(camera) is None:
            raise ProtocolError("bad camera")
        if not is_int(epoch) or not is_int(width) or not is_int(height):
            raise ProtocolError("bad hello")
        assert isinstance(epoch, int) and isinstance(width, int) and isinstance(height, int)
        if epoch < 0 or not 16 <= width <= 8192 or not 16 <= height <= 8192:
            raise ProtocolError("bad hello")
        self.camera = camera
        self.epoch = epoch
        self.width = width
        self.height = height
        self.registry.claim(camera, self)

    def on_config(self, body: bytearray) -> None:
        size = len(body)
        if size < 2:
            raise ProtocolError("bad configuration")
        n = int.from_bytes(body[0:2], "big")
        p = 2 + n
        if n == 0 or p + 2 > size:
            raise ProtocolError("bad configuration")
        m = int.from_bytes(body[p:p + 2], "big")
        if m == 0 or p + 2 + m != size:
            raise ProtocolError("bad configuration")
        config = (bytes(body[2:p]), bytes(body[p + 2:]))
        if config == self.config:
            return
        if self.config is not None:
            self.close_timeline()
        self.config = config

    def on_frame_message(self, body: bytearray) -> None:
        if self.config is None:
            raise ProtocolError("frame before configuration")
        if len(body) < 9 + 5:
            raise ProtocolError("bad frame")
        flags = body[0]
        if flags & 0xFE:
            raise ProtocolError("bad frame flags")
        pts = int.from_bytes(body[1:9], "big")
        if not valid_access_unit(body, 9, len(body)):
            raise ProtocolError("bad access unit")
        self.on_frame(bool(flags & 1), pts, bytes(body[9:]), time.monotonic())

    # -- segment rules -----------------------------------------------------

    def on_frame(self, key: bool, pts: int, data: bytes, now: float) -> None:
        prev = self.prev
        if prev is not None:
            delta = pts - prev.pts
            if delta <= 0 or delta > MAX_GAP_TICKS:
                self.close_timeline()
            else:
                if prev.recorded:
                    self.append(prev, delta, now)
                self.prev_dur = delta
        recorded = False
        seg = self.seg
        if seg is not None:
            age = pts - seg.first_pts
            if (key and age >= SPLIT_TICKS) or age >= MAX_SEGMENT_TICKS:
                self.end_segment()
            else:
                recorded = True
        if self.seg is None and key:
            assert self.camera is not None and self.config is not None
            self.seg = Segment(
                self.video_dir, self.camera, self.epoch + pts // 90, pts,
                self.width, self.height, self.config[0], self.config[1],
                self.syncer, self.sync_parent,
            )
            self.sync_parent = False
            recorded = True
        self.prev = Pending(pts, key, data, now, recorded)

    def append(self, frame: Pending, dur: int, now: float) -> None:
        seg = self.seg
        if seg is None:
            frame.recorded = False
            return
        seg.add(Sample(dur, frame.data, frame.key, frame.recv))
        if seg.due(now) and not seg.flush():
            self.segment_failed()

    def segment_failed(self) -> None:
        self.seg = None
        if self.prev is not None:
            self.prev.recorded = False

    def end_segment(self) -> None:
        seg = self.seg
        self.seg = None
        if seg is not None:
            seg.finish()
        if self.prev is not None:
            self.prev.recorded = False

    def close_timeline(self) -> None:
        """The last frame has no next frame: it gets the previous duration."""
        prev = self.prev
        if prev is not None and prev.recorded:
            dur = self.prev_dur if self.prev_dur is not None else DEFAULT_DURATION
            self.append(prev, dur, time.monotonic())
        self.end_segment()
        self.prev = None
        self.prev_dur = None

    def tick(self) -> None:
        seg = self.seg
        if seg is not None and seg.due(time.monotonic()) and not seg.flush():
            self.segment_failed()


# ---------------------------------------------------------------------------
# Recovery after a kill or power cut
# ---------------------------------------------------------------------------

def box_at(f: BinaryIO, off: int, size: int) -> tuple[bytes, int, int] | None:
    """(type, box size, header size) of a box lying wholly inside the file."""
    if off + 8 > size:
        return None
    f.seek(off)
    head = f.read(8)
    if len(head) != 8:
        return None
    box_size = int.from_bytes(head[0:4], "big")
    kind = head[4:8]
    header = 8
    if box_size == 1:
        if off + 16 > size:
            return None
        ext = f.read(8)
        if len(ext) != 8:
            return None
        box_size = int.from_bytes(ext, "big")
        header = 16
    if box_size < header or off + box_size > size:
        return None
    return kind, box_size, header


def child_boxes(buf: bytes, start: int, end: int) -> list[tuple[bytes, int, int]] | None:
    """(type, payload start, payload end) of the boxes filling buf[start:end]."""
    out: list[tuple[bytes, int, int]] = []
    p = start
    while p < end:
        if p + 8 > end:
            return None
        n = int.from_bytes(buf[p:p + 4], "big")
        if n < 8 or p + n > end:
            return None
        out.append((bytes(buf[p + 4:p + 8]), p + 8, p + n))
        p += n
    return out


def parse_moof(moof: bytes, seq: int, dts: int, first: bool) -> tuple[int, list[int]] | None:
    """Check a moof as written by this program; returns (ticks, sample sizes)."""
    top = child_boxes(moof, 8, len(moof))
    if top is None or len(top) != 2 or top[0][0] != b"mfhd" or top[1][0] != b"traf":
        return None
    _, a, b = top[0]
    if b - a != 8 or int.from_bytes(moof[a + 4:a + 8], "big") != seq:
        return None
    traf = child_boxes(moof, top[1][1], top[1][2])
    if traf is None or [t[0] for t in traf] != [b"tfhd", b"tfdt", b"trun"]:
        return None
    _, a, b = traf[0]
    if b - a < 8 or int.from_bytes(moof[a + 4:a + 8], "big") != 1:
        return None
    _, a, b = traf[1]
    if b - a == 12 and moof[a] == 1:
        base = int.from_bytes(moof[a + 4:a + 12], "big")
    elif b - a == 8 and moof[a] == 0:
        base = int.from_bytes(moof[a + 4:a + 8], "big")
    else:
        return None
    if base != dts:
        return None
    _, a, b = traf[2]
    if b - a < 8:
        return None
    flags = int.from_bytes(moof[a + 1:a + 4], "big")
    if flags & 0x001 == 0 or flags & 0x300 != 0x300 or flags & 0x800:
        return None
    count = int.from_bytes(moof[a + 4:a + 8], "big")
    p = a + 8
    if p + 4 > b:
        return None
    data_offset = int.from_bytes(moof[p:p + 4], "big", signed=True)
    p += 4
    if data_offset != len(moof) + 8:
        return None
    first_flags: int | None = None
    if flags & 0x004:
        if p + 4 > b:
            return None
        first_flags = int.from_bytes(moof[p:p + 4], "big")
        p += 4
    entry = 8 + (4 if flags & 0x400 else 0)
    if count < 1 or p + entry * count != b:
        return None
    ticks = 0
    sizes: list[int] = []
    for i in range(count):
        ticks += int.from_bytes(moof[p:p + 4], "big")
        sizes.append(int.from_bytes(moof[p + 4:p + 8], "big"))
        sample_flags = first_flags if i == 0 and first_flags is not None else None
        if flags & 0x400:
            sample_flags = int.from_bytes(moof[p + 8:p + 12], "big")
        if i == 0 and first and (sample_flags is None or sample_flags & 0x00010000):
            return None
        p += entry
    return ticks, sizes


def scan_segment(f: BinaryIO, size: int) -> tuple[int, int, int]:
    """(end of last complete fragment, ticks, fragment count)."""
    head = box_at(f, 0, size)
    if head is None or head[0] != b"ftyp":
        return 0, 0, 0
    off = head[1]
    head = box_at(f, off, size)
    if head is None or head[0] != b"moov":
        return 0, 0, 0
    off += head[1]
    good = off
    ticks = 0
    frags = 0
    while True:
        head = box_at(f, off, size)
        if head is None or head[0] != b"moof" or head[2] != 8 or head[1] > MAX_MOOF:
            break
        f.seek(off)
        moof = f.read(head[1])
        if len(moof) != head[1]:
            break
        parsed = parse_moof(moof, frags + 1, ticks, frags == 0)
        if parsed is None:
            break
        frag_ticks, sizes = parsed
        total = sum(sizes)
        mdat_off = off + head[1]
        mhead = box_at(f, mdat_off, size)
        if mhead is None or mhead[0] != b"mdat" or mhead[2] != 8 or mhead[1] != 8 + total:
            break
        if total > MAX_MDAT:
            break
        f.seek(mdat_off + 8)
        data = f.read(total)
        if len(data) != total:
            break
        p = 0
        ok = True
        for n in sizes:
            if not valid_access_unit(data, p, p + n):
                ok = False
                break
            p += n
        if not ok:
            break
        off = mdat_off + mhead[1]
        good = off
        ticks += frag_ticks
        frags += 1
    return good, ticks, frags


def recover_file(path: str) -> None:
    cam_dir, name = os.path.split(path)
    match = TEMP_RE.fullmatch(name)
    if match is None:
        return
    start = int(match.group(1))
    with open(path, "r+b") as f:
        size = os.fstat(f.fileno()).st_size
        good, ticks, frags = scan_segment(f, size)
        if frags > 0:
            if good != size:
                f.truncate(good)
            f.flush()
            os.fsync(f.fileno())
    if frags == 0:
        os.unlink(path)
        fsync_dir(cam_dir)
        return
    place(path, os.path.join(cam_dir, segment_name(start, ticks)))
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    fsync_dir(cam_dir)


def find_temp_files(video_dir: str) -> list[str]:
    found: list[str] = []
    try:
        cams = list(os.scandir(video_dir))
    except OSError:
        return found
    for cam in cams:
        try:
            if not cam.is_dir(follow_symlinks=False):
                continue
            for entry in os.scandir(cam.path):
                if entry.name.startswith(".") and TEMP_RE.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                    found.append(entry.path)
        except OSError:
            continue
    return found


def recover_all(paths: list[str]) -> None:
    for path in paths:
        for attempt in range(3):
            try:
                recover_file(path)
                break
            except FileNotFoundError:
                break
            except Exception as e:
                log(f"recovering {path}: {e}")
                time.sleep(0.5)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    port = int(os.environ["PORT"])
    video_dir = os.path.abspath(os.environ["VIDEO_DIR"])
    os.makedirs(video_dir, exist_ok=True)
    leftovers = find_temp_files(video_dir)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(128)

    threading.Thread(target=recover_all, args=(leftovers,), daemon=True).start()

    registry = Registry()
    while True:
        try:
            conn, _ = server.accept()
        except OSError as e:
            log(f"accept: {e}")
            time.sleep(0.01)
            continue
        try:
            Connection(conn, video_dir, registry).start()
        except Exception as e:
            log(f"starting connection: {e}")
            try:
                conn.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()

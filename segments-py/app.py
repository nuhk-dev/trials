"""Segments: records H.264 camera streams into crash-safe fragmented MP4 segment files.

One thread per camera connection reads messages, cuts segments and writes each
segment to a hidden temporary file as a growing fragmented MP4 (ftyp, moov, then
moof+mdat fragments). The file is flushed every 0.25 s and fsynced every 0.5 s,
and is renamed to its segment name only after a final fsync. At startup, temporary
files left by an earlier run are cut back to their last complete, valid fragment
and renamed, so nothing written before a kill or power cut is lost.
"""

from __future__ import annotations

import errno
import json
import os
import re
import socket
import struct
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Final

# --------------------------------------------------------------------------- constants

MAX_BODY: Final[int] = 4 * 1024 * 1024
CAMERA_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9-]{1,40}")

MSG_HELLO: Final[int] = 0x48  # 'H'
MSG_CONFIG: Final[int] = 0x43  # 'C'
MSG_FRAME: Final[int] = 0x46  # 'F'
KNOWN_TYPES: Final[frozenset[int]] = frozenset((MSG_HELLO, MSG_CONFIG, MSG_FRAME))

SPLIT_KEY: Final[int] = 2 * 90000  # keyframe at least 2 s after the first PTS
SPLIT_ANY: Final[int] = 60 * 90000  # any frame at least 60 s after the first PTS
MAX_GAP: Final[int] = 5 * 90000  # PTS jump of more than 5 s
DEFAULT_DUR: Final[int] = 3600

FLUSH_AGE: Final[float] = 0.25  # seconds a ready frame may wait before being written
FLUSH_BYTES: Final[int] = 2 * 1024 * 1024
SYNC_AGE: Final[float] = 0.5  # seconds between fsyncs of a file with new data
TICK: Final[float] = 0.1  # socket read timeout, so timers run without input
RECV_SIZE: Final[int] = 256 * 1024

SYNC_FLAGS: Final[int] = 0x02000000  # sample_depends_on=2, is_non_sync_sample=0
NONSYNC_FLAGS: Final[int] = 0x01010000  # sample_depends_on=1, is_non_sync_sample=1

MAX_MOOV: Final[int] = 1024 * 1024
MAX_MOOF: Final[int] = 16 * 1024 * 1024
MAX_MDAT: Final[int] = 64 * 1024 * 1024

RUN_ID: Final[str] = uuid.uuid4().hex[:12]
TEMP_RE: Final[re.Pattern[str]] = re.compile(r"\.(\d{1,20})-([0-9a-f]{12})-([0-9a-f]+)\.part")

_fdatasync: Callable[[int], None] = getattr(os, "fdatasync", os.fsync)
_O_CLOEXEC: Final[int] = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY: Final[int] = getattr(os, "O_DIRECTORY", 0)

Buf = bytes | bytearray | memoryview


class ProtocolError(Exception):
    """The connection broke the protocol and must end."""


# --------------------------------------------------------------------------- file helpers


def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | _O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_dir(path: str) -> None:
    if os.path.isdir(path):
        return
    try:
        os.mkdir(path, 0o755)
    except FileExistsError:
        pass
    fsync_dir(os.path.dirname(path))


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while len(view) > 0:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(errno.ENOSPC, "short write")
        view = view[n:]


_name_lock = threading.Lock()
_name_counter = 0


def temp_name(start_ms: int) -> str:
    global _name_counter
    with _name_lock:
        _name_counter += 1
        count = _name_counter
    return f".{start_ms:013d}-{RUN_ID}-{count:x}.part"


def final_name(start_ms: int, length_ticks: int) -> str:
    return f"{start_ms:013d}-{length_ticks // 90}.mp4"


# --------------------------------------------------------------------------- MP4 boxes


def box(kind: bytes, *parts: bytes) -> bytes:
    payload = b"".join(parts)
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def full_box(kind: bytes, version: int, flags: int, *parts: bytes) -> bytes:
    return box(kind, struct.pack(">I", (version << 24) | flags), *parts)


MATRIX: Final[bytes] = struct.pack(
    ">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000
)

FTYP: Final[bytes] = box(b"ftyp", b"isom", struct.pack(">I", 0x200), b"isom", b"iso6", b"avc1", b"mp41")


def build_header(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    """ftyp + moov for one H.264 track with the given configuration."""
    prof = (sps + b"\x00\x00\x00\x00")[1:4]
    avcc = box(
        b"avcC",
        bytes((1, prof[0], prof[1], prof[2], 0xFF, 0xE1)),
        struct.pack(">H", len(sps)),
        sps,
        b"\x01",
        struct.pack(">H", len(pps)),
        pps,
    )
    avc1 = box(
        b"avc1",
        bytes(6),
        struct.pack(">H", 1),
        bytes(16),
        struct.pack(">HHIIIH", width, height, 0x00480000, 0x00480000, 0, 1),
        bytes(32),
        struct.pack(">Hh", 0x0018, -1),
        avcc,
    )
    stbl = box(
        b"stbl",
        full_box(b"stsd", 0, 0, struct.pack(">I", 1), avc1),
        full_box(b"stts", 0, 0, struct.pack(">I", 0)),
        full_box(b"stsc", 0, 0, struct.pack(">I", 0)),
        full_box(b"stsz", 0, 0, struct.pack(">II", 0, 0)),
        full_box(b"stco", 0, 0, struct.pack(">I", 0)),
    )
    minf = box(
        b"minf",
        full_box(b"vmhd", 0, 1, struct.pack(">HHHH", 0, 0, 0, 0)),
        box(b"dinf", full_box(b"dref", 0, 0, struct.pack(">I", 1), full_box(b"url ", 0, 1))),
        stbl,
    )
    mdia = box(
        b"mdia",
        full_box(b"mdhd", 0, 0, struct.pack(">IIIIHH", 0, 0, 90000, 0, 0x55C4, 0)),
        full_box(b"hdlr", 0, 0, struct.pack(">I", 0), b"vide", bytes(12), b"VideoHandler\x00"),
        minf,
    )
    tkhd = full_box(
        b"tkhd",
        0,
        3,
        struct.pack(">IIIIIIIhhhH", 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0),
        MATRIX,
        struct.pack(">II", width << 16, height << 16),
    )
    mvhd = full_box(
        b"mvhd",
        0,
        0,
        struct.pack(">IIIIIHHII", 0, 0, 90000, 0, 0x00010000, 0x0100, 0, 0, 0),
        MATRIX,
        bytes(24),
        struct.pack(">I", 2),
    )
    mvex = box(b"mvex", full_box(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 0, 0, 0)))
    moov = box(b"moov", mvhd, box(b"trak", tkhd, mdia), mvex)
    return FTYP + moov


class Frame:
    __slots__ = ("pts", "key", "data", "dur")
    pts: int
    key: bool
    data: Buf
    dur: int

    def __init__(self, pts: int, key: bool, data: Buf) -> None:
        self.pts = pts
        self.key = key
        self.data = data
        self.dur = 0


def build_fragment(seq: int, base: int, frames: list[Frame]) -> bytes:
    """moof + mdat holding the frames; base is the tfdt (relative to the segment)."""
    n = len(frames)
    entries = bytearray()
    payload = 0
    for f in frames:
        size = len(f.data)
        payload += size
        entries += struct.pack(">III", f.dur, size, SYNC_FLAGS if f.key else NONSYNC_FLAGS)
    moof_size = 88 + 12 * n
    moof = box(
        b"moof",
        full_box(b"mfhd", 0, 0, struct.pack(">I", seq)),
        box(
            b"traf",
            full_box(b"tfhd", 0, 0x020000, struct.pack(">I", 1)),
            full_box(b"tfdt", 1, 0, struct.pack(">Q", base)),
            full_box(b"trun", 0, 0x000701, struct.pack(">Ii", n, moof_size + 8), bytes(entries)),
        ),
    )
    parts: list[Buf] = [moof, struct.pack(">I", 8 + payload), b"mdat"]
    parts.extend(f.data for f in frames)
    return b"".join(parts)


def valid_au(data: Buf, start: int, end: int) -> bool:
    """At least one NAL unit, each with a 4-byte length, none empty, filling exactly."""
    pos = start
    if pos >= end:
        return False
    while pos < end:
        if end - pos < 4:
            return False
        n = int.from_bytes(data[pos : pos + 4], "big")
        if n == 0:
            return False
        pos += 4 + n
        if pos > end:
            return False
    return True


# --------------------------------------------------------------------------- recovery


def valid_moov(payload: bytes) -> bool:
    pos = 0
    kinds: list[bytes] = []
    while pos < len(payload):
        if len(payload) - pos < 8:
            return False
        size, kind = struct.unpack_from(">I4s", payload, pos)
        if size < 8 or pos + size > len(payload):
            return False
        kinds.append(kind)
        pos += size
    return kinds == [b"mvhd", b"trak", b"mvex"] and b"avcC" in payload


def parse_moof(p: bytes, seq: int, base: int) -> list[tuple[int, int, int]] | None:
    """Check a moof payload has exactly the layout this program writes."""
    size = len(p)
    if size < 92 or (size - 80) % 12 != 0:
        return None
    n = (size - 80) // 12
    if struct.unpack_from(">I4sII", p, 0) != (16, b"mfhd", 0, seq):
        return None
    if struct.unpack_from(">I4s", p, 16) != (size - 16, b"traf"):
        return None
    if struct.unpack_from(">I4sII", p, 24) != (16, b"tfhd", 0x020000, 1):
        return None
    if struct.unpack_from(">I4sIQ", p, 40) != (20, b"tfdt", 0x01000000, base):
        return None
    if struct.unpack_from(">I4sIIi", p, 60) != (size - 60, b"trun", 0x000701, n, size + 16):
        return None
    samples: list[tuple[int, int, int]] = []
    for i in range(n):
        dur, ssize, flags = struct.unpack_from(">III", p, 80 + 12 * i)
        if dur == 0 or ssize < 5 or flags not in (SYNC_FLAGS, NONSYNC_FLAGS):
            return None
        samples.append((dur, ssize, flags))
    return samples


def scan_segment(path: str) -> tuple[int, int]:
    """Return (file offset, relative end time) after the last complete valid fragment."""
    good_off = 0
    good_end = 0
    with open(path, "rb") as f:
        if f.read(len(FTYP)) != FTYP:
            return 0, 0
        hdr = f.read(8)
        if len(hdr) < 8:
            return 0, 0
        size, kind = struct.unpack(">I4s", hdr)
        if kind != b"moov" or size < 8 or size > MAX_MOOV:
            return 0, 0
        moov = f.read(size - 8)
        if len(moov) != size - 8 or not valid_moov(moov):
            return 0, 0
        off = len(FTYP) + size
        end = 0
        seq = 1
        while True:
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            msize, mkind = struct.unpack(">I4s", hdr)
            if mkind != b"moof" or msize < 100 or msize > MAX_MOOF:
                break
            moof = f.read(msize - 8)
            if len(moof) != msize - 8:
                break
            samples = parse_moof(moof, seq, end)
            if samples is None:
                break
            if seq == 1 and samples[0][2] != SYNC_FLAGS:
                break
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            dsize, dkind = struct.unpack(">I4s", hdr)
            total = sum(s[1] for s in samples)
            if dkind != b"mdat" or dsize != 8 + total or total > MAX_MDAT:
                break
            data = f.read(total)
            if len(data) != total:
                break
            pos = 0
            ok = True
            for _, ssize, _ in samples:
                if not valid_au(data, pos, pos + ssize):
                    ok = False
                    break
                pos += ssize
            if not ok:
                break
            off += msize + dsize
            end += sum(s[0] for s in samples)
            seq += 1
            good_off = off
            good_end = end
    return good_off, good_end


def recover(path: str) -> None:
    """Turn a leftover temporary file into a segment, or remove it."""
    directory, name = os.path.split(path)
    m = TEMP_RE.fullmatch(name)
    if m is None:
        os.unlink(path)
        fsync_dir(directory)
        return
    start = int(m.group(1))
    good_off, good_end = scan_segment(path)
    if good_off == 0:
        os.unlink(path)
        fsync_dir(directory)
        return
    fd = os.open(path, os.O_RDWR | _O_CLOEXEC)
    try:
        if os.fstat(fd).st_size != good_off:
            os.ftruncate(fd, good_off)
        os.fsync(fd)
    finally:
        os.close(fd)
    final = os.path.join(directory, final_name(start, good_end))
    if os.path.lexists(final):
        os.unlink(path)
    else:
        os.rename(path, final)
    fsync_dir(directory)


def try_recover(path: str) -> bool:
    try:
        recover(path)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False


def leftover_files(video_dir: str) -> list[str]:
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
                if not entry.name.startswith("."):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                m = TEMP_RE.fullmatch(entry.name)
                if m is not None and m.group(2) == RUN_ID:
                    continue  # written by this run, still in use
                found.append(entry.path)
        except OSError:
            continue
    return found


class Janitor:
    """Recovers leftovers at startup and retries any file that could not be named."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._paths: list[str] = []
        self._wake = threading.Event()

    def add(self, path: str) -> None:
        with self._lock:
            self._paths.append(path)
        self._wake.set()

    def run(self, video_dir: str) -> None:
        paths = leftover_files(video_dir)
        if paths:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(try_recover, paths))
            for path, ok in zip(paths, results):
                if not ok:
                    self.add(path)
        while True:
            self._wake.wait(1.0)
            self._wake.clear()
            with self._lock:
                todo = self._paths
                self._paths = []
            failed = [p for p in todo if not try_recover(p)]
            if failed:
                with self._lock:
                    self._paths.extend(failed)


JANITOR: Final[Janitor] = Janitor()


# --------------------------------------------------------------------------- segments


class Segment:
    """One segment: frames in memory until written, and its temporary file."""

    def __init__(self, camdir: str, start_ms: int, header: bytes, first: Frame, now: float) -> None:
        self.camdir: str = camdir
        self.start_ms: int = start_ms
        self.first_pts: int = first.pts
        self.last_pts: int = first.pts
        self.header: bytes = header
        self.pending: Frame | None = first
        self.last_dur: int | None = None
        self.ready: list[Frame] = []
        self.ready_bytes: int = 0
        self.ready_since: float = now
        self.next_base: int = 0
        self.seq: int = 1
        self.fd: int | None = None
        self.tmp_path: str = ""
        self.good_off: int = 0
        self.good_end: int = 0
        self.synced_off: int = 0
        self.synced_end: int = 0
        self.last_sync: float = now
        self.failed: bool = False

    def _make_ready(self, frame: Frame, now: float) -> None:
        if not self.ready:
            self.ready_since = now
        self.ready.append(frame)
        self.ready_bytes += len(frame.data)

    def push(self, frame: Frame, now: float) -> None:
        """Add a frame that continues this segment; the previous one now has a duration."""
        prev = self.pending
        if prev is not None:
            prev.dur = frame.pts - prev.pts
            self.last_dur = prev.dur
            self._make_ready(prev, now)
        self.pending = frame
        self.last_pts = frame.pts

    def end_pending(self, next_pts: int | None, now: float) -> None:
        prev = self.pending
        if prev is None:
            return
        self.pending = None
        if next_pts is not None:
            prev.dur = next_pts - prev.pts
        elif self.last_dur is not None:
            prev.dur = self.last_dur
        else:
            prev.dur = DEFAULT_DUR
        self._make_ready(prev, now)

    def tick(self, now: float) -> bool:
        """Write and sync on time; False when the disk failed and the segment must end."""
        if self.failed:
            return False
        if self.ready and (now - self.ready_since >= FLUSH_AGE or self.ready_bytes >= FLUSH_BYTES):
            if not self.flush():
                return False
        if (
            self.fd is not None
            and self.synced_off != self.good_off
            and now - self.last_sync >= SYNC_AGE
        ):
            if not self.sync(now):
                return False
        return True

    def _create(self) -> None:
        ensure_dir(self.camdir)
        path = os.path.join(self.camdir, temp_name(self.start_ms))
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC, 0o644)
        self.tmp_path = path
        fsync_dir(self.camdir)

    def _fail(self) -> None:
        self.failed = True
        self.ready = []
        self.ready_bytes = 0
        self.pending = None
        if self.fd is not None:
            try:
                os.ftruncate(self.fd, self.good_off)
            except OSError:
                pass

    def flush(self) -> bool:
        if self.failed:
            return False
        frames = self.ready
        if not frames:
            return True
        self.ready = []
        self.ready_bytes = 0
        frag = build_fragment(self.seq, self.next_base, frames)
        try:
            if self.fd is None:
                self._create()
                data = self.header + frag
            else:
                data = frag
            fd = self.fd
            if fd is None:
                raise OSError(errno.EBADF, "no file")
            write_all(fd, data)
        except OSError:
            self._fail()
            return False
        self.seq += 1
        self.next_base += sum(f.dur for f in frames)
        self.good_off += len(data)
        self.good_end = self.next_base
        return True

    def sync(self, now: float) -> bool:
        fd = self.fd
        if fd is None:
            return True
        try:
            _fdatasync(fd)
        except OSError:
            # What reached the disk is unknown: fall back to the last synced point.
            self.good_off = self.synced_off
            self.good_end = self.synced_end
            self._fail()
            return False
        self.synced_off = self.good_off
        self.synced_end = self.good_end
        self.last_sync = now
        return True

    def close(self, next_pts: int | None) -> None:
        """End the segment: write what is left, sync, and give it its name."""
        if not self.failed:
            now = time.monotonic()
            self.end_pending(next_pts, now)
            self.flush()
        self.pending = None
        self.ready = []
        self.ready_bytes = 0
        self._finalize()

    def _finalize(self) -> None:
        fd = self.fd
        if fd is None:
            return
        self.fd = None
        path = self.tmp_path
        open_fd = fd
        try:
            if self.good_off == 0:
                open_fd = -1
                os.close(fd)
                os.unlink(path)
                return
            _fdatasync(fd)
            open_fd = -1
            os.close(fd)
            final = os.path.join(self.camdir, final_name(self.start_ms, self.good_end))
            if os.path.lexists(final):
                os.unlink(path)
            else:
                os.rename(path, final)
            fsync_dir(self.camdir)
        except OSError:
            if open_fd >= 0:
                try:
                    os.close(open_fd)
                except OSError:
                    pass
            if os.path.lexists(path):
                JANITOR.add(path)


class Recorder:
    """Cuts one camera's frames into segments."""

    def __init__(self, video_dir: str, camera: str, epoch: int, width: int, height: int) -> None:
        self.camdir: str = os.path.join(video_dir, camera)
        self.epoch: int = epoch
        self.width: int = width
        self.height: int = height
        self.config: tuple[bytes, bytes] | None = None
        self.header: bytes | None = None
        self.seg: Segment | None = None

    def set_config(self, sps: bytes, pps: bytes) -> None:
        if self.config == (sps, pps):
            return
        self.end_segment(None)
        self.config = (sps, pps)
        self.header = build_header(self.width, self.height, sps, pps)

    def end_segment(self, next_pts: int | None) -> None:
        seg = self.seg
        self.seg = None
        if seg is not None:
            seg.close(next_pts)

    def frame(self, key: bool, pts: int, data: Buf, now: float) -> None:
        frame = Frame(pts, key, data)
        seg = self.seg
        if seg is not None:
            prev = seg.last_pts
            if pts <= prev or pts - prev > MAX_GAP:
                self.end_segment(None)
            elif (key and pts - seg.first_pts >= SPLIT_KEY) or pts - seg.first_pts >= SPLIT_ANY:
                self.end_segment(pts)
            else:
                seg.push(frame, now)
                return
        header = self.header
        if key and header is not None:
            self.seg = Segment(self.camdir, self.epoch + pts // 90, header, frame, now)

    def tick(self, now: float) -> None:
        seg = self.seg
        if seg is not None and not seg.tick(now):
            self.end_segment(None)

    def close(self) -> None:
        self.end_segment(None)


# --------------------------------------------------------------------------- connections

_registry_lock = threading.Lock()
_registry: dict[str, Connection] = {}


def parse_hello(body: Buf) -> tuple[str, int, int, int]:
    try:
        obj: Any = json.loads(bytes(body))
    except Exception as exc:
        raise ProtocolError("bad hello") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("bad hello")
    camera = obj.get("camera")
    epoch = obj.get("epoch")
    width = obj.get("width")
    height = obj.get("height")
    if not isinstance(camera, str) or CAMERA_RE.fullmatch(camera) is None:
        raise ProtocolError("bad camera")
    if type(epoch) is not int or epoch < 0:
        raise ProtocolError("bad epoch")
    if type(width) is not int or not 16 <= width <= 8192:
        raise ProtocolError("bad width")
    if type(height) is not int or not 16 <= height <= 8192:
        raise ProtocolError("bad height")
    return camera, epoch, width, height


def parse_config(body: Buf) -> tuple[bytes, bytes]:
    size = len(body)
    if size < 4:
        raise ProtocolError("bad config")
    sps_len = int.from_bytes(body[0:2], "big")
    if 2 + sps_len + 2 > size:
        raise ProtocolError("bad config")
    sps = bytes(body[2 : 2 + sps_len])
    pps_len = int.from_bytes(body[2 + sps_len : 4 + sps_len], "big")
    if 4 + sps_len + pps_len != size:
        raise ProtocolError("bad config")
    pps = bytes(body[4 + sps_len :])
    if not sps or not pps:
        raise ProtocolError("bad config")
    return sps, pps


class Connection:
    def __init__(self, sock: socket.socket, video_dir: str) -> None:
        self.sock: socket.socket = sock
        self.video_dir: str = video_dir
        self.camera: str | None = None
        self.rec: Recorder | None = None
        self.killed: bool = False

    def kill(self) -> None:
        """Ended by a newer connection for the same camera."""
        self.killed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def handle(self, mtype: int, body: bytearray) -> None:
        rec = self.rec
        if mtype == MSG_HELLO:
            if rec is not None:
                raise ProtocolError("second hello")
            camera, epoch, width, height = parse_hello(body)
            self.camera = camera
            with _registry_lock:
                old = _registry.get(camera)
                _registry[camera] = self
            if old is not None and old is not self:
                old.kill()
            self.rec = Recorder(self.video_dir, camera, epoch, width, height)
            return
        if rec is None:
            raise ProtocolError("no hello")
        if mtype == MSG_CONFIG:
            sps, pps = parse_config(body)
            rec.set_config(sps, pps)
            return
        # Frame.
        if len(body) < 14:
            raise ProtocolError("short frame")
        flags = body[0]
        if flags & 0xFE:
            raise ProtocolError("bad frame flags")
        if not valid_au(body, 9, len(body)):
            raise ProtocolError("bad access unit")
        if rec.config is None:
            raise ProtocolError("frame before configuration")
        pts = int.from_bytes(body[1:9], "big")
        rec.frame(flags & 1 == 1, pts, memoryview(body)[9:], time.monotonic())

    def tick(self) -> None:
        rec = self.rec
        if rec is not None:
            rec.tick(time.monotonic())

    def serve(self) -> None:
        sock = self.sock
        buf = bytearray()
        scratch = bytearray(RECV_SIZE)
        view = memoryview(scratch)
        try:
            sock.settimeout(TICK)
            while not self.killed:
                pos = 0
                while not self.killed:
                    avail = len(buf) - pos
                    if avail < 5:
                        break
                    mtype = buf[pos]
                    length = int.from_bytes(buf[pos + 1 : pos + 5], "big")
                    if mtype not in KNOWN_TYPES or length > MAX_BODY:
                        raise ProtocolError("bad message header")
                    if avail < 5 + length:
                        break
                    body = buf[pos + 5 : pos + 5 + length]
                    pos += 5 + length
                    self.handle(mtype, body)
                    self.tick()
                if pos:
                    del buf[:pos]
                if self.killed:
                    break
                self.tick()
                try:
                    n = sock.recv_into(view)
                except TimeoutError:
                    continue
                if n == 0:
                    break
                buf += view[:n]
        except Exception:
            pass
        finally:
            self.finish()

    def finish(self) -> None:
        rec = self.rec
        self.rec = None
        if rec is not None:
            try:
                rec.close()
            except Exception:
                pass
        camera = self.camera
        if camera is not None:
            with _registry_lock:
                if _registry.get(camera) is self:
                    del _registry[camera]
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- main


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = os.path.abspath(os.environ.get("VIDEO_DIR", "video"))
    os.makedirs(video_dir, exist_ok=True)
    server = socket.create_server(("127.0.0.1", port), backlog=128)
    threading.Thread(target=JANITOR.run, args=(video_dir,), name="janitor", daemon=True).start()
    while True:
        try:
            sock, _ = server.accept()
        except OSError:
            time.sleep(0.05)
            continue
        conn = Connection(sock, video_dir)
        threading.Thread(target=conn.serve, name="camera", daemon=True).start()


if __name__ == "__main__":
    main()

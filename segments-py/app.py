"""Segments: record H.264 camera streams into crash-safe fragmented MP4 segments."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import re
import secrets
import struct
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from typing import Union

# ---------------------------------------------------------------------------
# Constants

MAX_BODY: int = 4 * 1024 * 1024
TICKS_PER_SEC: int = 90000
SEG_MIN: int = 2 * TICKS_PER_SEC  # keyframe this far after the first PTS starts a new segment
SEG_MAX: int = 60 * TICKS_PER_SEC  # any frame this far after the first PTS starts a new segment
MAX_GAP: int = 5 * TICKS_PER_SEC  # a PTS step larger than this is a jump
FIRST_DUR: int = 3600  # duration of a lone frame

SYNC_INTERVAL: float = 0.5  # seconds between fsyncs of an open segment
RETRY_INTERVAL: float = 0.5  # seconds between attempts to write again after a write failure
BACKLOG_LIMIT: int = 2 * 1024 * 1024  # bytes queued for a camera's writer before reading pauses
BUF_CAP: int = 2 * 1024 * 1024  # bytes of frames held while the disk refuses writes

KEY_FLAGS: int = 0x02000000  # sample_depends_on=2, sync sample
NONKEY_FLAGS: int = 0x01010000  # sample_depends_on=1, sample_is_non_sync_sample=1

CAMERA_RE: re.Pattern[str] = re.compile(r"[a-z0-9-]{1,40}")
TMP_RE: re.Pattern[str] = re.compile(r"\.(\d{13,})\.([0-9a-f]+)\.part")

# One fragment header: moof(mfhd, traf(tfhd, tfdt, trun with one sample)) + mdat header.
FRAG: struct.Struct = struct.Struct(">I4s" "I4sII" "I4s" "I4sII" "I4sIQ" "I4sIIiIII" "I4s")
MOOF_SIZE: int = 100
DATA_OFFSET: int = MOOF_SIZE + 8
DUR_OFF: int = 8 + 16 + 8 + 16 + 20 + 20  # offset of the sample duration inside the fragment
U32: struct.Struct = struct.Struct(">I")

MATRIX: bytes = struct.pack(">9I", 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000)


def log(msg: str) -> None:
    try:
        print(msg, file=sys.stderr, flush=True)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# MP4 boxes


def box(typ: bytes, *parts: bytes) -> bytes:
    payload = b"".join(parts)
    return struct.pack(">I4s", 8 + len(payload), typ) + payload


def fullbox(typ: bytes, version: int, flags: int, *parts: bytes) -> bytes:
    return box(typ, struct.pack(">I", (version << 24) | flags), *parts)


def build_init(width: int, height: int, sps: bytes, pps: bytes) -> bytes:
    ftyp = box(b"ftyp", b"isom", struct.pack(">I", 0x200), b"isom", b"iso6", b"iso2", b"avc1", b"mp41")
    mvhd = fullbox(
        b"mvhd", 0, 0,
        struct.pack(">IIII", 0, 0, TICKS_PER_SEC, 0),
        struct.pack(">IH", 0x00010000, 0x0100),
        bytes(10),
        MATRIX,
        bytes(24),
        struct.pack(">I", 2),
    )
    tkhd = fullbox(
        b"tkhd", 0, 3,
        struct.pack(">IIIII", 0, 0, 1, 0, 0),
        bytes(8),
        struct.pack(">hhhH", 0, 0, 0, 0),
        MATRIX,
        struct.pack(">II", width << 16, height << 16),
    )
    mdhd = fullbox(b"mdhd", 0, 0, struct.pack(">IIIIHH", 0, 0, TICKS_PER_SEC, 0, 0x55C4, 0))
    hdlr = fullbox(b"hdlr", 0, 0, struct.pack(">I4sIII", 0, b"vide", 0, 0, 0), b"VideoHandler\x00")
    vmhd = fullbox(b"vmhd", 0, 1, struct.pack(">HHHH", 0, 0, 0, 0))
    dref = fullbox(b"dref", 0, 0, struct.pack(">I", 1), fullbox(b"url ", 0, 1))
    dinf = box(b"dinf", dref)
    p1 = sps[1] if len(sps) > 1 else 0
    p2 = sps[2] if len(sps) > 2 else 0
    p3 = sps[3] if len(sps) > 3 else 0
    avcc = box(
        b"avcC",
        bytes([1, p1, p2, p3, 0xFF, 0xE1]),
        struct.pack(">H", len(sps)), sps,
        b"\x01",
        struct.pack(">H", len(pps)), pps,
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
    stsd = fullbox(b"stsd", 0, 0, struct.pack(">I", 1), avc1)
    stts = fullbox(b"stts", 0, 0, struct.pack(">I", 0))
    stsc = fullbox(b"stsc", 0, 0, struct.pack(">I", 0))
    stsz = fullbox(b"stsz", 0, 0, struct.pack(">II", 0, 0))
    stco = fullbox(b"stco", 0, 0, struct.pack(">I", 0))
    stbl = box(b"stbl", stsd, stts, stsc, stsz, stco)
    minf = box(b"minf", vmhd, dinf, stbl)
    mdia = box(b"mdia", mdhd, hdlr, minf)
    trak = box(b"trak", tkhd, mdia)
    trex = fullbox(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 0, 0, 0))
    mvex = box(b"mvex", trex)
    moov = box(b"moov", mvhd, trak, mvex)
    return ftyp + moov


MVHD_HEAD: bytes = struct.pack(">I4s", 108, b"mvhd")
MVEX_BOX: bytes = box(b"mvex", fullbox(b"trex", 0, 0, struct.pack(">IIIII", 1, 1, 0, 0, 0)))


def frag_header(seq: int, tfdt: int, dur: int, size: int, key: bool) -> bytes:
    return FRAG.pack(
        MOOF_SIZE, b"moof",
        16, b"mfhd", 0, seq,
        MOOF_SIZE - 24, b"traf",
        16, b"tfhd", 0x00020000, 1,
        20, b"tfdt", 0x01000000, tfdt,
        32, b"trun", 0x00000701, 1, DATA_OFFSET, dur, size, KEY_FLAGS if key else NONKEY_FLAGS,
        size + 8, b"mdat",
    )


def nals_ok(data: bytes, start: int = 0) -> bool:
    """True if data[start:] is one or more non-empty NAL units with 4-byte lengths."""
    n = len(data)
    i = start
    if i >= n:
        return False
    while i < n:
        if i + 4 > n:
            return False
        ln = int.from_bytes(data[i:i + 4], "big")
        if ln == 0:
            return False
        i += 4 + ln
    return i == n


# ---------------------------------------------------------------------------
# Files


def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_all(fd: int, data: bytes, offset: int) -> None:
    mv = memoryview(data)
    done = 0
    total = len(mv)
    while done < total:
        n = os.pwrite(fd, mv[done:], offset + done)
        if n <= 0:
            raise OSError(28, "short write")
        done += n


def publish(tmp: str, camdir: str, start: int, length: int) -> None:
    """Give a complete, synced temp file its segment name."""
    final = os.path.join(camdir, f"{start:013d}-{length}.mp4")
    if os.path.lexists(final):
        log(f"segment {final} already exists; discarding {tmp}")
        os.unlink(tmp)
    else:
        os.rename(tmp, final)
    fsync_dir(camdir)


def recover_file(path: str) -> None:
    """Validate a temp file, keep its complete fragments and publish it.

    Returns normally when the file is dealt with; raises OSError to be retried.
    """
    name = os.path.basename(path)
    camdir = os.path.dirname(path)
    m = TMP_RE.fullmatch(name)
    if m is None:
        return
    start = int(m.group(1))
    try:
        fd = os.open(path, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        try:
            fsync_dir(camdir)
        except OSError:
            pass
        return
    frags: list[tuple[int, int, int]] = []  # (duration offset, tfdt, duration)
    end = 0
    try:
        size = os.fstat(fd).st_size
        pos = 0
        valid_header = False
        h = os.pread(fd, 8, 0)
        if len(h) == 8:
            fsz, ftyp = struct.unpack(">I4s", h)
            if ftyp == b"ftyp" and 16 <= fsz <= 4096:
                h2 = os.pread(fd, 8, fsz)
                if len(h2) == 8:
                    msz, mtyp = struct.unpack(">I4s", h2)
                    if mtyp == b"moov" and 200 <= msz <= (1 << 20) and fsz + msz <= size:
                        moov = os.pread(fd, msz, fsz)
                        if (
                            len(moov) == msz
                            and moov[8:16] == MVHD_HEAD
                            and moov[-len(MVEX_BOX):] == MVEX_BOX
                        ):
                            valid_header = True
                            pos = fsz + msz
        if valid_header:
            seq = 1
            prev_tfdt = -1
            while True:
                h = os.pread(fd, FRAG.size, pos)
                if len(h) < FRAG.size:
                    break
                v = FRAG.unpack(h)
                tfdt = int(v[15])
                dur = int(v[21])
                ssize = int(v[22])
                sflags = int(v[23])
                if sflags not in (KEY_FLAGS, NONKEY_FLAGS):
                    break
                key = sflags == KEY_FLAGS
                if not (5 <= ssize <= MAX_BODY) or not (1 <= dur <= MAX_GAP):
                    break
                if tfdt >= SEG_MAX:
                    break
                if frag_header(seq, tfdt, dur, ssize, key) != h:
                    break
                if prev_tfdt < 0:
                    if tfdt != 0 or not key:
                        break
                else:
                    step = tfdt - prev_tfdt
                    if step < 1 or step > MAX_GAP:
                        break
                if pos + FRAG.size + ssize > size:
                    break
                data = os.pread(fd, ssize, pos + FRAG.size)
                if len(data) != ssize or not nals_ok(data):
                    break
                frags.append((pos + DUR_OFF, tfdt, dur))
                prev_tfdt = tfdt
                pos += FRAG.size + ssize
                seq += 1
        end = pos
        if frags:
            # Every frame but the last lasts until the next one.
            for i in range(len(frags) - 1):
                off, tfdt, dur = frags[i]
                want = frags[i + 1][1] - tfdt
                if dur != want:
                    if os.pwrite(fd, U32.pack(want), off) != 4:
                        raise OSError(5, "short write")
            if end != size:
                os.ftruncate(fd, end)
            os.fsync(fd)
    finally:
        os.close(fd)
    if not frags:
        os.unlink(path)
        return
    _, last_tfdt, last_dur = frags[-1]
    publish(path, camdir, start, (last_tfdt + last_dur) // 90)


class Janitor(threading.Thread):
    """Finishes temp files left by a previous run or by a failed close, retrying until it works."""

    def __init__(self) -> None:
        super().__init__(name="janitor", daemon=True)
        self.lock = threading.Lock()
        self.paths: set[str] = set()
        self.wake = threading.Event()

    def add(self, path: str) -> None:
        with self.lock:
            self.paths.add(path)
        self.wake.set()

    def run(self) -> None:
        while True:
            self.wake.wait(1.0)
            self.wake.clear()
            with self.lock:
                items = sorted(self.paths)
            for p in items:
                done = False
                try:
                    recover_file(p)
                    done = True
                except OSError as e:
                    log(f"recovery of {p} failed, will retry: {e}")
                except Exception:
                    log(f"recovery of {p} failed:\n{traceback.format_exc()}")
                    done = True
                if done:
                    with self.lock:
                        self.paths.discard(p)


@dataclass
class App:
    video_dir: str
    janitor: Janitor
    registry: dict[str, "Connection"] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Recording (one writer thread per connection)


@dataclass
class ConfigOp:
    sps: bytes
    pps: bytes


@dataclass
class FrameOp:
    key: bool
    pts: int
    data: bytes


@dataclass
class EndOp:
    pass


Op = Union[ConfigOp, FrameOp, EndOp]


@dataclass
class Segment:
    fd: int
    tmp_path: str
    start: int
    first_pts: int
    size: int
    last_sync: float
    seq: int = 1
    count: int = 0
    last_pts: int = 0
    last_dur: int = 0
    dur_off: int = 0
    dirty: bool = False
    bad: bool = False


class Recorder(threading.Thread):
    def __init__(self, app: App, camera: str, epoch: int, width: int, height: int) -> None:
        super().__init__(name=f"rec-{camera}", daemon=True)
        self.app = app
        self.camera = camera
        self.epoch = epoch
        self.width = width
        self.height = height
        self.camdir = os.path.join(app.video_dir, camera)
        self.dir_ready = False
        self.q: queue.SimpleQueue[Op] = queue.SimpleQueue()
        self.produced = 0  # written only by the event loop
        self.consumed = 0  # written only by this thread
        self.config: tuple[bytes, bytes] | None = None
        self.init_bytes: bytes | None = None
        self.seg: Segment | None = None
        self.blocked = False
        self.buffer: list[FrameOp] = []
        self.buf_bytes = 0
        self.last_attempt = 0.0

    # -- called from the event loop
    def put(self, op: Op) -> None:
        if isinstance(op, FrameOp):
            self.produced += len(op.data)
        self.q.put(op)

    def backlog(self) -> int:
        return self.produced - self.consumed

    # -- thread
    def run(self) -> None:
        try:
            while True:
                op: Op | None
                try:
                    op = self.q.get(timeout=0.2)
                except queue.Empty:
                    op = None
                if isinstance(op, EndOp):
                    break
                try:
                    if isinstance(op, FrameOp):
                        try:
                            self.on_frame(op)
                        finally:
                            self.consumed += len(op.data)
                    elif isinstance(op, ConfigOp):
                        self.on_config(op)
                    self.tick()
                except Exception:
                    log(f"{self.camera}: {traceback.format_exc()}")
        finally:
            try:
                self.finish()
            except Exception:
                log(f"{self.camera}: {traceback.format_exc()}")

    def finish(self) -> None:
        if self.blocked and self.buffer:
            self.try_resume(time.monotonic())
        self.close_segment()

    def tick(self) -> None:
        now = time.monotonic()
        if self.blocked and self.buffer and now - self.last_attempt >= RETRY_INTERVAL:
            self.try_resume(now)
        seg = self.seg
        if seg is not None and seg.dirty and now - seg.last_sync >= SYNC_INTERVAL:
            try:
                os.fsync(seg.fd)
                seg.dirty = False
                seg.last_sync = now
            except OSError as e:
                log(f"{self.camera}: fsync failed: {e}")
                seg.bad = True
                self.fail(None)

    def on_config(self, op: ConfigOp) -> None:
        new = (op.sps, op.pps)
        if new == self.config:
            return
        self.close_segment()
        self.config = new
        self.init_bytes = build_init(self.width, self.height, op.sps, op.pps)
        self.buffer = []
        self.buf_bytes = 0

    def on_frame(self, fr: FrameOp) -> None:
        if self.blocked:
            self.buffer_frame(fr)
            now = time.monotonic()
            if self.buffer and now - self.last_attempt >= RETRY_INTERVAL:
                self.try_resume(now)
            return
        self.process(fr)

    def buffer_frame(self, fr: FrameOp) -> None:
        n = len(fr.data)
        if fr.key and (not self.buffer or self.buf_bytes + n > BUF_CAP):
            self.buffer = [fr]
            self.buf_bytes = n
        elif self.buffer and self.buf_bytes + n <= BUF_CAP:
            self.buffer.append(fr)
            self.buf_bytes += n
        else:
            self.buffer = []
            self.buf_bytes = 0

    def try_resume(self, now: float) -> None:
        self.last_attempt = now
        frames = self.buffer
        self.buffer = []
        self.buf_bytes = 0
        self.blocked = False
        for fr in frames:
            if self.blocked:
                self.buffer_frame(fr)
            else:
                self.process(fr)

    def process(self, fr: FrameOp) -> None:
        try:
            self._process(fr)
        except OSError as e:
            log(f"{self.camera}: write failed: {e}")
            self.fail(fr)

    def _process(self, fr: FrameOp) -> None:
        seg = self.seg
        if seg is not None:
            d = fr.pts - seg.last_pts
            since = fr.pts - seg.first_pts
            if d <= 0 or d > MAX_GAP:
                # New timeline: the last frame keeps the duration of the one before it.
                self.close_segment()
            elif (fr.key and since >= SEG_MIN) or since >= SEG_MAX:
                self.set_last_duration(d)
                self.close_segment()
            else:
                self.set_last_duration(d)
                self.append(fr, d)
                return
        if fr.key and self.init_bytes is not None:
            self.open_segment(fr.pts)
            self.append(fr, FIRST_DUR)

    def fail(self, fr: FrameOp | None) -> None:
        seg = self.seg
        if seg is not None:
            if not seg.bad:
                try:
                    os.ftruncate(seg.fd, seg.size)
                except OSError:
                    seg.bad = True
            self.close_segment()
        self.blocked = True
        self.buffer = []
        self.buf_bytes = 0
        self.last_attempt = time.monotonic()
        if fr is not None:
            self.buffer_frame(fr)

    def ensure_dir(self) -> None:
        if self.dir_ready and os.path.isdir(self.camdir):
            return
        created = False
        try:
            os.mkdir(self.camdir)
            created = True
        except FileExistsError:
            pass
        if created:
            fsync_dir(self.app.video_dir)
        self.dir_ready = True

    def open_segment(self, pts: int) -> None:
        init = self.init_bytes
        assert init is not None
        self.ensure_dir()
        start = self.epoch + pts // 90
        tmp = os.path.join(self.camdir, f".{start:013d}.{secrets.token_hex(8)}.part")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o644)
        try:
            write_all(fd, init, 0)
            os.fsync(fd)
            fsync_dir(self.camdir)
        except OSError:
            os.close(fd)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        self.seg = Segment(
            fd=fd, tmp_path=tmp, start=start, first_pts=pts, size=len(init), last_sync=time.monotonic()
        )

    def append(self, fr: FrameOp, dur: int) -> None:
        seg = self.seg
        assert seg is not None
        pos = seg.size
        hdr = frag_header(seg.seq, fr.pts - seg.first_pts, dur, len(fr.data), fr.key)
        write_all(seg.fd, hdr, pos)
        write_all(seg.fd, fr.data, pos + FRAG.size)
        seg.size = pos + FRAG.size + len(fr.data)
        seg.seq += 1
        seg.count += 1
        seg.last_pts = fr.pts
        seg.last_dur = dur
        seg.dur_off = pos + DUR_OFF
        seg.dirty = True

    def set_last_duration(self, d: int) -> None:
        seg = self.seg
        assert seg is not None
        if seg.count and d != seg.last_dur:
            if os.pwrite(seg.fd, U32.pack(d), seg.dur_off) != 4:
                raise OSError(28, "short write")
            seg.last_dur = d
            seg.dirty = True

    def close_segment(self) -> None:
        seg = self.seg
        if seg is None:
            return
        self.seg = None
        fd_open = True
        try:
            if seg.count == 0:
                os.close(seg.fd)
                fd_open = False
                os.unlink(seg.tmp_path)
                return
            if seg.bad:
                os.close(seg.fd)
                fd_open = False
                self.app.janitor.add(seg.tmp_path)
                return
            os.fsync(seg.fd)
            os.close(seg.fd)
            fd_open = False
            length = (seg.last_pts - seg.first_pts + seg.last_dur) // 90
            publish(seg.tmp_path, self.camdir, seg.start, length)
        except OSError as e:
            log(f"{self.camera}: closing {seg.tmp_path} failed, handing to janitor: {e}")
            if fd_open:
                try:
                    os.close(seg.fd)
                except OSError:
                    pass
            self.app.janitor.add(seg.tmp_path)


# ---------------------------------------------------------------------------
# Network


@dataclass
class Hello:
    camera: str
    epoch: int
    width: int
    height: int


def is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def parse_hello(body: bytes) -> Hello | None:
    try:
        obj = json.loads(body)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    cam = obj.get("camera")
    epoch = obj.get("epoch")
    width = obj.get("width")
    height = obj.get("height")
    if not isinstance(cam, str) or CAMERA_RE.fullmatch(cam) is None:
        return None
    if not is_int(epoch) or not is_int(width) or not is_int(height):
        return None
    assert isinstance(epoch, int) and isinstance(width, int) and isinstance(height, int)
    if epoch < 0 or not (16 <= width <= 8192) or not (16 <= height <= 8192):
        return None
    return Hello(cam, epoch, width, height)


def parse_config(body: bytes) -> ConfigOp | None:
    n = len(body)
    if n < 2:
        return None
    l1 = int.from_bytes(body[0:2], "big")
    off = 2 + l1
    if l1 == 0 or off + 2 > n:
        return None
    sps = body[2:off]
    l2 = int.from_bytes(body[off:off + 2], "big")
    if l2 == 0 or off + 2 + l2 != n:
        return None
    pps = body[off + 2:]
    return ConfigOp(bytes(sps), bytes(pps))


def parse_frame(body: bytes) -> FrameOp | None:
    if len(body) < 1 + 8 + 5:
        return None
    flags = body[0]
    if flags & 0xFE:
        return None
    if not nals_ok(body, 9):
        return None
    pts = int.from_bytes(body[1:9], "big")
    return FrameOp(bool(flags & 1), pts, bytes(body[9:]))


class Connection:
    def __init__(self, task: asyncio.Task[None] | None) -> None:
        self.task = task

    def supersede(self) -> None:
        if self.task is not None:
            self.task.cancel()


async def handle(app: App, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    task = asyncio.current_task()
    conn = Connection(task)  # type: ignore[arg-type]
    camera: str | None = None
    rec: Recorder | None = None
    have_config = False
    try:
        while True:
            head = await reader.readexactly(5)
            typ = head[0]
            length = int.from_bytes(head[1:5], "big")
            if length > MAX_BODY or typ not in (0x48, 0x43, 0x46):
                break
            body = await reader.readexactly(length)
            if typ == 0x48:  # 'H'
                if rec is not None:
                    break
                hello = parse_hello(body)
                if hello is None:
                    break
                camera = hello.camera
                old = app.registry.get(camera)
                if old is not None and old is not conn:
                    old.supersede()
                app.registry[camera] = conn
                rec = Recorder(app, hello.camera, hello.epoch, hello.width, hello.height)
                rec.start()
            elif rec is None:
                break
            elif typ == 0x43:  # 'C'
                cfg = parse_config(body)
                if cfg is None:
                    break
                rec.put(cfg)
                have_config = True
            else:  # 'F'
                if not have_config:
                    break
                fr = parse_frame(body)
                if fr is None:
                    break
                while rec.backlog() > BACKLOG_LIMIT and rec.is_alive():
                    await asyncio.sleep(0.005)
                rec.put(fr)
    except (asyncio.IncompleteReadError, ConnectionError, OSError, asyncio.CancelledError):
        pass
    except Exception:
        log(f"connection error: {traceback.format_exc()}")
    finally:
        if rec is not None:
            rec.put(EndOp())
        if camera is not None and app.registry.get(camera) is conn:
            del app.registry[camera]
        try:
            writer.close()
        except Exception:
            pass


async def serve(app: App, port: int) -> None:
    async def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await handle(app, reader, writer)

    server = await asyncio.start_server(on_client, "127.0.0.1", port)
    async with server:
        await server.serve_forever()


def scan_leftovers(video_dir: str) -> list[str]:
    found: list[str] = []
    try:
        cams = list(os.scandir(video_dir))
    except OSError:
        return found
    for cam in cams:
        try:
            if not cam.is_dir(follow_symlinks=False) or CAMERA_RE.fullmatch(cam.name) is None:
                continue
            for f in os.scandir(cam.path):
                if TMP_RE.fullmatch(f.name) is not None:
                    found.append(f.path)
        except OSError as e:
            log(f"scan of {cam.path} failed: {e}")
    return found


def main() -> None:
    port = int(os.environ["PORT"])
    video_dir = os.path.abspath(os.environ["VIDEO_DIR"])
    os.makedirs(video_dir, exist_ok=True)
    janitor = Janitor()
    # Leftovers are listed before listening, so files of new connections are never touched.
    for p in scan_leftovers(video_dir):
        janitor.add(p)
    janitor.start()
    app = App(video_dir=video_dir, janitor=janitor)
    asyncio.run(serve(app, port))


if __name__ == "__main__":
    main()

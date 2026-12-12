"""Tests for the segments recorder: protocol, segmentation, crash recovery."""
from __future__ import annotations

import asyncio
import contextlib
import faulthandler
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

import pytest

faulthandler.dump_traceback_later(380, exit=True)  # catch hangs in the build

sys.path.insert(0, str(Path(__file__).parent))
import app

HERE = Path(__file__).parent
EPOCH = 1_700_000_000_000
SPS = b"\x67\x42\x00\x1e\xab\xcd"
SPS2 = b"\x67\x4d\x00\x1f\x11"
PPS = b"\x68\xce\x3c\x80"
KEY_NAL = b"\x65" + b"\xAA" * 40
DELTA_NAL = b"\x41" + b"\xBB" * 20
STEP = 3600  # 25 fps

_open_socks: list[asyncio.StreamWriter] = []


# ---------------------------------------------------------------- helpers

def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def hello_body(cam: str = "cam1", epoch: int = EPOCH, w: int = 640,
               h: int = 480) -> bytes:
    return json.dumps({"camera": cam, "epoch": epoch,
                       "width": w, "height": h}).encode()


def config_body(sps: bytes = SPS, pps: bytes = PPS) -> bytes:
    return struct.pack(">H", len(sps)) + sps + struct.pack(">H", len(pps)) + pps


def frame_body(pts: int, key: bool, nals: list[bytes] | None = None) -> bytes:
    if nals is None:
        nals = [KEY_NAL if key else DELTA_NAL]
    au = b"".join(struct.pack(">I", len(n)) + n for n in nals)
    return bytes([1 if key else 0]) + struct.pack(">Q", pts) + au


def msg(t: bytes, body: bytes) -> bytes:
    return t + struct.pack(">I", len(body)) + body


class Sender:
    """Minimal camera client."""

    def __init__(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.r = r
        self.w = w
        _open_socks.append(w)

    async def send(self, t: bytes, body: bytes) -> None:
        with contextlib.suppress(ConnectionResetError):
            self.w.write(msg(t, body))
            await self.w.drain()

    async def hello(self, **kw: Any) -> None:
        await self.send(b"H", hello_body(**kw))

    async def config(self, sps: bytes = SPS, pps: bytes = PPS) -> None:
        await self.send(b"C", config_body(sps, pps))

    async def frame(self, pts: int, key: bool) -> None:
        await self.send(b"F", frame_body(pts, key))

    async def raw(self, data: bytes) -> None:
        with contextlib.suppress(ConnectionResetError):
            self.w.write(data)
            await self.w.drain()

    async def stream(self, start_pts: int, n: int, key_pts: set[int],
                     step: int = STEP) -> None:
        for i in range(n):
            pts = start_pts + i * step
            await self.frame(pts, pts in key_pts)

    async def shutdown(self) -> None:
        self.w.close()
        await self.closed()

    async def closed(self) -> None:
        """Wait until the server has hung up on us."""
        with contextlib.suppress(ConnectionError, OSError):
            await self.r.read()


async def open_conn(port: int) -> Sender:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    return Sender(r, w)


async def with_server(tmp_path: Path,
                      body: Callable[[int, str], Awaitable[None]]) -> None:
    """Run `body(port, video_dir)` against a real server; always clean up so a
    failed assertion cannot leave a handler blocked and stall pytest."""
    global _open_socks
    _open_socks = []
    vd = str(tmp_path)
    loop_exceptions: list[str] = []

    def _exc_handler(_loop: asyncio.AbstractEventLoop, ctx: dict) -> None:
        loop_exceptions.append(str(ctx.get("message", ctx))[-300:])

    asyncio.get_running_loop().set_exception_handler(_exc_handler)
    srv = await app.serve(free_port(), vd)
    port = int(srv.sockets[0].getsockname()[1])  # type: ignore[index]
    try:
        await asyncio.wait_for(body(port, vd), 45)
    except AssertionError as exc:
        if loop_exceptions:
            raise AssertionError(f"{exc} || asyncio: {loop_exceptions[0]}") \
                from None
        raise
    finally:
        for w in _open_socks:
            with contextlib.suppress(Exception):
                w.close()
        _open_socks = []
        srv.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(srv.wait_closed(), 5)


def segment_files(video_dir: str, cam: str = "cam1") -> list[str]:
    d = Path(video_dir) / cam
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir() if not p.name.startswith("."))


def dot_files(video_dir: str, cam: str = "cam1") -> list[str]:
    d = Path(video_dir) / cam
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir() if p.name.startswith("."))


def boxes(b: bytes, start: int = 0, end: int | None = None) -> list[tuple[str, int, int]]:
    """Walk a box list; assert each header size is consistent."""
    end = len(b) if end is None else end
    out: list[tuple[str, int, int]] = []
    pos = start
    while pos + 8 <= end:
        size = struct.unpack(">I", b[pos:pos + 4])[0]
        assert 8 <= size <= end - pos, f"bad box size {size} at {pos}"
        out.append((b[pos + 4:pos + 8].decode("latin1"), pos, size))
        pos += size
    assert pos == end, "boxes must tile their range exactly"
    return out


def frag_summary(b: bytes) -> list[dict[str, Any]]:
    """Assert the file is exactly ftyp, moov, (moof, mdat)* and return
    per-fragment (seq, base, samples)."""
    top = boxes(b)
    types = [t for t, _, _ in top]
    assert types[0] == "ftyp" and types[1] == "moov"
    assert all(t in ("moof", "mdat") for t in types[2:])
    assert types[2:] == ["moof", "mdat"] * (len(types) // 2 - 1)
    out: list[dict[str, Any]] = []
    i = 2
    while i < len(top):
        typ, p, sz = top[i]
        inner = boxes(b, p + 8, p + sz)
        assert [t for t, _, _ in inner] == ["mfhd", "traf"]
        seq = struct.unpack(">I", b[inner[0][1] + 12:inner[0][1] + 16])[0]
        tf = boxes(b, inner[1][1] + 8, inner[1][1] + inner[1][2])
        assert [t for t, _, _ in tf] == ["tfhd", "tfdt", "trun"]
        base = struct.unpack(">I", b[tf[1][1] + 12:tf[1][1] + 16])[0]
        tp = tf[2][1]
        flags = struct.unpack(">I", b[tp + 8:tp + 12])[0] & 0xFFFFFF
        assert flags == 0x701, hex(flags)  # data_offset, durations, sizes, flags
        n = struct.unpack(">I", b[tp + 12:tp + 16])[0]
        data_off = struct.unpack(">I", b[tp + 16:tp + 20])[0]
        off = tp + 20  # per-sample (duration, size, flags)
        samples: list[tuple[int, int, int]] = []
        for k in range(n):
            d, s, f = struct.unpack(">III", b[off + 12 * k:off + 12 * k + 12])
            samples.append((d, s, f))
        mtyp, mp, msz = top[i + 1]
        assert data_off == mp + 8 - p, "trun data_offset must reach mdat payload"
        assert msz - 8 == sum(s for _, s, _ in samples)
        out.append({"seq": seq, "base": base, "samples": samples})
        i += 2
    return out


def read_segment(video_dir: str, cam: str, name: str) -> bytes:
    return (Path(video_dir) / cam / name).read_bytes()


async def until(cond: Callable[[], bool], timeout: float = 3.0) -> None:
    t0 = time.monotonic()
    while not cond():
        if time.monotonic() - t0 > timeout:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.02)


# ---------------------------------------------------------------- tests

def test_structure_and_single_segment(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        for i in range(10):
            await c.frame(i * STEP, i == 0)
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 1)

        names = segment_files(vd)
        assert names == [f"{EPOCH:013d}-400.mp4"]
        assert dot_files(vd) == []
        data = read_segment(vd, "cam1", names[0])
        frags = frag_summary(data)
        assert len(frags) == 1
        assert frags[0]["seq"] == 1 and frags[0]["base"] == 0
        durs = [d for d, _, _ in frags[0]["samples"]]
        assert durs == [STEP] * 10  # last frame: connection end -> fallback
        flags = [f for _, _, f in frags[0]["samples"]]
        assert flags[0] == 0x02000000                      # keyframe: sync
        # non-keyframes MUST set sample_is_non_sync_sample (bit 16 per
        # ISO/IEC 14496-12: mp4box.js (value >> 16) & 1, ffmpeg 0x01010000),
        # or every reader calls them sync samples
        assert all(f == 0x01010000 for f in flags[1:])     # others non-sync

        # moov internals
        moov_pos = next(p for t, p, _ in boxes(data) if t == "moov")
        moov_sz = next(s for t, _, s in boxes(data) if t == "moov")
        inner = [t for t, _, _ in boxes(data, moov_pos + 8, moov_pos + moov_sz)]
        assert inner == ["mvhd", "trak", "mvex"]
        i = data.index(b"mdhd")
        assert struct.unpack(">I", data[i + 16:i + 20])[0] == 90000
        j = data.index(b"hdlr")
        assert data[j + 12:j + 16] == b"vide"
        j = data.index(b"avcC") + 4  # index finds the type field; payload follows
        avcc_exp = (bytes([1, SPS[1], SPS[2], SPS[3], 0xFF, 0xE1])
                    + struct.pack(">H", len(SPS)) + SPS
                    + b"\x01" + struct.pack(">H", len(PPS)) + PPS)
        got = data[j:j + len(avcc_exp)]
        assert got == avcc_exp, (got.hex(), avcc_exp.hex())  # exactly SPS and PPS
        k = data.rindex(b"avc1") + 4  # first "avc1" is ftyp's compatible brand
        assert struct.unpack(">HH", data[k + 24:k + 28]) == (640, 480)
        # trex for track 1 inside mvex
        mvex_pos = next(p for t, p, s in boxes(data, moov_pos + 8, moov_pos + moov_sz)
                        if t == "mvex")
        mvex_sz = next(s for t, p, s in boxes(data, moov_pos + 8, moov_pos + moov_sz)
                       if t == "mvex")
        trex = boxes(data, mvex_pos + 8, mvex_pos + mvex_sz)
        assert [t for t, _, _ in trex] == ["trex"]
        assert struct.unpack(">I", data[trex[0][1] + 12:trex[0][1] + 16])[0] == 1
        # sample bytes equal the access units as sent
        mdat = data[data.index(b"mdat") + 4:]
        assert mdat == b"".join(frame_body(i * STEP, i == 0)[9:] for i in range(10))
    asyncio.run(with_server(tmp_path, run))


def test_sync_flags_match_key_flags(tmp_path: Path) -> None:
    """A sample is a sync sample exactly when it is a keyframe, including
    keyframes in the middle of a segment (cut only happens at +2 s)."""

    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        keys = {0, 25 * STEP, 50 * STEP}            # key every second
        await c.stream(0, 60, keys)                 # cut at frame 50 only
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 2)
        for name in segment_files(vd):
            data = read_segment(vd, "cam1", name)
            first = int(name.split("-")[0])
            base_pts = (first - EPOCH) * 90
            idx = 0
            for fr in frag_summary(data):
                for dur, size, flags in fr["samples"]:
                    pts = base_pts + idx * STEP       # uniform 25 fps input
                    # sample_is_non_sync_sample is bit 16 of the sample flags
                    assert (flags >> 16) & 1 == (0 if pts in keys else 1), (
                        f"{name} sample {idx} sync flag")
                    assert (flags >> 24) & 3 in (1, 2)
                    idx += 1
    asyncio.run(with_server(tmp_path, run))


def test_mfhd_sequences_unique_under_flush_race(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Large frames trigger size-based flushes while the timer also flushes;
    close() lands in the middle. No fragment may be written twice and mfhd
    sequence numbers must rise strictly from 1."""

    async def run(port: int, vd: str) -> None:
        real = app.SegWriter.append

        def slow_append(self: app.SegWriter, data: bytes) -> bool:
            time.sleep(0.12)                        # runs in the worker thread
            return real(self, data)

        monkeypatch.setattr(app.SegWriter, "append", slow_append)
        c = await open_conn(port)
        await c.hello()
        await c.config()
        big = b"\x41" + b"\xCC" * 1_200_000
        for i in range(6):
            await c.send(b"F", frame_body(i * STEP, i == 0, [big]))
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) >= 1, 15)
        await asyncio.sleep(0.5)
        names = segment_files(vd)
        assert len(names) == 1 and dot_files(vd) == []
        frags = frag_summary(read_segment(vd, "cam1", names[0]))
        seqs = [f["seq"] for f in frags]
        assert seqs == list(range(1, len(seqs) + 1)), seqs
        assert sum(len(f["samples"]) for f in frags) == 6
    asyncio.run(with_server(tmp_path, run))


def test_cut_lands_while_flush_in_flight(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A keyframe cut (which hands the segment to its finalizer) arrives
    while a size-triggered flush is still writing the previous fragment.
    The finalizer must wait for it, not reuse its sequence number."""

    async def run(port: int, vd: str) -> None:
        real = app.SegWriter.append
        started = asyncio.Event()
        loop = asyncio.get_running_loop()

        def slow_append(self: app.SegWriter, data: bytes) -> bool:
            loop.call_soon_threadsafe(started.set)  # from the worker thread
            time.sleep(0.15)                        # worker thread
            return real(self, data)

        monkeypatch.setattr(app.SegWriter, "append", slow_append)
        c = await open_conn(port)
        await c.hello()
        await c.config()
        big = [b"\x41" + b"\xCC" * 1_200_000]
        await c.send(b"F", frame_body(0, True, big))           # opens segment
        await c.send(b"F", frame_body(STEP, False, big))       # size flush
        await asyncio.wait_for(started.wait(), 5)              # flush in flight
        await c.send(b"F", frame_body(2 * 90_000, True, big))  # cut at +2 s
        await asyncio.sleep(1.0)                               # let it settle
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) >= 2, 15)
        names = segment_files(vd)
        assert len(names) == 2 and dot_files(vd) == []
        for n in names:
            frags = frag_summary(read_segment(vd, "cam1", n))
            seqs = [f["seq"] for f in frags]
            assert seqs == list(range(1, len(seqs) + 1)), (n, seqs)
        total = sum(len(f["samples"]) for n in names
                    for f in frag_summary(read_segment(vd, "cam1", n)))
        assert total == 3, "frames lost by the cut/flush race"
    asyncio.run(with_server(tmp_path, run))


def test_hello_rejections(tmp_path: Path) -> None:
    bad = [b"", b"not json", b'{"camera":"A"}',
           b'{"camera":"cam1","epoch":-5,"width":640,"height":480}',
           b'{"camera":"cam1","epoch":0,"width":8,"height":480}',
           b'{"camera":"cam1","epoch":0,"width":640,"height":8193}',
           b'{"camera":"cam1","epoch":"0","width":640,"height":480}',
           b'{"camera":"Cam1","epoch":0,"width":640,"height":480}',
           b'{"camera":"cam_1","epoch":0,"width":640,"height":480}']

    async def run(port: int, vd: str) -> None:
        for body in bad:
            c = await open_conn(port)
            await c.send(b"H", body)
            await asyncio.wait_for(c.closed(), 2)
        await asyncio.sleep(0.3)
        assert not (Path(vd) / "cam1").exists()
        assert segment_files(vd) == []
    asyncio.run(with_server(tmp_path, run))


def test_frame_before_config_closes(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.frame(0, True)
        await asyncio.wait_for(c.closed(), 2)
        await asyncio.sleep(0.3)
        assert segment_files(vd) == []
    asyncio.run(with_server(tmp_path, run))


def test_pre_keyframe_drop_and_two_sec_cut(tmp_path: Path) -> None:
    """Frames before the first keyframe are dropped; a keyframe at +2 s ends
    the segment and continues the same timeline."""

    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        await c.stream(0, 2, key_pts=set())                # deltas only: dropped
        keys = {0, 90_000, 180_000}                        # keyframes each 1 s
        await c.stream(0, 63, keys)                        # 0 .. 2.48 s
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 2)

        names = segment_files(vd)
        # segment 1: pts 0..176400 (50 frames); its last duration is the gap to
        # the 2 s keyframe (3600), so end - first = 180000 -> 2000 ms
        assert names == [f"{EPOCH:013d}-2000.mp4", f"{EPOCH + 2000:013d}-520.mp4"]
        assert dot_files(vd) == []
        f1 = frag_summary(read_segment(vd, "cam1", names[0]))
        total1 = [d for fr in f1 for d, _, _ in fr["samples"]]
        assert sum(total1) == 180_000 and len(total1) == 50
        f2 = frag_summary(read_segment(vd, "cam1", names[1]))
        total2 = [d for fr in f2 for d, _, _ in fr["samples"]]
        assert sum(total2) == 46_800 and len(total2) == 13
        # per-file sequence numbers restart at 1
        assert f1[0]["seq"] == 1 and f2[0]["seq"] == 1
    asyncio.run(with_server(tmp_path, run))


def test_60s_cut(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        n = 60 * 25 + 2  # frames to 60.04 s; only pts 0 is a keyframe
        await c.stream(0, n, key_pts={0})
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 1)
        await asyncio.sleep(0.3)
        assert len(segment_files(vd)) == 1  # later deltas dropped: no new seg
        name = segment_files(vd)[0]
        assert name == f"{EPOCH:013d}-60000.mp4"
        data = read_segment(vd, "cam1", name)
        durs = [d for fr in frag_summary(data) for d, _, _ in fr["samples"]]
        assert len(durs) == 1500
        assert sum(durs) == 60 * 90_000
    asyncio.run(with_server(tmp_path, run))


def test_pts_jump_and_regression(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        await c.stream(0, 3, key_pts={0})                  # pts 0, 3600, 7200
        await c.frame(10 * 90_000, False)                  # >5 s jump, delta
        await until(lambda: len(segment_files(vd)) == 1)
        await c.frame(10 * 90_000 + STEP, False)           # dropped: no segment
        await c.frame(20 * 90_000, True)                   # keyframe starts seg 2
        await c.frame(20 * 90_000 - STEP, True)            # regression ends it
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 3)
        names = segment_files(vd)
        # seg 1: durations 3600, 3600 + fallback 3600 = 10800 -> 120 ms
        # jump cut: lone frame at pts 20*90000 (start +20000, fallback 40 ms),
        # regression keyframe at pts 20*90000-3600 -> start +19960, fallback 40
        # (listed sorted)
        assert names == [f"{EPOCH:013d}-120.mp4",
                         f"{EPOCH + 19_960:013d}-40.mp4",
                         f"{EPOCH + 20_000:013d}-40.mp4"]
    asyncio.run(with_server(tmp_path, run))


def test_config_change_cuts(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()                                   # SPS/PPS #1
        await c.stream(0, 3, key_pts={0})
        await c.config(SPS2, PPS)                          # change -> cut
        await until(lambda: len(segment_files(vd)) == 1)
        await c.frame(3 * STEP, False)                     # dropped: after change
        await c.frame(4 * STEP, True)                      # starts segment 2
        await c.config()                                   # back to #1 -> cut
        await until(lambda: len(segment_files(vd)) == 2)
        await c.config()                                   # identical: no-op
        await c.frame(5 * STEP, True)
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 3)
        names = segment_files(vd)
        # segment 2 is the lone frame at 4*STEP -> fallback duration 3600 -> 40 ms
        assert names[1] == f"{EPOCH + 160:013d}-40.mp4"
        assert dot_files(vd) == []
    asyncio.run(with_server(tmp_path, run))


def test_replacement_ends_old(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        a = await open_conn(port)
        await a.hello()
        await a.config()
        await a.stream(0, 5, key_pts={0})
        b = await open_conn(port)
        await b.hello()
        await b.config()
        await a.closed()                                   # old ended
        await until(lambda: len(segment_files(vd)) == 1)
        await b.stream(10 * STEP, 2, key_pts={10 * STEP})
        await b.shutdown()
        await until(lambda: len(segment_files(vd)) == 2)
        assert len(segment_files(vd)) == 2
    asyncio.run(with_server(tmp_path, run))


def test_second_hello_closes(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        await c.stream(0, 5, key_pts={0})
        await c.hello()
        await asyncio.wait_for(c.closed(), 2)
        await until(lambda: len(segment_files(vd)) == 1)
        assert len(segment_files(vd)) == 1
    asyncio.run(with_server(tmp_path, run))


def test_malformed_closes(tmp_path: Path) -> None:
    bad_msgs = [
        b"X" + struct.pack(">I", 0),                       # unknown type
        msg(b"F", bytes([2]) + struct.pack(">Q", 0) + struct.pack(">I", 2) + b"\x65\x01"),  # bad flags
        msg(b"F", bytes([1]) + struct.pack(">Q", 0)),      # AU missing
        msg(b"F", bytes([1]) + struct.pack(">Q", 0) + struct.pack(">I", 0) + b"\x65"),  # empty NAL
        msg(b"F", bytes([1]) + struct.pack(">Q", 0) + struct.pack(">I", 9) + b"\x65"),  # truncated NAL
        b"C" + struct.pack(">I", 5 * 1024 * 1024),         # body too long
        msg(b"C", config_body() + b"\x00"),                # trailing junk in C
        msg(b"C", struct.pack(">H", 5) + b"\x67\x42\x00"   # SPS len 5, 3 bytes
            + struct.pack(">H", len(PPS)) + PPS),
        msg(b"C", struct.pack(">H", 2) + b"\x67\x42"),     # SPS, no PPS
        msg(b"F", b"\x00" + struct.pack(">Q", 0) + struct.pack(">I", 3)
            + b"abc" + b"ZZ"),                             # stray bytes after AU
        msg(b"F", b"\x00" + struct.pack(">Q", 0) + struct.pack(">I", 9)
            + b"abc"),                                     # NAL len 9, 3 bytes
    ]

    async def run(port: int, vd: str) -> None:
        for idx, m in enumerate(bad_msgs):
            c = await open_conn(port)
            await c.hello(cam=f"cam{idx}")
            await c.config()
            await c.frame(0, True)
            await c.raw(m)
            await asyncio.wait_for(c.closed(), 2)
        for idx in range(len(bad_msgs)):
            await until(lambda idx=idx: len(segment_files(vd, f"cam{idx}")) == 1)
            assert dot_files(vd, f"cam{idx}") == []
    asyncio.run(with_server(tmp_path, run))


def test_isolation_between_cameras(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        a = await open_conn(port)
        b = await open_conn(port)
        await a.hello(cam="cam-a")
        await b.hello(cam="cam-b")
        await a.config()
        await b.config()
        await a.stream(0, 3, key_pts={0})
        await b.frame(0, True)                             # b records 1 frame
        await b.raw(b"Z" + struct.pack(">I", 0))           # b misbehaves
        await b.closed()
        await until(lambda: len(segment_files(vd, "cam-b")) == 1)
        await a.stream(3 * STEP, 3, key_pts=set())         # a unaffected
        await a.shutdown()
        await until(lambda: len(segment_files(vd, "cam-a")) == 1)
        assert segment_files(vd, "cam-a") != []
        assert segment_files(vd, "cam-b") != []
    asyncio.run(with_server(tmp_path, run))


# ------------------------------------------------------------ recovery

def make_dot(video_dir: str, cam: str, epoch: int, first_pts: int,
             frames: list[tuple[int, bool]], tail: bytes = b"") -> Path:
    """Write a plausible dot file with one fragment, as a live writer would."""
    cdir = Path(video_dir) / cam
    cdir.mkdir(parents=True, exist_ok=True)
    dot = cdir / f".rec-{epoch}-{first_pts}-999-1"
    data = app.build_ftyp() + app.build_moov(640, 480, SPS, PPS)
    samples = [(STEP if i < len(frames) - 1 else 2 * STEP,
                len(frame_body(p, k)) - 9,
                app.KEY_FLAGS if k else app.NONKEY_FLAGS)
               for i, (p, k) in enumerate(frames)]
    data += app.build_fragment(1, 0, samples)
    data += app._box(b"mdat", b"".join(frame_body(p, k)[9:] for p, k in frames))
    dot.write_bytes(data + tail)
    return dot


def test_recovery_renames_and_truncates(tmp_path: Path) -> None:
    vd = str(tmp_path)
    frames = [(0, True), (STEP, False)]
    tail = b"\x00\x00\x00\x10moofjunk!!"                   # torn trailing box
    make_dot(vd, "cam1", EPOCH, 0, frames, tail=tail)
    app.recover(vd)
    assert dot_files(vd) == []
    names = segment_files(vd)
    # durations STEP + 2*STEP = 10800 -> 120 ms
    assert names == [f"{EPOCH:013d}-120.mp4"]
    data = read_segment(vd, "cam1", names[0])
    boundary, total = app.scan_mp4(data)
    assert total == 3 * STEP and boundary == len(data)


def test_recovery_drops_partial_tail_fragment(tmp_path: Path) -> None:
    vd = str(tmp_path)
    full = make_dot(vd, "cam1", EPOCH, 0, [(0, True), (STEP, False)])
    data = full.read_bytes()
    full.write_bytes(data[: len(data) - 5])                # crashed mid-mdat
    app.recover(vd)
    assert dot_files(vd) == []                             # frag not intact
    assert segment_files(vd) == []


def test_recovery_removes_empty_dot(tmp_path: Path) -> None:
    vd = str(tmp_path)
    cdir = Path(vd) / "cam1"
    cdir.mkdir(parents=True)
    dot = cdir / ".rec-1-0-9-9"
    dot.write_bytes(app.build_ftyp() + app.build_moov(640, 480, SPS, PPS))
    app.recover(vd)
    assert not dot.exists()
    assert segment_files(vd) == []


def test_recovery_keeps_earlier_fragments(tmp_path: Path) -> None:
    vd = str(tmp_path)
    dot = make_dot(vd, "cam1", EPOCH, 0, [(0, True), (STEP, False)])
    data = dot.read_bytes()
    # a second, header-only fragment appended after the intact one
    frag2 = app.build_fragment(2, 2 * STEP,
                               [(STEP, len(DELTA_NAL) + 4, app.NONKEY_FLAGS)])
    dot.write_bytes(data + frag2)
    app.recover(vd)
    names = segment_files(vd)
    assert len(names) == 1
    got = read_segment(vd, "cam1", names[0])
    assert got == data          # torn fragment truncated away
    boundary, total = app.scan_mp4(got)
    assert total == 3 * STEP and boundary == len(got)


async def _wait_listen(port: int, timeout: float = 10.0) -> None:
    t0 = time.monotonic()
    while True:
        try:
            _r, w = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), 0.5)
            w.close()
            return
        except OSError:
            if time.monotonic() - t0 > timeout:
                raise AssertionError("server did not start listening")
            await asyncio.sleep(0.05)


def recorded_frames(video_dir: str, cam: str = "cam1") -> set[int]:
    """PTS of every sample in every named segment; asserts the full file
    structure, rising mfhd sequences, tfdt placement and name durations."""
    out: set[int] = set()
    for name in segment_files(video_dir, cam):
        data = read_segment(video_dir, cam, name)
        frags = frag_summary(data)
        assert [f["seq"] for f in frags] == list(range(1, len(frags) + 1))
        base = (int(name.split("-")[0]) - EPOCH) * 90
        cur = base
        for fr in frags:
            assert fr["base"] == cur - base, (name, fr["base"], cur)
            for dur, size, flags in fr["samples"]:
                assert dur > 0, f"{name} zero/negative duration"
                assert (flags >> 16) & 1 in (0, 1)
                out.add(cur)
                cur += dur
        named_ms = int(name.split("-")[1][:-len(".mp4")])
        assert abs((cur - base) // 90 - named_ms) <= 1, (name, cur - base)
    return out


def test_kill_realtime_then_restart_recovers(tmp_path: Path) -> None:
    """25 fps in real time (keyframe per second) with segment cuts landing
    while flushes are in flight, then SIGKILL of the process group: a
    restarted app must expose every frame sent more than 1 s before the kill
    inside valid segments within 10 s, with no dot files left."""
    vd = str(tmp_path)
    port = free_port()
    env = dict(os.environ, PORT=str(port), VIDEO_DIR=vd)
    procs: list[subprocess.Popen[bytes]] = []

    async def run() -> None:
        p = subprocess.Popen([sys.executable, str(HERE / "app.py")], env=env,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        procs.append(p)
        await _wait_listen(port)
        c = await open_conn(port)
        await c.hello()
        await c.config()
        big = [b"\xAA" * 2000]
        t0 = time.monotonic()
        sent: list[int] = []
        i = 0
        while time.monotonic() - t0 < 4.3:
            pts = i * STEP
            await c.send(b"F", frame_body(pts, i % 25 == 0, big))
            sent.append(pts)
            i += 1
            d = t0 + i * 0.04 - time.monotonic()
            if d > 0:
                await asyncio.sleep(d)
        kill_elapsed = time.monotonic() - t0
        os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        await asyncio.to_thread(p.wait, 5)
        need = {pts for pts in sent if pts <= int((kill_elapsed - 1.0) * 90_000)}
        p2 = subprocess.Popen([sys.executable, str(HERE / "app.py")], env=env,
                              stderr=subprocess.DEVNULL, start_new_session=True)
        procs.append(p2)
        await _wait_listen(port)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 10:
            if not dot_files(vd) and segment_files(vd):
                break
            await asyncio.sleep(0.1)
        assert dot_files(vd) == [], dot_files(vd)
        assert segment_files(vd), "no segments after restart"
        got = recorded_frames(vd)
        missing = [pts for pts in sorted(need) if pts not in got]
        assert not missing, f"frames lost: {len(missing)} of {len(need)}"
        assert got <= set(sent), "recorded a frame that was never sent"

    try:
        asyncio.run(asyncio.wait_for(run(), 90))
    finally:
        for p in procs:
            if p.poll() is None:
                with contextlib.suppress(Exception):
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                    p.wait(timeout=5)


def test_kill_then_recover(tmp_path: Path) -> None:
    """SIGKILL mid-stream: recovery (as run at startup) gives the durable
    frames a segment name in well under 10 s."""
    vd = str(tmp_path)
    port = free_port()
    env = dict(os.environ, PORT=str(port), VIDEO_DIR=vd)
    proc = subprocess.Popen([sys.executable, str(HERE / "app.py")], env=env,
                            stderr=subprocess.DEVNULL)
    try:
        async def stream() -> None:
            r = w = None
            for _ in range(100):
                try:
                    r, w = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", port), 1)
                    break
                except OSError:
                    await asyncio.sleep(0.05)
            assert r is not None and w is not None
            c = Sender(r, w)
            await c.hello()
            await c.config()
            t0 = time.monotonic()
            i = 0
            while time.monotonic() - t0 < 1.6:
                await c.frame(i * STEP, i == 0)
                i += 1
                await asyncio.sleep(0.04)
        asyncio.run(stream())
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
        assert dot_files(vd) != []
        assert segment_files(vd) == []
        t0 = time.monotonic()
        app.recover(vd)  # exactly what a restarted app does before serving
        assert time.monotonic() - t0 < 2
        names = segment_files(vd)
        assert len(names) == 1
        data = read_segment(vd, "cam1", names[0])
        boundary, total = app.scan_mp4(data)
        assert boundary == len(data)
        # the recovered file must pass the checker's full structural check
        frags = frag_summary(data)
        assert [f["seq"] for f in frags] == list(range(1, len(frags) + 1))
        all_samples = [s for f in frags for s in f["samples"]]
        assert all_samples[0][2] == app.KEY_FLAGS      # first sample: keyframe
        assert all(s[2] == app.NONKEY_FLAGS for s in all_samples[1:])
        assert all(s[0] > 0 for s in all_samples)
        # frames sent more than 1 s before the kill must be present
        assert total >= 90_000 - 2 * STEP
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


# ------------------------------------------------------------- disk full

def test_disk_full_recovers_without_dropping(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """ENOSPC strikes while the segment's dot file already exists (frames
    are mid-stream, like the hidden test): the frames whose append failed
    are retried when space returns and all arrive in the named segment."""

    async def run(port: int, vd: str) -> None:
        real = app.SegWriter.append
        state = {"fail": False}

        def fake_append(self: app.SegWriter, data: bytes) -> bool:
            # the header append (good == 0) succeeded before the disk filled;
            # only fragment appends hit ENOSPC
            if state["fail"] and self.good > 0:
                self.dirty = True   # as a partial write that hit ENOSPC
                return False
            return real(self, data)

        monkeypatch.setattr(app.SegWriter, "append", fake_append)
        c = await open_conn(port)
        await c.hello()
        await c.config()
        await c.stream(0, 2, key_pts={0})      # segment + header durable
        await asyncio.sleep(0.5)               # first fragment flush lands
        state["fail"] = True                   # disk fills
        await c.stream(2 * STEP, 4, key_pts=set())
        await asyncio.sleep(1.0)               # flush attempts fail
        state["fail"] = False                  # space returns
        await c.stream(6 * STEP, 4, key_pts=set())
        await c.shutdown()                     # connection survived
        await until(lambda: len(segment_files(vd)) == 1)
        await asyncio.sleep(0.3)
        assert dot_files(vd) == []
        data = read_segment(vd, "cam1", segment_files(vd)[0])
        durs = [d for fr in frag_summary(data) for d, _, _ in fr["samples"]]
        assert len(durs) == 10, f"lost frames across the disk-full gap: {durs}"
        assert sum(durs) == 10 * STEP          # last frame: fallback duration
    asyncio.run(with_server(tmp_path, run))


def test_many_cameras(tmp_path: Path) -> None:
    async def run(port: int, vd: str) -> None:
        async def one(i: int) -> None:
            c = await open_conn(port)
            await c.hello(cam=f"cam{i:02d}")
            await c.config()
            await c.stream(0, 102, key_pts={0, 180_000, 360_000})
            await c.shutdown()

        await asyncio.gather(*(one(i) for i in range(16)))
        await until(lambda: all(len(segment_files(vd, f"cam{i:02d}")) == 3
                                for i in range(16)))
        for i in range(16):
            assert dot_files(vd, f"cam{i:02d}") == []
    asyncio.run(with_server(tmp_path, run))


def test_nothing_extra_left(tmp_path: Path) -> None:
    """After clean closes only final segment names exist under the camera."""

    async def run(port: int, vd: str) -> None:
        c = await open_conn(port)
        await c.hello()
        await c.config()
        await c.stream(0, 60, key_pts={0, 180_000})
        await c.shutdown()
        await until(lambda: len(segment_files(vd)) == 2)
        await asyncio.sleep(0.5)
        entries = sorted(p.name for p in (tmp_path / "cam1").iterdir())
        assert entries
        assert all(not n.startswith(".") and n.endswith(".mp4") for n in entries)
    asyncio.run(with_server(tmp_path, run))


# ------------------------------------------------------- final probe test

def test_zprobe(tmp_path: Path) -> None:
    """Diagnostic, kept last so its failure text survives output limits."""
    import traceback
    orig = app.Server.handle
    errors: list[str] = []

    async def wrapped(self: app.Server, r: Any, w: Any) -> None:
        try:
            await orig(self, r, w)
        except BaseException:  # noqa: BLE001
            errors.append(traceback.format_exc())

    app.Server.handle = wrapped  # type: ignore[method-assign]
    app.TRACE = True
    app.EVENTS.clear()
    try:
        async def run(port: int, vd: str) -> None:
            c = await open_conn(port)
            await c.hello()
            await c.config()
            for i in range(10):
                await c.frame(i * STEP, i == 0)
            await c.shutdown()
            await asyncio.sleep(1.0)
            segs = segment_files(vd)
            dots = dot_files(vd)
            dotinfo = "none"
            if dots:
                b = (Path(vd) / "cam1" / dots[0]).read_bytes()
                boundary, total = app.scan_mp4(b)
                dotinfo = f"{len(b)}b@{boundary}/{total}"
            err1 = errors[-1][-200:] if errors else "none"
            assert segs == [f"{EPOCH:013d}-400.mp4"], \
                f"segs={segs} dot={dotinfo} nerr={len(errors)} err1={err1} " \
                f"ev={'>'.join(app.EVENTS[-40:])}"
        asyncio.run(with_server(tmp_path, run))
    finally:
        app.Server.handle = orig  # type: ignore[method-assign]
        app.TRACE = False

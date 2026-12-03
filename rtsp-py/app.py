#!/usr/bin/env python3
"""RTSP client: pulls H.264 from IP cameras over RTSP/TCP and passes frames to a recorder."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import struct
import sys
from collections import deque
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any, Final

log: Final = logging.getLogger("rtsp")

SINK_LIMIT: Final = 8 * 1024 * 1024
RTP_SILENCE: Final = 5.0
RESPONSE_TIMEOUT: Final = 10.0
CONNECT_TIMEOUT: Final = 5.0
SINK_CONNECT_TIMEOUT: Final = 2.0
READ_LIMIT: Final = 256 * 1024
MAX_BODY: Final = 1024 * 1024
USER_AGENT: Final = "nuhk-rtsp/1.0"
NTP_UNIX_OFFSET: Final = 2208988800

_U16: Final = struct.Struct(">H")
_U32: Final = struct.Struct(">I")
_U64: Final = struct.Struct(">Q")
_RTP_HDR: Final = struct.Struct(">HII")
_SR: Final = struct.Struct(">III")


class SessionEnd(Exception):
    """The camera session is over."""


# ---------------------------------------------------------------------------
# URL resolution (RFC 3986 section 5.2)

_URI_RE: Final = re.compile(r"^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$", re.S)


def _split_uri(u: str) -> tuple[str | None, str | None, str, str | None, str | None]:
    m = _URI_RE.match(u)
    if m is None:
        return None, None, u, None, None
    return m.group(1), m.group(2), m.group(3) or "", m.group(4), m.group(5)


def _remove_dot_segments(path: str) -> str:
    inp = path
    out: list[str] = []
    while inp:
        if inp.startswith("../"):
            inp = inp[3:]
        elif inp.startswith("./"):
            inp = inp[2:]
        elif inp.startswith("/./"):
            inp = inp[2:]
        elif inp == "/.":
            inp = "/"
        elif inp.startswith("/../"):
            inp = inp[3:]
            if out:
                out.pop()
        elif inp == "/..":
            inp = "/"
            if out:
                out.pop()
        elif inp in (".", ".."):
            inp = ""
        else:
            start = 1 if inp.startswith("/") else 0
            idx = inp.find("/", start)
            if idx == -1:
                out.append(inp)
                inp = ""
            else:
                out.append(inp[:idx])
                inp = inp[idx:]
    return "".join(out)


def resolve_url(base: str, ref: str) -> str:
    rs, ra, rp, rq, rf = _split_uri(ref)
    bs, ba, bp, bq, _bf = _split_uri(base)
    ts: str | None
    ta: str | None
    tq: str | None
    if rs is not None:
        ts, ta, tp, tq = rs, ra, _remove_dot_segments(rp), rq
    else:
        if ra is not None:
            ta, tp, tq = ra, _remove_dot_segments(rp), rq
        else:
            if rp == "":
                tp = bp
                tq = rq if rq is not None else bq
            else:
                if rp.startswith("/"):
                    tp = _remove_dot_segments(rp)
                else:
                    if ba is not None and bp == "":
                        merged = "/" + rp
                    else:
                        merged = bp[: bp.rfind("/") + 1] + rp
                    tp = _remove_dot_segments(merged)
                tq = rq
            ta = ba
        ts = bs
    result = ""
    if ts is not None:
        result += ts + ":"
    if ta is not None:
        result += "//" + ta
    result += tp
    if tq is not None:
        result += "?" + tq
    if rf is not None:
        result += "#" + rf
    return result


def control_url(base: str, control: str | None, default: str) -> str:
    if control is None or control == "":
        return default
    if control == "*":
        return base
    return resolve_url(base, control)


# ---------------------------------------------------------------------------
# SDP

@dataclass
class SdpMedia:
    kind: str
    rtpmap: dict[int, str] = field(default_factory=dict)
    fmtp: dict[int, str] = field(default_factory=dict)
    control: str | None = None


def parse_sdp(text: str) -> tuple[str | None, list[SdpMedia]]:
    session_control: str | None = None
    medias: list[SdpMedia] = []
    cur: SdpMedia | None = None
    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("m="):
            parts = line[2:].split()
            cur = SdpMedia(kind=parts[0].lower() if parts else "")
            medias.append(cur)
        elif line.startswith("a="):
            name, _, value = line[2:].partition(":")
            name = name.strip().lower()
            value = value.strip()
            if cur is None:
                if name == "control":
                    session_control = value
                continue
            if name == "control":
                cur.control = value
            elif name in ("rtpmap", "fmtp"):
                head = value.split(None, 1)
                if len(head) != 2:
                    continue
                try:
                    pt = int(head[0])
                except ValueError:
                    continue
                if name == "rtpmap":
                    cur.rtpmap[pt] = head[1].strip()
                else:
                    cur.fmtp[pt] = head[1].strip()
    return session_control, medias


def pick_h264(medias: list[SdpMedia]) -> tuple[SdpMedia, int] | None:
    for m in medias:
        if m.kind != "video":
            continue
        for pt, enc in m.rtpmap.items():
            parts = enc.split("/")
            if len(parts) >= 2 and parts[0].strip().upper() == "H264" and parts[1].strip() == "90000":
                return m, pt
    return None


def parse_sprop(fmtp: str) -> tuple[bytes | None, bytes | None]:
    sps: bytes | None = None
    pps: bytes | None = None
    for item in fmtp.split(";"):
        key, _, value = item.strip().partition("=")
        if key.strip().lower() != "sprop-parameter-sets":
            continue
        for s in value.split(","):
            s = s.strip()
            if not s:
                continue
            try:
                nal = base64.b64decode(s + "=" * (-len(s) % 4))
            except ValueError:
                continue
            if not nal:
                continue
            t = nal[0] & 0x1F
            if t == 7:
                sps = nal
            elif t == 8:
                pps = nal
    return sps, pps


# ---------------------------------------------------------------------------
# SPS: frame size after cropping

class BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def bit(self) -> int:
        byte = self.pos >> 3
        if byte >= len(self.data):
            raise ValueError("SPS truncated")
        v = (self.data[byte] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return v

    def bits(self, n: int) -> int:
        v = 0
        for _ in range(n):
            v = (v << 1) | self.bit()
        return v

    def ue(self) -> int:
        zeros = 0
        while self.bit() == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("bad exp-golomb")
        return (1 << zeros) - 1 + self.bits(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)


def _unescape(nal: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in nal:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


_HIGH_PROFILES: Final = frozenset({100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135})


def sps_dimensions(sps: bytes) -> tuple[int, int] | None:
    try:
        r = BitReader(_unescape(sps[1:]))
        profile = r.bits(8)
        r.bits(16)  # constraint flags, level
        r.ue()  # sps id
        chroma = 1
        separate = 0
        if profile in _HIGH_PROFILES:
            chroma = r.ue()
            if chroma == 3:
                separate = r.bit()
            r.ue()
            r.ue()
            r.bit()
            if r.bit():
                for i in range(12 if chroma == 3 else 8):
                    if r.bit():
                        size = 16 if i < 6 else 64
                        last = 8
                        nxt = 8
                        for _ in range(size):
                            if nxt != 0:
                                nxt = (last + r.se() + 256) % 256
                            last = last if nxt == 0 else nxt
        r.ue()  # log2_max_frame_num_minus4
        poc_type = r.ue()
        if poc_type == 0:
            r.ue()
        elif poc_type == 1:
            r.bit()
            r.se()
            r.se()
            for _ in range(r.ue()):
                r.se()
        r.ue()  # max_num_ref_frames
        r.bit()  # gaps allowed
        w_mbs = r.ue() + 1
        h_units = r.ue() + 1
        frame_mbs_only = r.bit()
        if not frame_mbs_only:
            r.bit()
        r.bit()  # direct_8x8_inference
        width = w_mbs * 16
        height = (2 - frame_mbs_only) * h_units * 16
        if r.bit():
            left, right, top, bottom = r.ue(), r.ue(), r.ue(), r.ue()
            array_type = 0 if separate else chroma
            if array_type == 0:
                cx, cy = 1, 2 - frame_mbs_only
            else:
                sub_w = 2 if chroma in (1, 2) else 1
                sub_h = 2 if chroma == 1 else 1
                cx, cy = sub_w, sub_h * (2 - frame_mbs_only)
            width -= (left + right) * cx
            height -= (top + bottom) * cy
        if width <= 0 or height <= 0:
            return None
        return width, height
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------------------
# RTP depacketization

@dataclass(slots=True)
class Frame:
    pts: int
    key: bool
    nals: list[bytes]
    sps: bytes
    pps: bytes
    width: int
    height: int
    size: int  # body length of the F message


class Unwrapper:
    def __init__(self) -> None:
        self.last: int | None = None

    def unwrap(self, ts: int) -> int:
        if self.last is None:
            self.last = ts
            return ts
        diff = (ts - self.last) & 0xFFFFFFFF
        if diff >= 0x80000000:
            diff -= 0x100000000
        self.last += diff
        return self.last


class Depacketizer:
    def __init__(self, pt: int, sps: bytes | None, pps: bytes | None,
                 emit: Callable[[Frame, int], None]) -> None:
        self.pt = pt
        self.sps = sps
        self.pps = pps
        self.emit = emit
        self.ssrc: int | None = None
        self.last_seq: int | None = None
        self.unwrapper = Unwrapper()
        self.sr_ext: int | None = None
        self.epoch: int | None = None
        self.cur_active = False
        self.cur_ts = 0
        self.cur_ext = 0
        self.cur_nals: list[bytes] = []
        self.cur_broken = False
        self.fu: bytearray | None = None
        # True when the next passed frame must be a keyframe (start, or after a loss).
        self.chain_broken = True
        self._dims_sps: bytes | None = None
        self._dims: tuple[int, int] | None = None

    def on_rtcp(self, data: bytes) -> None:
        if self.sr_ext is not None:
            return
        off = 0
        n = len(data)
        while off + 4 <= n:
            if data[off] >> 6 != 2:
                return
            pt = data[off + 1]
            length = (_U16.unpack_from(data, off + 2)[0] + 1) * 4
            if off + length > n:
                return
            if pt == 200 and length >= 28:
                ntp_sec, ntp_frac, rtp_ts = _SR.unpack_from(data, off + 8)
                self.sr_ext = self.unwrapper.unwrap(rtp_ts)
                total = (ntp_sec - NTP_UNIX_OFFSET) * (1 << 32) + ntp_frac
                self.epoch = (total * 1000) >> 32
                return
            off += length

    def on_rtp(self, pkt: bytes) -> None:
        n = len(pkt)
        if n < 12:
            raise SessionEnd("short RTP packet")
        b0 = pkt[0]
        if b0 >> 6 != 2:
            raise SessionEnd("RTP version is not 2")
        b1 = pkt[1]
        off = 12 + 4 * (b0 & 0x0F)
        if b0 & 0x10:
            if off + 4 > n:
                raise SessionEnd("bad RTP extension")
            off += 4 + 4 * ((pkt[off + 2] << 8) | pkt[off + 3])
        end = n
        if b0 & 0x20:
            pad = pkt[n - 1]
            if pad == 0:
                raise SessionEnd("bad RTP padding")
            end -= pad
        if off > end:
            raise SessionEnd("bad RTP packet length")
        if (b1 & 0x7F) != self.pt:
            return
        seq, ts, ssrc = _RTP_HDR.unpack_from(pkt, 2)
        if self.ssrc is None:
            self.ssrc = ssrc
        elif ssrc != self.ssrc:
            return
        gap = False
        if self.last_seq is not None:
            d = (seq - self.last_seq) & 0xFFFF
            if d == 0 or d >= 0x8000:
                return  # duplicate or late
            gap = d != 1
        self.last_seq = seq
        ext = self.unwrapper.unwrap(ts)
        if gap and self.cur_active:
            self._break()
        if self.cur_active and ts != self.cur_ts:
            self._finish()
        if not self.cur_active:
            self.cur_active = True
            self.cur_ts = ts
            self.cur_ext = ext
            self.cur_nals = []
            self.cur_broken = gap
            self.fu = None
        if end > off:
            self._payload(pkt[off:end])
        if b1 & 0x80:
            self._finish()

    def _break(self) -> None:
        self.cur_broken = True
        self.cur_nals = []
        self.fu = None

    def _payload(self, p: bytes) -> None:
        if self.cur_broken:
            return
        t = p[0] & 0x1F
        if 1 <= t <= 23:
            if self.fu is not None:
                self._break()
                return
            self.cur_nals.append(p)
        elif t == 24:
            if self.fu is not None:
                self._break()
                return
            n = len(p)
            i = 1
            if n <= 1:
                self._break()
                return
            while i < n:
                if i + 2 > n:
                    self._break()
                    return
                size = (p[i] << 8) | p[i + 1]
                i += 2
                if size == 0 or i + size > n:
                    self._break()
                    return
                self.cur_nals.append(p[i:i + size])
                i += size
        elif t == 28:
            if len(p) < 2:
                self._break()
                return
            fh = p[1]
            if fh & 0x80:
                if self.fu is not None:
                    self._break()
                    return
                self.fu = bytearray(((p[0] & 0xE0) | (fh & 0x1F),))
                self.fu += p[2:]
            else:
                if self.fu is None:
                    self._break()
                    return
                self.fu += p[2:]
            if fh & 0x40:
                self.cur_nals.append(bytes(self.fu))
                self.fu = None
        else:
            self._break()

    def _finish(self) -> None:
        if not self.cur_active:
            return
        self.cur_active = False
        nals = self.cur_nals
        self.cur_nals = []
        broken = self.cur_broken or self.fu is not None
        self.cur_broken = False
        self.fu = None
        if broken:
            self.chain_broken = True
            return
        rest: list[bytes] = []
        key = False
        for nal in nals:
            t = nal[0] & 0x1F
            if t == 7:
                self.sps = nal
            elif t == 8:
                self.pps = nal
            else:
                rest.append(nal)
                if t == 5:
                    key = True
        if not rest:
            return  # not a frame
        if self.chain_broken and not key:
            return  # lost with an earlier frame
        self.chain_broken = not self._pass(rest, key)

    def _pass(self, nals: list[bytes], key: bool) -> bool:
        if self.sr_ext is None or self.epoch is None:
            return False
        sps = self.sps
        pps = self.pps
        if sps is None or pps is None:
            return False
        if sps is not self._dims_sps:
            self._dims_sps = sps
            self._dims = sps_dimensions(sps)
        dims = self._dims
        if dims is None:
            return False
        pts = self.cur_ext - self.sr_ext
        if pts < 0:
            return False
        size = 9 + sum(4 + len(n) for n in nals)
        self.emit(Frame(pts, key, nals, sps, pps, dims[0], dims[1], size), self.epoch)
        return True


# ---------------------------------------------------------------------------
# Recorder connection

def _msg(kind: bytes, body: bytes) -> bytes:
    return kind + _U32.pack(len(body)) + body


def _frame_msg(f: Frame) -> bytes:
    parts: list[bytes] = [b"F", _U32.pack(f.size), b"\x01" if f.key else b"\x00", _U64.pack(f.pts)]
    for n in f.nals:
        parts.append(_U32.pack(len(n)))
        parts.append(n)
    return b"".join(parts)


class SinkWriter:
    """One recorder session: frames are queued (bounded) and written by a task."""

    def __init__(self, camera: str, host: str, port: int) -> None:
        self.camera = camera
        self.host = host
        self.port = port
        self.epoch = 0
        self.queue: deque[Frame] = deque()
        self.queued = 0
        self.dropping = False
        self.closing = False
        self.wake = asyncio.Event()
        self.writer: asyncio.StreamWriter | None = None
        self.watcher: asyncio.Task[None] | None = None
        self.broken = False
        self.task: asyncio.Task[None] = asyncio.create_task(self._run())

    def _pending(self) -> int:
        n = self.queued
        w = self.writer
        if w is not None:
            n += w.transport.get_write_buffer_size()
        return n

    def push(self, frame: Frame, epoch: int) -> None:
        self.epoch = epoch
        fits = self._pending() + frame.size <= SINK_LIMIT
        if self.dropping or not fits:
            if frame.key and fits:
                self.dropping = False
            else:
                self.dropping = True
                return
        self.queue.append(frame)
        self.queued += frame.size
        self.wake.set()

    def _pop(self) -> Frame:
        f = self.queue.popleft()
        self.queued -= f.size
        return f

    async def finish(self) -> None:
        """Send what is queued, then close; never takes more than about a second."""
        self.closing = True
        self.wake.set()
        done, _ = await asyncio.wait({self.task}, timeout=0.9)
        if not done:
            self.task.cancel()
            await asyncio.wait({self.task}, timeout=0.1)
        self._drop_conn()
        self.queue.clear()
        self.queued = 0

    async def _connect(self) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), SINK_CONNECT_TIMEOUT)
        except (OSError, TimeoutError) as e:
            log.info("%s: recorder connect failed: %s", self.camera, e)
            return False
        self.writer = writer
        self.broken = False
        self.watcher = asyncio.create_task(self._watch(reader, writer))
        return True

    async def _watch(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        if self.writer is writer:
            self.broken = True
            writer.transport.abort()

    def _drop_conn(self) -> None:
        w = self.writer
        self.writer = None
        if self.watcher is not None:
            self.watcher.cancel()
            self.watcher = None
        if w is not None:
            w.transport.abort()

    async def _close_graceful(self) -> None:
        w = self.writer
        self.writer = None
        if self.watcher is not None:
            self.watcher.cancel()
            self.watcher = None
        if w is None:
            return
        try:
            await w.drain()
            w.close()
            await asyncio.wait_for(w.wait_closed(), 1.0)
        except Exception:
            w.transport.abort()

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        next_try = 0.0
        size: tuple[int, int] | None = None
        last_cfg: tuple[bytes, bytes] | None = None
        try:
            while True:
                if self.writer is not None and (self.broken or self.writer.is_closing()):
                    log.info("%s: recorder connection lost", self.camera)
                    self._drop_conn()
                    next_try = loop.time() + 1.0
                if not self.queue:
                    if self.closing:
                        break
                    self.wake.clear()
                    await self.wake.wait()
                    continue
                frame = self.queue[0]
                if self.writer is None:
                    if not frame.key:
                        self._pop()  # a new connection starts with a keyframe
                        continue
                    now = loop.time()
                    if now < next_try:
                        await asyncio.sleep(next_try - now)
                        continue
                    next_try = loop.time() + 1.0
                    if not await self._connect():
                        continue
                    size = None
                    last_cfg = None
                writer = self.writer
                assert writer is not None
                dims = (frame.width, frame.height)
                if size is not None and size != dims:
                    await self._close_graceful()  # size changed: new connection, new H
                    next_try = 0.0
                    continue
                self._pop()
                try:
                    if size is None:
                        header = json.dumps(
                            {"camera": self.camera, "epoch": self.epoch,
                             "width": dims[0], "height": dims[1]},
                            separators=(",", ":")).encode()
                        writer.write(_msg(b"H", header))
                        size = dims
                    cfg = (frame.sps, frame.pps)
                    if last_cfg is None or last_cfg[0] != cfg[0] or last_cfg[1] != cfg[1]:
                        body = _U16.pack(len(cfg[0])) + cfg[0] + _U16.pack(len(cfg[1])) + cfg[1]
                        writer.write(_msg(b"C", body))
                        last_cfg = cfg
                    writer.write(_frame_msg(frame))
                    await writer.drain()
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    log.info("%s: recorder write failed: %s", self.camera, e)
                    self._drop_conn()
                    next_try = loop.time() + 1.0
            await self._close_graceful()
        except asyncio.CancelledError:
            self._drop_conn()
            raise
        except Exception:
            log.exception("%s: recorder writer failed", self.camera)
            self._drop_conn()


# ---------------------------------------------------------------------------
# RTSP

@dataclass
class RtspMessage:
    start: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def get(self, name: str) -> str | None:
        for k, v in self.headers:
            if k == name:
                return v
        return None

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]


@dataclass
class Challenge:
    scheme: str
    params: dict[str, str]


def parse_challenges(values: list[str]) -> list[Challenge]:
    res: list[Challenge] = []
    for s in values:
        cur: Challenge | None = None
        i = 0
        n = len(s)
        while i < n:
            while i < n and s[i] in " \t,":
                i += 1
            if i >= n:
                break
            j = i
            while i < n and s[i] not in " \t,=":
                i += 1
            tok = s[j:i]
            k = i
            while k < n and s[k] in " \t":
                k += 1
            if k < n and s[k] == "=" and cur is not None:
                i = k + 1
                while i < n and s[i] in " \t":
                    i += 1
                if i < n and s[i] == '"':
                    i += 1
                    buf: list[str] = []
                    while i < n and s[i] != '"':
                        if s[i] == "\\" and i + 1 < n:
                            i += 1
                        buf.append(s[i])
                        i += 1
                    i += 1
                    val = "".join(buf)
                else:
                    j = i
                    while i < n and s[i] != ",":
                        i += 1
                    val = s[j:i].strip()
                cur.params[tok.lower()] = val
            elif k < n and s[k] == "=":
                # token68 or stray parameter without a scheme: skip to the next comma
                while i < n and s[i] != ",":
                    i += 1
            else:
                cur = Challenge(tok.lower(), {})
                res.append(cur)
    return res


def choose_challenge(chs: list[Challenge]) -> Challenge | None:
    for c in chs:
        if c.scheme == "digest" and c.params.get("algorithm", "MD5").upper() == "MD5":
            return c
    for c in chs:
        if c.scheme == "basic":
            return c
    return None


def _md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def _q(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


class Auth:
    def __init__(self, user: str, password: str, ch: Challenge) -> None:
        self.user = user
        self.password = password
        self.scheme = ch.scheme
        self.realm = ""
        self.nonce = ""
        self.opaque: str | None = None
        self.algorithm: str | None = None
        self.qop = False
        self.nc = 0
        self.renew(ch)

    def renew(self, ch: Challenge) -> None:
        p = ch.params
        self.realm = p.get("realm", "")
        self.nonce = p.get("nonce", "")
        self.opaque = p.get("opaque")
        self.algorithm = p.get("algorithm")
        self.qop = "auth" in [q.strip().lower() for q in p.get("qop", "").split(",")]
        self.nc = 0

    def header(self, method: str, uri: str) -> str:
        if self.scheme == "basic":
            token = base64.b64encode(f"{self.user}:{self.password}".encode("utf-8")).decode("ascii")
            return "Basic " + token
        ha1 = _md5(f"{self.user}:{self.realm}:{self.password}")
        ha2 = _md5(f"{method}:{uri}")
        parts = [f'username="{_q(self.user)}"', f'realm="{_q(self.realm)}"',
                 f'nonce="{_q(self.nonce)}"', f'uri="{_q(uri)}"']
        if self.qop:
            self.nc += 1
            nc = f"{self.nc:08x}"
            cnonce = secrets.token_hex(8)
            resp = _md5(f"{ha1}:{self.nonce}:{nc}:{cnonce}:auth:{ha2}")
            parts += [f'response="{resp}"', "qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
        else:
            resp = _md5(f"{ha1}:{self.nonce}:{ha2}")
            parts.append(f'response="{resp}"')
        if self.algorithm:
            parts.append(f"algorithm={self.algorithm}")
        if self.opaque is not None:
            parts.append(f'opaque="{_q(self.opaque)}"')
        return "Digest " + ", ".join(parts)


@dataclass
class CameraConfig:
    camera: str
    url: str
    username: str
    password: str


def _host_port(url: str) -> tuple[str, int]:
    _s, authority, _p, _q2, _f = _split_uri(url)
    if not authority:
        raise SessionEnd(f"bad url {url!r}")
    authority = authority.rpartition("@")[2]
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port_s = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port_s = authority.partition(":")
    port = int(port_s) if port_s else 554
    return host, port


class RtspSession:
    def __init__(self, cam: CameraConfig, sink_host: str, sink_port: int,
                 background: set[asyncio.Task[None]]) -> None:
        self.cam = cam
        self.sink_host = sink_host
        self.sink_port = sink_port
        self.background = background
        self.passed = False
        self.cseq = 0
        self.pending: dict[int, asyncio.Future[RtspMessage]] = {}
        self.auth: Auth | None = None
        self.session_id: str | None = None
        self.rtp_ch: int | None = None
        self.rtcp_ch: int | None = None
        self.depack: Depacketizer | None = None
        self.last_rtp = 0.0
        self.end = asyncio.Event()
        self.reason = ""
        self.subtasks: set[asyncio.Task[None]] = set()
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.sink: SinkWriter | None = None

    # -- lifecycle --

    async def run(self) -> bool:
        name = self.cam.camera
        try:
            host, port = _host_port(self.cam.url)
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, limit=READ_LIMIT), CONNECT_TIMEOUT)
        except Exception as e:
            log.info("%s: connect failed: %s", name, e)
            return False
        log.info("%s: connected", name)
        cam_writer = self.writer
        sink = SinkWriter(name, self.sink_host, self.sink_port)
        self.sink = sink
        try:
            self._spawn(self._read_loop())
            self._spawn(self._control())
            await self.end.wait()
        finally:
            for t in list(self.subtasks):
                t.cancel()
            for fut in self.pending.values():
                if not fut.done():
                    fut.cancel()
            self.pending.clear()
            cam_writer.transport.abort()
            if self.subtasks:
                await asyncio.wait(set(self.subtasks), timeout=1.0)
            fin = asyncio.create_task(sink.finish())
            self.background.add(fin)
            fin.add_done_callback(self.background.discard)
        log.info("%s: session over: %s", name, self.reason)
        return self.passed

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        t = asyncio.create_task(self._guard(coro))
        self.subtasks.add(t)
        t.add_done_callback(self.subtasks.discard)

    async def _guard(self, coro: Coroutine[Any, Any, None]) -> None:
        try:
            await coro
            self._stop("task finished")
        except asyncio.CancelledError:
            raise
        except BaseException as e:
            self._stop(f"{type(e).__name__}: {e}")

    def _stop(self, reason: str) -> None:
        if not self.end.is_set():
            self.reason = reason
            self.end.set()

    def _on_frame(self, frame: Frame, epoch: int) -> None:
        self.passed = True
        assert self.sink is not None
        self.sink.push(frame, epoch)

    # -- reading --

    async def _read_loop(self) -> None:
        r = self.reader
        assert r is not None
        loop = asyncio.get_running_loop()
        while True:
            first = await r.readexactly(1)
            if first == b"$":
                hdr = await r.readexactly(3)
                ch = hdr[0]
                n = (hdr[1] << 8) | hdr[2]
                data = await r.readexactly(n) if n else b""
                depack = self.depack
                if ch == self.rtp_ch:
                    self.last_rtp = loop.time()
                    if depack is not None:
                        depack.on_rtp(data)
                elif ch == self.rtcp_ch and depack is not None:
                    depack.on_rtcp(data)
                continue
            if not (0x41 <= first[0] <= 0x5A):
                raise SessionEnd("unreadable data from camera")
            msg = await self._read_message(r, first)
            if msg.status:
                cseq_s = msg.get("cseq")
                if cseq_s is None:
                    continue
                fut = self.pending.pop(int(cseq_s.strip()), None)
                if fut is not None and not fut.done():
                    fut.set_result(msg)
            else:
                cseq_s = msg.get("cseq")
                lines = ["RTSP/1.0 501 Not Implemented"]
                if cseq_s is not None:
                    lines.append(f"CSeq: {cseq_s}")
                lines.append(f"User-Agent: {USER_AGENT}")
                assert self.writer is not None
                self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))

    async def _read_message(self, r: asyncio.StreamReader, first: bytes) -> RtspMessage:
        head = await r.readuntil(b"\r\n\r\n")
        text = (first + head).decode("utf-8", "replace")
        lines = text.split("\r\n")
        start = lines[0]
        status = 0
        if start.startswith("RTSP/"):
            parts = start.split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                raise SessionEnd(f"bad status line {start!r}")
            status = int(parts[1])
            if status <= 0:
                raise SessionEnd(f"bad status line {start!r}")
        else:
            parts = start.split(" ")
            if len(parts) != 3 or not parts[2].startswith("RTSP/"):
                raise SessionEnd(f"bad request line {start!r}")
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            if line[0] in " \t":
                if not headers:
                    raise SessionEnd("bad header continuation")
                k, v = headers[-1]
                headers[-1] = (k, v + " " + line.strip())
                continue
            k, sep, v = line.partition(":")
            if not sep:
                raise SessionEnd(f"bad header {line!r}")
            headers.append((k.strip().lower(), v.strip()))
        body = b""
        for k, v in headers:
            if k == "content-length":
                length = int(v)
                if length < 0 or length > MAX_BODY:
                    raise SessionEnd("bad Content-Length")
                if length:
                    body = await r.readexactly(length)
                break
        return RtspMessage(start, status, headers, body)

    # -- requests --

    async def request(self, method: str, url: str, extra: list[tuple[str, str]],
                      timeout: float = RESPONSE_TIMEOUT) -> RtspMessage:
        loop = asyncio.get_running_loop()
        stale_used = False
        while True:
            self.cseq += 1
            cseq = self.cseq
            lines = [f"{method} {url} RTSP/1.0", f"CSeq: {cseq}", f"User-Agent: {USER_AGENT}"]
            if self.session_id is not None:
                lines.append(f"Session: {self.session_id}")
            for k, v in extra:
                lines.append(f"{k}: {v}")
            auth = self.auth
            if auth is not None:
                lines.append("Authorization: " + auth.header(method, url))
            fut: asyncio.Future[RtspMessage] = loop.create_future()
            self.pending[cseq] = fut
            assert self.writer is not None
            self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
            try:
                resp = await asyncio.wait_for(fut, timeout)
            finally:
                self.pending.pop(cseq, None)
            if 200 <= resp.status < 300:
                return resp
            if resp.status == 401:
                ch = choose_challenge(parse_challenges(resp.get_all("www-authenticate")))
                if ch is not None:
                    if auth is None:
                        self.auth = Auth(self.cam.username, self.cam.password, ch)
                        continue
                    if (not stale_used and ch.scheme == "digest" and auth.scheme == "digest"
                            and ch.params.get("stale", "").strip().lower() == "true"):
                        stale_used = True
                        auth.renew(ch)
                        continue
            raise SessionEnd(f"{method} answered {resp.status}")

    async def _control(self) -> None:
        loop = asyncio.get_running_loop()
        url = self.cam.url
        resp = await self.request("DESCRIBE", url, [("Accept", "application/sdp")])
        base_h = resp.get("content-base") or resp.get("content-location")
        base = resolve_url(url, base_h.strip()) if base_h else url
        session_control, medias = parse_sdp(resp.body.decode("utf-8", "replace"))
        picked = pick_h264(medias)
        if picked is None:
            raise SessionEnd("no H264/90000 video in SDP")
        media, pt = picked
        sps, pps = parse_sprop(media.fmtp.get(pt, ""))
        setup_url = control_url(base, media.control, base)
        aggregate = control_url(base, session_control, url)
        self.depack = Depacketizer(pt, sps, pps, self._on_frame)

        resp = await self.request("SETUP", setup_url,
                                  [("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")])
        rtp_ch, rtcp_ch = 0, 1
        transport = resp.get("transport") or ""
        m = re.search(r"interleaved\s*=\s*(\d+)(?:\s*-\s*(\d+))?", transport, re.I)
        if m is not None:
            rtp_ch = int(m.group(1))
            rtcp_ch = int(m.group(2)) if m.group(2) is not None else rtp_ch + 1
        self.rtp_ch, self.rtcp_ch = rtp_ch, rtcp_ch
        timeout = 60.0
        sess = resp.get("session")
        if sess:
            fields = sess.split(";")
            self.session_id = fields[0].strip()
            for f in fields[1:]:
                k, _, v = f.partition("=")
                if k.strip().lower() == "timeout":
                    try:
                        t = float(v.strip())
                        if t > 0:
                            timeout = t
                    except ValueError:
                        pass

        t_play = loop.time()
        await self.request("PLAY", aggregate, [("Range", "npt=0.000-")])
        self.last_rtp = loop.time()
        interval = timeout / 3.0 * 0.8
        tick = min(0.25, interval / 4.0)
        next_keepalive = t_play + interval
        while True:
            await asyncio.sleep(tick)
            now = loop.time()
            if now - self.last_rtp > RTP_SILENCE:
                raise SessionEnd("no RTP for 5 seconds")
            if now >= next_keepalive:
                next_keepalive = now + interval
                self._spawn_keepalive(aggregate, min(RESPONSE_TIMEOUT, max(interval, 1.0)))

    def _spawn_keepalive(self, url: str, timeout: float) -> None:
        async def run() -> None:
            try:
                await self.request("GET_PARAMETER", url, [], timeout)
            except TimeoutError:
                return
        t = asyncio.create_task(self._keepalive_guard(run()))
        self.subtasks.add(t)
        t.add_done_callback(self.subtasks.discard)

    async def _keepalive_guard(self, coro: Coroutine[Any, Any, None]) -> None:
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except BaseException as e:
            self._stop(f"keepalive: {type(e).__name__}: {e}")


# ---------------------------------------------------------------------------
# Main

async def camera_loop(cam: CameraConfig, sink_host: str, sink_port: int,
                      background: set[asyncio.Task[None]]) -> None:
    delay = 1.0
    while True:
        passed = False
        try:
            passed = await RtspSession(cam, sink_host, sink_port, background).run()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("%s: session failed", cam.camera)
        if passed:
            delay = 1.0
        await asyncio.sleep(delay)
        delay = min(delay * 2.0, 30.0)


def load_cameras(path: str) -> list[CameraConfig]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    cams: list[CameraConfig] = []
    for item in raw:
        cams.append(CameraConfig(
            camera=str(item["camera"]),
            url=str(item["url"]),
            username=str(item.get("username") or ""),
            password=str(item.get("password") or ""),
        ))
    return cams


def parse_sink(addr: str) -> tuple[str, int]:
    host, _, port = addr.strip().rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


async def main_async() -> None:
    cams = load_cameras(os.environ["CAMERAS"])
    sink_host, sink_port = parse_sink(os.environ["SINK"])
    background: set[asyncio.Task[None]] = set()
    tasks = [asyncio.create_task(camera_loop(c, sink_host, sink_port, background)) for c in cams]
    if not tasks:
        await asyncio.Event().wait()
    await asyncio.gather(*tasks)


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

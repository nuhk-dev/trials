#!/usr/bin/env python3
"""Pull H.264 video from RTSP cameras and pass every complete frame on to a recorder."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import sys
import time
from collections import deque
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

MAX_PENDING = 8 * 1024 * 1024
PRE_SR_LIMIT = 8 * 1024 * 1024
RTP_TIMEOUT = 5.0
NTP_UNIX_OFFSET = 2208988800
MAX_HEAD = 64 * 1024
MAX_BODY = 1024 * 1024
HIGH_PROFILES = frozenset((100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135))

_BACKGROUND: set[asyncio.Task[Any]] = set()


def spawn(coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
    """Create a task and keep a strong reference until it finishes."""
    task = asyncio.get_running_loop().create_task(coro)
    _BACKGROUND.add(task)
    task.add_done_callback(_BACKGROUND.discard)
    return task


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {msg}", file=sys.stderr, flush=True)


class SessionEnd(Exception):
    """The camera session is over."""


# ---------------------------------------------------------------- SPS parsing


class BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.nbits = len(data) * 8

    def u1(self) -> int:
        if self.pos >= self.nbits:
            raise ValueError("end of SPS")
        bit = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return bit

    def u(self, n: int) -> int:
        v = 0
        for _ in range(n):
            v = (v << 1) | self.u1()
        return v

    def ue(self) -> int:
        zeros = 0
        while self.u1() == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("bad exp-golomb")
        return (1 << zeros) - 1 + self.u(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)


def unescape_rbsp(data: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def sps_dimensions(sps: bytes) -> tuple[int, int] | None:
    """Frame width and height in pixels, after cropping, or None if unreadable."""
    try:
        r = BitReader(unescape_rbsp(sps[1:]))
        profile = r.u(8)
        r.u(8)  # constraint flags
        r.u(8)  # level
        r.ue()  # seq_parameter_set_id
        chroma = 1
        separate = 0
        if profile in HIGH_PROFILES:
            chroma = r.ue()
            if chroma == 3:
                separate = r.u1()
            r.ue()  # bit_depth_luma_minus8
            r.ue()  # bit_depth_chroma_minus8
            r.u1()  # qpprime_y_zero_transform_bypass_flag
            if r.u1():  # seq_scaling_matrix_present_flag
                for i in range(8 if chroma != 3 else 12):
                    if r.u1():
                        size = 16 if i < 6 else 64
                        last = 8
                        nxt = 8
                        for _ in range(size):
                            if nxt != 0:
                                nxt = (last + r.se() + 256) % 256
                            last = nxt if nxt != 0 else last
        r.ue()  # log2_max_frame_num_minus4
        poc_type = r.ue()
        if poc_type == 0:
            r.ue()
        elif poc_type == 1:
            r.u1()
            r.se()
            r.se()
            for _ in range(r.ue()):
                r.se()
        r.ue()  # max_num_ref_frames
        r.u1()  # gaps_in_frame_num_value_allowed_flag
        w_mbs = r.ue()
        h_map = r.ue()
        frame_mbs_only = r.u1()
        if not frame_mbs_only:
            r.u1()  # mb_adaptive_frame_field_flag
        r.u1()  # direct_8x8_inference_flag
        width = (w_mbs + 1) * 16
        height = (2 - frame_mbs_only) * (h_map + 1) * 16
        if r.u1():  # frame_cropping_flag
            left, right, top, bottom = r.ue(), r.ue(), r.ue(), r.ue()
            if separate or chroma == 0:
                cx, cy = 1, 2 - frame_mbs_only
            else:
                sub_w = 1 if chroma == 3 else 2
                sub_h = 2 if chroma == 1 else 1
                cx, cy = sub_w, sub_h * (2 - frame_mbs_only)
            width -= (left + right) * cx
            height -= (top + bottom) * cy
        if width <= 0 or height <= 0:
            return None
        return width, height
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------- RTSP pieces


@dataclass
class Message:
    start: str
    headers: list[tuple[str, str]]
    body: bytes
    code: int = 0

    def get(self, name: str) -> str | None:
        for k, v in self.headers:
            if k == name:
                return v
        return None

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]


def md5hex(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


@dataclass
class Auth:
    scheme: str  # "basic" or "digest"
    realm: str = ""
    nonce: str = ""
    opaque: str | None = None
    algorithm: str | None = None
    qop: bool = False
    stale: bool = False
    nc: int = 0

    def header(self, method: str, uri: str, user: str, password: str) -> str:
        if self.scheme == "basic":
            token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            return "Basic " + token
        ha1 = md5hex(f"{user}:{self.realm}:{password}")
        ha2 = md5hex(f"{method}:{uri}")
        parts = [
            f'username="{user}"',
            f'realm="{self.realm}"',
            f'nonce="{self.nonce}"',
            f'uri="{uri}"',
        ]
        if self.qop:
            self.nc += 1
            nc = f"{self.nc:08x}"
            cnonce = os.urandom(8).hex()
            response = md5hex(f"{ha1}:{self.nonce}:{nc}:{cnonce}:auth:{ha2}")
            parts += [f'response="{response}"', "qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
        else:
            response = md5hex(f"{ha1}:{self.nonce}:{ha2}")
            parts.append(f'response="{response}"')
        if self.opaque is not None:
            parts.append(f'opaque="{self.opaque}"')
        if self.algorithm:
            parts.append(f"algorithm={self.algorithm}")
        return "Digest " + ", ".join(parts)


_CHALLENGE = re.compile(r"(?:^|,)\s*(Basic|Digest)(?=\s|,|$)", re.IGNORECASE)
_PARAM = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]*))')


def parse_challenges(values: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for value in values:
        found = list(_CHALLENGE.finditer(value))
        for i, m in enumerate(found):
            end = found[i + 1].start() if i + 1 < len(found) else len(value)
            params: dict[str, str] = {}
            for pm in _PARAM.finditer(value[m.end():end]):
                quoted = pm.group(2)
                val = re.sub(r"\\(.)", r"\1", quoted) if quoted is not None else (pm.group(3) or "")
                params[pm.group(1).lower()] = val
            out.setdefault(m.group(1).lower(), params)
    return out


def make_auth(values: list[str]) -> Auth | None:
    challenges = parse_challenges(values)
    digest = challenges.get("digest")
    if digest is not None and "nonce" in digest:
        qops = [q.strip().lower() for q in digest.get("qop", "").split(",")]
        return Auth(
            scheme="digest",
            realm=digest.get("realm", ""),
            nonce=digest["nonce"],
            opaque=digest.get("opaque"),
            algorithm=digest.get("algorithm"),
            qop="auth" in qops,
            stale=digest.get("stale", "").lower() == "true",
        )
    if "basic" in challenges:
        return Auth(scheme="basic", realm=challenges["basic"].get("realm", ""))
    return None


@dataclass
class SdpInfo:
    pt: int
    media_control: str | None
    session_control: str | None
    sprop: list[bytes]


@dataclass
class _Media:
    kind: str
    control: str | None = None
    rtpmaps: list[str] = field(default_factory=list)
    fmtps: list[str] = field(default_factory=list)


def parse_sdp(text: str) -> SdpInfo | None:
    session_control: str | None = None
    medias: list[_Media] = []
    cur: _Media | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        key, val = line[0], line[2:]
        if key == "m":
            parts = val.split()
            cur = _Media(kind=parts[0].lower() if parts else "")
            medias.append(cur)
        elif key == "a":
            name, _, rest = val.partition(":")
            name = name.strip().lower()
            if cur is None:
                if name == "control":
                    session_control = rest.strip()
            elif name == "control":
                cur.control = rest.strip()
            elif name == "rtpmap":
                cur.rtpmaps.append(rest.strip())
            elif name == "fmtp":
                cur.fmtps.append(rest.strip())
    for media in medias:
        if media.kind != "video":
            continue
        pt: int | None = None
        for rm in media.rtpmaps:
            fields = rm.split(None, 1)
            if len(fields) != 2:
                continue
            enc = fields[1].strip().split("/")
            if len(enc) >= 2 and enc[0].strip().upper() == "H264" and enc[1].strip() == "90000":
                try:
                    pt = int(fields[0])
                except ValueError:
                    continue
                break
        if pt is None:
            continue
        sprop: list[bytes] = []
        for fm in media.fmtps:
            fields = fm.split(None, 1)
            if len(fields) != 2 or fields[0].strip() != str(pt):
                continue
            for param in fields[1].split(";"):
                k, _, v = param.strip().partition("=")
                if k.strip().lower() != "sprop-parameter-sets":
                    continue
                for item in v.split(","):
                    item = item.strip()
                    if not item:
                        continue
                    try:
                        nal = base64.b64decode(item + "=" * (-len(item) % 4))
                    except ValueError:
                        continue
                    if nal:
                        sprop.append(nal)
        return SdpInfo(pt, media.control, session_control, sprop)
    return None


def resolve_control(base: str, control: str | None) -> str:
    if control is None or control == "" or control == "*":
        return base
    return urljoin(base, control)


# ---------------------------------------------------------------- recorder side


def build_msg(kind: bytes, body: bytes) -> bytes:
    return kind + len(body).to_bytes(4, "big") + body


def build_frame(key: bool, pts: int, nals: list[bytes]) -> bytes:
    total = 9 + sum(4 + len(n) for n in nals)
    parts: list[bytes] = [b"F", total.to_bytes(4, "big"), b"\x01" if key else b"\x00", pts.to_bytes(8, "big")]
    for nal in nals:
        parts.append(len(nal).to_bytes(4, "big"))
        parts.append(nal)
    return b"".join(parts)


def build_config(sps: bytes, pps: bytes) -> bytes:
    body = len(sps).to_bytes(2, "big") + sps + len(pps).to_bytes(2, "big") + pps
    return build_msg(b"C", body)


class Sink:
    """One camera session's recorder connection(s): a bounded queue and a sender task."""

    def __init__(self, host: str, port: int, camera: str) -> None:
        self.host = host
        self.port = port
        self.camera = camera
        self.queue: deque[bytes | None] = deque()  # None: close and reopen
        self.queued = 0
        self.wake = asyncio.Event()
        self.writer: asyncio.StreamWriter | None = None
        self.need_key = True
        self.new_stream = True
        self.dims: tuple[int, int] | None = None
        self.config: tuple[bytes, bytes] | None = None
        self.ending = False
        self.passed = False
        self.task: asyncio.Task[Any] | None = None

    def pending(self) -> int:
        n = self.queued
        w = self.writer
        if w is not None:
            try:
                n += w.transport.get_write_buffer_size()
            except Exception:
                pass
        return n

    def drop(self) -> None:
        """A frame was dropped: nothing more until a keyframe."""
        self.need_key = True

    def submit(
        self,
        epoch: int,
        pts: int,
        key: bool,
        nals: list[bytes],
        sps: bytes,
        pps: bytes,
        dims: tuple[int, int],
    ) -> None:
        if self.ending:
            return
        if not self.new_stream and dims != self.dims:
            # Frame size changed: new connection, starting again with H.
            self.queue.append(None)
            self.wake.set()
            self.new_stream = True
            self.dims = None
            self.config = None
            self.need_key = True
        if self.need_key and not key:
            return
        cfg = (sps, pps)
        msgs: list[bytes] = []
        if self.new_stream:
            header = json.dumps(
                {"camera": self.camera, "epoch": epoch, "width": dims[0], "height": dims[1]},
                separators=(",", ":"),
            ).encode("utf-8")
            msgs.append(build_msg(b"H", header))
            msgs.append(build_config(sps, pps))
        elif cfg != self.config:
            msgs.append(build_config(sps, pps))
        msgs.append(build_frame(key, pts, nals))
        size = sum(len(m) for m in msgs)
        if self.pending() + size > MAX_PENDING:
            self.need_key = True
            return
        self.queue.extend(msgs)
        self.queued += size
        self.new_stream = False
        self.dims = dims
        self.config = cfg
        self.need_key = False
        self.passed = True
        self.wake.set()
        if self.task is None:
            self.task = spawn(self._run())

    def end(self) -> None:
        """Session over: send what is queued, then close, within 1 second."""
        self.ending = True
        self.wake.set()
        if self.task is not None and not self.task.done():
            asyncio.get_running_loop().call_later(0.9, self._deadline)

    def _deadline(self) -> None:
        if self.task is not None and not self.task.done():
            self.task.cancel()

    def _fail(self) -> None:
        self.queue.clear()
        self.queued = 0
        self.new_stream = True
        self.need_key = True
        self.dims = None
        self.config = None
        w = self.writer
        self.writer = None
        if w is not None:
            w.transport.abort()

    async def _run(self) -> None:
        clean = False
        try:
            while True:
                if not self.queue:
                    if self.ending:
                        break
                    self.wake.clear()
                    await self.wake.wait()
                    continue
                if self.queue[0] is None:
                    self.queue.popleft()
                    w = self.writer
                    self.writer = None
                    if w is not None:
                        w.close()
                    continue
                if self.writer is None:
                    try:
                        _, w = await asyncio.wait_for(
                            asyncio.open_connection(self.host, self.port), 1.0
                        )
                    except Exception as e:
                        log(f"{self.camera}: recorder connect failed: {e!r}")
                        self._fail()
                        if self.ending:
                            break
                        await asyncio.sleep(1.0)
                        continue
                    try:
                        sock = w.get_extra_info("socket")
                        if sock is not None:
                            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        w.transport.set_write_buffer_limits(high=256 * 1024)
                    except Exception:
                        pass
                    self.writer = w
                    continue
                item = self.queue.popleft()
                if item is None:
                    continue
                self.queued -= len(item)
                cur = self.writer
                try:
                    cur.write(item)
                    await cur.drain()
                except Exception as e:
                    log(f"{self.camera}: recorder write failed: {e!r}")
                    self._fail()
                    if self.ending:
                        break
                    await asyncio.sleep(1.0)
                    continue
            clean = True
        finally:
            w = self.writer
            self.writer = None
            if w is not None:
                if clean:
                    w.close()
                else:
                    w.transport.abort()


# ---------------------------------------------------------------- H.264 depacketizing


class Assembler:
    """Turns RTP payloads into access units; emits (timestamp, nals, lost)."""

    def __init__(self, emit: Callable[[int, list[bytes], bool], None]) -> None:
        self.emit = emit
        self.last_seq: int | None = None
        self.ts: int | None = None
        self.nals: list[bytes] = []
        self.lost = False
        self.fu: bytearray | None = None

    def push(self, seq: int, ts: int, marker: bool, payload: bytes) -> None:
        gap = False
        if self.last_seq is not None:
            if seq == self.last_seq:
                return  # duplicate
            gap = seq != ((self.last_seq + 1) & 0xFFFF)
        self.last_seq = seq
        if self.ts is not None and (gap or ts != self.ts):
            self._finish(gap)
        if self.ts is None:
            self.ts = ts
            self.nals = []
            self.fu = None
            self.lost = gap
        if not self.lost:
            self._add(payload)
        if marker:
            self._finish(False)

    def _lose(self) -> None:
        self.lost = True
        self.nals = []
        self.fu = None

    def _finish(self, force_lost: bool) -> None:
        ts = self.ts
        lost = self.lost or force_lost or self.fu is not None
        nals = self.nals
        self.ts = None
        self.nals = []
        self.fu = None
        self.lost = False
        if ts is not None:
            self.emit(ts, [] if lost else nals, lost)

    def _add(self, p: bytes) -> None:
        if not p:
            self._lose()
            return
        t = p[0] & 0x1F
        if 1 <= t <= 23:
            if self.fu is not None:
                self._lose()
                return
            self.nals.append(p)
        elif t == 24:
            if self.fu is not None:
                self._lose()
                return
            got: list[bytes] = []
            i = 1
            n = len(p)
            while i < n:
                if i + 2 > n:
                    self._lose()
                    return
                size = (p[i] << 8) | p[i + 1]
                i += 2
                if size == 0 or i + size > n:
                    self._lose()
                    return
                nal = p[i:i + size]
                if not 1 <= (nal[0] & 0x1F) <= 23:
                    self._lose()
                    return
                got.append(nal)
                i += size
            if not got:
                self._lose()
                return
            self.nals.extend(got)
        elif t == 28:
            if len(p) < 2:
                self._lose()
                return
            fh = p[1]
            nt = fh & 0x1F
            if not 1 <= nt <= 23:
                self._lose()
                return
            if fh & 0x80:
                if self.fu is not None:
                    self._lose()
                    return
                fu = bytearray(((p[0] & 0xE0) | nt,))
                fu += p[2:]
                self.fu = fu
            else:
                if self.fu is None:
                    self._lose()
                    return
                self.fu += p[2:]
            if fh & 0x40:
                self.nals.append(bytes(self.fu))
                self.fu = None
        else:
            self._lose()


@dataclass(slots=True)
class PendingFrame:
    ext: int
    key: bool
    nals: list[bytes]
    sps: bytes
    pps: bytes
    dims: tuple[int, int]
    size: int


# ---------------------------------------------------------------- camera session


@dataclass
class CameraConf:
    camera: str
    url: str
    username: str
    password: str


class Session:
    def __init__(self, conf: CameraConf, sink_host: str, sink_port: int) -> None:
        self.conf = conf
        self.sink = Sink(sink_host, sink_port, conf.camera)
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.cseq = 0
        self.pending: dict[int, asyncio.Future[Message]] = {}
        self.auth: Auth | None = None
        self.session_id: str | None = None
        self.timeout = 60.0
        self.rtp_ch = 0
        self.rtcp_ch = 1
        self.pt: int | None = None
        self.ssrc: int | None = None
        self.last_rtp = time.monotonic()
        self.failed: asyncio.Future[str] | None = None
        self.side_tasks: set[asyncio.Task[Any]] = set()
        # video state
        self.asm = Assembler(self._on_frame)
        self.sps: bytes | None = None
        self.pps: bytes | None = None
        self.dims: tuple[int, int] | None = None
        self.chain_broken = False
        self.ts_last: int | None = None
        self.sr_ext: int | None = None
        self.epoch = 0
        self.pre_sr: list[PendingFrame | None] = []
        self.pre_sr_size = 0

    # ---- lifecycle

    async def run(self) -> bool:
        loop = asyncio.get_running_loop()
        self.failed = loop.create_future()
        name = self.conf.camera
        try:
            u = urlsplit(self.conf.url)
            host = u.hostname or ""
            port = u.port or 554
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, limit=1 << 20), 5.0
            )
        except Exception as e:
            log(f"{name}: connect failed: {e!r}")
            self.sink.end()
            return False
        self.reader = reader
        self.writer = writer
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        self.last_rtp = time.monotonic()
        tasks = [spawn(self._read_loop()), spawn(self._control()), spawn(self._watchdog())]
        reason = "ended"
        try:
            waitables: list[asyncio.Future[Any]] = [*tasks, self.failed]
            await asyncio.wait(waitables, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
                elif not t.cancelled() and t.exception() is not None:
                    reason = repr(t.exception())
            if self.failed.done():
                reason = self.failed.result()
            else:
                self.failed.cancel()
            for t in list(self.side_tasks):
                t.cancel()
            for f in self.pending.values():
                if not f.done():
                    f.cancel()
            self.pending.clear()
            try:
                writer.transport.abort()
            except Exception:
                pass
            self.sink.end()
        log(f"{name}: session over: {reason}")
        return self.sink.passed

    def _fail(self, reason: str) -> None:
        if self.failed is not None and not self.failed.done():
            self.failed.set_result(reason)

    async def _watchdog(self) -> None:
        while True:
            await asyncio.sleep(0.25)
            if time.monotonic() - self.last_rtp > RTP_TIMEOUT:
                raise SessionEnd("no RTP packet for 5 seconds")

    # ---- requests

    def _send(self, method: str, url: str, headers: list[tuple[str, str]]) -> asyncio.Future[Message]:
        assert self.writer is not None
        self.cseq += 1
        lines = [f"{method} {url} RTSP/1.0", f"CSeq: {self.cseq}"]
        if self.auth is not None:
            lines.append(
                "Authorization: "
                + self.auth.header(method, url, self.conf.username, self.conf.password)
            )
        for k, v in headers:
            lines.append(f"{k}: {v}")
        lines.append("User-Agent: nuhk-rtsp-py")
        fut: asyncio.Future[Message] = asyncio.get_running_loop().create_future()
        self.pending[self.cseq] = fut
        self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        return fut

    async def request(self, method: str, url: str, headers: list[tuple[str, str]]) -> Message:
        stale_used = False
        while True:
            sent_auth = self.auth is not None
            resp = await self._send(method, url, headers)
            if resp.code == 401:
                new = make_auth(resp.get_all("www-authenticate"))
                if new is None:
                    raise SessionEnd(f"{method}: 401 without a usable challenge")
                if not sent_auth:
                    self.auth = new
                    continue
                if new.stale and not stale_used:
                    stale_used = True
                    self.auth = new
                    continue
                raise SessionEnd(f"{method}: 401 refused")
            if not 200 <= resp.code < 300:
                raise SessionEnd(f"{method}: {resp.start}")
            return resp

    def _take_session(self, resp: Message) -> None:
        sess = resp.get("session")
        if not sess:
            return
        parts = sess.split(";")
        sid = parts[0].strip()
        if sid:
            self.session_id = sid
        for p in parts[1:]:
            k, _, v = p.strip().partition("=")
            if k.strip().lower() == "timeout":
                try:
                    t = float(v.strip())
                    if t > 0:
                        self.timeout = t
                except ValueError:
                    pass

    async def _control(self) -> None:
        url = self.conf.url
        resp = await self.request("DESCRIBE", url, [("Accept", "application/sdp")])
        base = resp.get("content-base") or resp.get("content-location") or url
        base = urljoin(url, base.strip())
        sdp = parse_sdp(resp.body.decode("utf-8", "replace"))
        if sdp is None:
            raise SessionEnd("no H264/90000 video media in SDP")
        control = resolve_control(base, sdp.media_control)
        aggregate = resolve_control(base, sdp.session_control) if sdp.session_control is not None else url
        self.pt = sdp.pt
        for nal in sdp.sprop:
            t = nal[0] & 0x1F
            if t == 7:
                self._set_sps(nal)
            elif t == 8:
                self.pps = nal

        resp = await self.request("SETUP", control, [("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")])
        self._take_session(resp)
        if self.session_id is None:
            raise SessionEnd("SETUP reply without Session")
        m = re.search(r"interleaved\s*=\s*(\d+)(?:\s*-\s*(\d+))?", resp.get("transport") or "", re.IGNORECASE)
        if m:
            self.rtp_ch = int(m.group(1))
            self.rtcp_ch = int(m.group(2)) if m.group(2) else self.rtp_ch + 1

        last = time.monotonic()
        resp = await self.request("PLAY", aggregate, [("Session", self.session_id), ("Range", "npt=0.000-")])
        self._take_session(resp)
        while True:
            interval = self.timeout / 3.0 * 0.75
            await asyncio.sleep(max(0.0, last + interval - time.monotonic()))
            last = time.monotonic()
            t = spawn(self._keepalive(aggregate))
            self.side_tasks.add(t)
            t.add_done_callback(self.side_tasks.discard)

    async def _keepalive(self, aggregate: str) -> None:
        try:
            await self.request("GET_PARAMETER", aggregate, [("Session", self.session_id or "")])
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self._fail(f"keepalive: {e!r}")

    # ---- reading

    async def _read_loop(self) -> None:
        assert self.reader is not None
        reader = self.reader
        buf = bytearray()
        while True:
            data = await reader.read(262144)
            if not data:
                raise SessionEnd("camera closed the connection")
            buf += data
            pos = 0
            n = len(buf)
            while pos < n:
                b = buf[pos]
                if b == 0x24:
                    if n - pos < 4:
                        break
                    ln = (buf[pos + 2] << 8) | buf[pos + 3]
                    end = pos + 4 + ln
                    if end > n:
                        break
                    ch = buf[pos + 1]
                    pkt = bytes(buf[pos + 4:end])
                    pos = end
                    if ch == self.rtp_ch:
                        self.last_rtp = time.monotonic()
                        self._on_rtp(pkt)
                    elif ch == self.rtcp_ch:
                        self._on_rtcp(pkt)
                    continue
                if not 0x41 <= b <= 0x5A:
                    raise SessionEnd("unreadable data from camera")
                i1 = buf.find(b"\r\n\r\n", pos)
                i2 = buf.find(b"\n\n", pos)
                if i1 >= 0 and (i2 < 0 or i1 < i2):
                    hend, bstart = i1, i1 + 4
                elif i2 >= 0:
                    hend, bstart = i2, i2 + 2
                else:
                    if n - pos > MAX_HEAD:
                        raise SessionEnd("unreadable data from camera")
                    break
                start, headers = parse_head(bytes(buf[pos:hend]).decode("utf-8", "replace"))
                clen = 0
                for k, v in headers:
                    if k == "content-length":
                        try:
                            clen = int(v)
                        except ValueError:
                            raise SessionEnd("unreadable Content-Length") from None
                if clen < 0 or clen > MAX_BODY:
                    raise SessionEnd("unreadable Content-Length")
                if bstart + clen > n:
                    break
                body = bytes(buf[bstart:bstart + clen])
                pos = bstart + clen
                self._on_message(start, headers, body)
            if pos:
                del buf[:pos]

    def _on_message(self, start: str, headers: list[tuple[str, str]], body: bytes) -> None:
        msg = Message(start, headers, body)
        cseq_s = msg.get("cseq")
        if start.startswith("RTSP/"):
            parts = start.split(None, 2)
            if len(parts) < 2:
                raise SessionEnd("unreadable status line")
            try:
                msg.code = int(parts[1])
            except ValueError:
                raise SessionEnd("unreadable status line") from None
            if cseq_s is None:
                return
            try:
                cseq = int(cseq_s.strip())
            except ValueError:
                return
            fut = self.pending.pop(cseq, None)
            if fut is not None and not fut.done():
                fut.set_result(msg)
            return
        parts = start.split()
        if len(parts) != 3 or not parts[2].startswith("RTSP/"):
            raise SessionEnd("unreadable request line")
        lines = ["RTSP/1.0 501 Not Implemented"]
        if cseq_s is not None:
            lines.append(f"CSeq: {cseq_s.strip()}")
        if self.writer is not None:
            self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))

    # ---- RTP / RTCP

    def _on_rtp(self, pkt: bytes) -> None:
        n = len(pkt)
        if n < 12:
            return
        b0 = pkt[0]
        if b0 >> 6 != 2:
            return
        b1 = pkt[1]
        off = 12 + 4 * (b0 & 0x0F)
        if b0 & 0x10:
            if off + 4 > n:
                return
            off += 4 + 4 * ((pkt[off + 2] << 8) | pkt[off + 3])
        end = n
        if b0 & 0x20:
            end = n - pkt[-1]
        if off > end:
            return
        if self.pt is None or (b1 & 0x7F) != self.pt:
            return
        ssrc = int.from_bytes(pkt[8:12], "big")
        if self.ssrc is None:
            self.ssrc = ssrc
        elif ssrc != self.ssrc:
            return
        seq = (pkt[2] << 8) | pkt[3]
        ts = int.from_bytes(pkt[4:8], "big")
        self.asm.push(seq, ts, bool(b1 & 0x80), pkt[off:end])

    def _on_rtcp(self, pkt: bytes) -> None:
        if self.sr_ext is not None:
            return
        off = 0
        n = len(pkt)
        while off + 4 <= n:
            if pkt[off] >> 6 != 2:
                return
            length = (((pkt[off + 2] << 8) | pkt[off + 3]) + 1) * 4
            if off + length > n:
                return
            if pkt[off + 1] == 200 and length >= 28:
                ssrc = int.from_bytes(pkt[off + 4:off + 8], "big")
                if self.ssrc is None or ssrc == self.ssrc:
                    ntp = int.from_bytes(pkt[off + 8:off + 16], "big")
                    rtp_ts = int.from_bytes(pkt[off + 16:off + 20], "big")
                    self._on_sr(ntp, rtp_ts)
                    return
            off += length

    def _unwrap(self, ts: int) -> int:
        last = self.ts_last
        if last is None:
            self.ts_last = ts
            return ts
        d = (ts - last) & 0xFFFFFFFF
        if d >= 0x80000000:
            d -= 0x100000000
        last += d
        self.ts_last = last
        return last

    def _on_sr(self, ntp: int, rtp_ts: int) -> None:
        self.sr_ext = self._unwrap(rtp_ts)
        self.epoch = ((ntp * 1000) >> 32) - NTP_UNIX_OFFSET * 1000
        buffered = self.pre_sr
        self.pre_sr = []
        self.pre_sr_size = 0
        for f in buffered:
            if f is None:
                self.sink.drop()
            else:
                self._emit(f)

    # ---- frames

    def _set_sps(self, nal: bytes) -> None:
        if nal != self.sps:
            self.sps = nal
            self.dims = sps_dimensions(nal)

    def _on_frame(self, ts: int, nals: list[bytes], lost: bool) -> None:
        if lost:
            self.chain_broken = True
            return
        rest: list[bytes] = []
        key = False
        for nal in nals:
            t = nal[0] & 0x1F
            if t == 7:
                self._set_sps(nal)
            elif t == 8:
                self.pps = nal
            else:
                rest.append(nal)
                if t == 5:
                    key = True
        if not rest:
            return
        if self.chain_broken:
            if not key:
                return
            self.chain_broken = False
        ext = self._unwrap(ts)
        sps, pps, dims = self.sps, self.pps, self.dims
        if sps is None or pps is None or dims is None:
            # Cannot be described to the recorder; following frames need a keyframe.
            if self.sr_ext is None:
                self.pre_sr.append(None)
            else:
                self.sink.drop()
            return
        size = sum(len(x) for x in rest)
        frame = PendingFrame(ext, key, rest, sps, pps, dims, size)
        if self.sr_ext is None:
            if self.pre_sr_size + size > PRE_SR_LIMIT:
                self.pre_sr = []
                self.pre_sr_size = 0
            self.pre_sr.append(frame)
            self.pre_sr_size += size
            return
        self._emit(frame)

    def _emit(self, f: PendingFrame) -> None:
        assert self.sr_ext is not None
        pts = f.ext - self.sr_ext
        if pts < 0:
            self.sink.drop()
            return
        self.sink.submit(self.epoch, pts, f.key, f.nals, f.sps, f.pps, f.dims)


def parse_head(head: str) -> tuple[str, list[tuple[str, str]]]:
    lines = head.split("\n")
    start = lines[0].rstrip("\r").strip()
    headers: list[tuple[str, str]] = []
    for raw in lines[1:]:
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        if line[0] in " \t" and headers:
            k, v = headers[-1]
            headers[-1] = (k, v + " " + line.strip())
            continue
        name, sep, val = line.partition(":")
        if not sep:
            raise SessionEnd("unreadable header line")
        headers.append((name.strip().lower(), val.strip()))
    return start, headers


# ---------------------------------------------------------------- main


async def camera_loop(conf: CameraConf, sink_host: str, sink_port: int) -> None:
    delay = 1.0
    while True:
        passed = False
        try:
            passed = await Session(conf, sink_host, sink_port).run()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log(f"{conf.camera}: session error: {e!r}")
        if passed:
            delay = 1.0
        await asyncio.sleep(delay)
        delay = min(delay * 2.0, 30.0)


def parse_hostport(value: str) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, int(rest.lstrip(":"))
    host, _, port = value.rpartition(":")
    return host, int(port)


def load_cameras(path: str) -> list[CameraConf]:
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    out: list[CameraConf] = []
    for item in raw:
        out.append(
            CameraConf(
                camera=str(item["camera"]),
                url=str(item["url"]),
                username=str(item.get("username") or ""),
                password=str(item.get("password") or ""),
            )
        )
    return out


async def main() -> None:
    cameras = load_cameras(os.environ["CAMERAS"])
    sink_host, sink_port = parse_hostport(os.environ["SINK"])
    tasks = [spawn(camera_loop(c, sink_host, sink_port)) for c in cameras]
    if tasks:
        await asyncio.gather(*tasks)
    else:
        await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

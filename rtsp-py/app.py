#!/usr/bin/env python3
"""RTSP client: pulls H.264 from IP cameras and passes every frame on to a recorder.

Standard library only (asyncio). One task per camera; each camera session owns one
RTSP connection and one recorder writer, so cameras never affect each other.
"""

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
import time
from collections import deque
from collections.abc import Coroutine
from dataclasses import dataclass
from typing import Any

log = logging.getLogger("rtsp")

SINK_LIMIT = 8 * 1024 * 1024  # bytes waiting to be sent to the recorder
RTP_TIMEOUT = 5.0  # seconds without an RTP packet ends the session
REQUEST_TIMEOUT = 10.0  # seconds to wait for a response to a request
CONNECT_TIMEOUT = 5.0  # seconds to open the camera connection
DEFAULT_SESSION_TIMEOUT = 60.0
NTP_UNIX_OFFSET = 2208988800
MAX_BODY = 4 * 1024 * 1024
MAX_HEADER_LINES = 200

_background: set[asyncio.Task[None]] = set()


def _spawn(coro: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
    task: asyncio.Task[None] = asyncio.create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)
    return task


class RtspError(Exception):
    pass


# ---------------------------------------------------------------- URLs (RFC 3986)

_URI_RE = re.compile(r"^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$", re.DOTALL)


def split_uri(uri: str) -> tuple[str | None, str | None, str, str | None, str | None]:
    m = _URI_RE.match(uri)
    if m is None:
        return None, None, uri, None, None
    return m.group(1), m.group(2), m.group(3) or "", m.group(4), m.group(5)


def remove_dot_segments(path: str) -> str:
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
            i = inp.find("/", start)
            if i == -1:
                out.append(inp)
                inp = ""
            else:
                out.append(inp[:i])
                inp = inp[i:]
    return "".join(out)


def resolve(base: str, ref: str) -> str:
    rs, ra, rp, rq, rf = split_uri(ref)
    bs, ba, bp, bq, _ = split_uri(base)
    ts: str | None
    ta: str | None
    tq: str | None
    if rs is not None:
        ts, ta, tp, tq = rs, ra, remove_dot_segments(rp), rq
    else:
        if ra is not None:
            ta, tp, tq = ra, remove_dot_segments(rp), rq
        else:
            if rp == "":
                tp = bp
                tq = rq if rq is not None else bq
            else:
                if rp.startswith("/"):
                    tp = remove_dot_segments(rp)
                else:
                    if ba is not None and bp == "":
                        merged = "/" + rp
                    else:
                        merged = bp[: bp.rfind("/") + 1] + rp
                    tp = remove_dot_segments(merged)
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


def resolve_control(base: str, control: str) -> str:
    c = control.strip()
    if c == "*":
        return base
    return resolve(base, c)


def split_host_port(hostport: str, default_port: int) -> tuple[str, int]:
    hp = hostport.strip()
    if hp.startswith("["):
        end = hp.find("]")
        if end == -1:
            raise ValueError(f"bad address {hostport!r}")
        host = hp[1:end]
        rest = hp[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") and len(rest) > 1 else default_port
        return host, port
    if ":" in hp:
        host, p = hp.rsplit(":", 1)
        return host, (int(p) if p else default_port)
    return hp, default_port


def url_host_port(url: str) -> tuple[str, int]:
    _, authority, _, _, _ = split_uri(url)
    if not authority:
        raise ValueError(f"no host in {url!r}")
    return split_host_port(authority.rsplit("@", 1)[-1], 554)


# ---------------------------------------------------------------- RTSP messages


class Message:
    def __init__(self, start: str, headers: list[tuple[str, str]], body: bytes) -> None:
        self.start = start
        self.headers = headers
        self.body = body
        self.status = 0
        if start.startswith("RTSP/"):
            parts = start.split()
            if len(parts) < 2:
                raise RtspError(f"bad status line {start!r}")
            self.status = int(parts[1])

    def get(self, name: str) -> str | None:
        for k, v in self.headers:
            if k == name:
                return v
        return None

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]


def parse_challenges(values: list[str]) -> list[tuple[str, dict[str, str]]]:
    out: list[tuple[str, dict[str, str]]] = []
    for v in values:
        i = 0
        n = len(v)
        cur: dict[str, str] | None = None
        while i < n:
            while i < n and v[i] in " \t,":
                i += 1
            if i >= n:
                break
            j = i
            while j < n and v[j] not in " \t,=":
                j += 1
            tok = v[i:j]
            i = j
            k = i
            while k < n and v[k] in " \t":
                k += 1
            if k < n and v[k] == "=":
                i = k + 1
                while i < n and v[i] in " \t":
                    i += 1
                val: str
                if i < n and v[i] == '"':
                    i += 1
                    buf: list[str] = []
                    while i < n and v[i] != '"':
                        if v[i] == "\\" and i + 1 < n:
                            i += 1
                        buf.append(v[i])
                        i += 1
                    i += 1
                    val = "".join(buf)
                else:
                    j = i
                    while j < n and v[j] != ",":
                        j += 1
                    val = v[i:j].strip()
                    i = j
                if cur is not None:
                    cur[tok.lower()] = val
            else:
                cur = {}
                out.append((tok, cur))
    return out


def _md5(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def _quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Auth:
    def __init__(self, username: str, password: str, scheme: str, params: dict[str, str]) -> None:
        self.username = username
        self.password = password
        self.scheme = scheme
        self.params = params
        self.nc = 0

    @staticmethod
    def from_challenges(chals: list[tuple[str, dict[str, str]]], username: str, password: str) -> Auth | None:
        for scheme, params in chals:
            if scheme.lower() == "digest" and "nonce" in params:
                return Auth(username, password, "digest", params)
        for scheme, _ in chals:
            if scheme.lower() == "basic":
                return Auth(username, password, "basic", {})
        return None

    def header(self, method: str, uri: str) -> str:
        if self.scheme == "basic":
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            return "Basic " + token
        p = self.params
        realm = p.get("realm", "")
        nonce = p.get("nonce", "")
        ha1 = _md5(f"{self.username}:{realm}:{self.password}")
        ha2 = _md5(f"{method}:{uri}")
        qops = [q.strip().lower() for q in p.get("qop", "").split(",")]
        parts = [
            f"username={_quote(self.username)}",
            f"realm={_quote(realm)}",
            f"nonce={_quote(nonce)}",
            f"uri={_quote(uri)}",
        ]
        if "auth" in qops:
            self.nc += 1
            nc = f"{self.nc:08x}"
            cnonce = secrets.token_hex(8)
            response = _md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
            parts += [f'response="{response}"', "qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
        else:
            response = _md5(f"{ha1}:{nonce}:{ha2}")
            parts.append(f'response="{response}"')
        if "opaque" in p:
            parts.append(f"opaque={_quote(p['opaque'])}")
        if "algorithm" in p:
            parts.append(f"algorithm={p['algorithm']}")
        return "Digest " + ", ".join(parts)


def parse_session_header(value: str) -> tuple[str, float]:
    parts = value.split(";")
    sid = parts[0].strip()
    timeout = DEFAULT_SESSION_TIMEOUT
    for p in parts[1:]:
        k, _, v = p.strip().partition("=")
        if k.strip().lower() == "timeout":
            try:
                t = float(v.strip())
                if t > 0:
                    timeout = t
            except ValueError:
                pass
    return sid, timeout


def parse_interleaved(value: str) -> tuple[int, int] | None:
    first = value.split(",")[0]
    for p in first.split(";"):
        k, _, v = p.strip().partition("=")
        if k.strip().lower() == "interleaved":
            a, _, b = v.strip().partition("-")
            rtp = int(a)
            rtcp = int(b) if b.strip() else rtp + 1
            return rtp, rtcp
    return None


# ---------------------------------------------------------------- SDP


@dataclass(slots=True)
class SdpInfo:
    session_control: str | None
    pt: int
    control: str | None
    sprop: list[bytes]


def _b64(s: str) -> bytes | None:
    s = s.strip()
    if not s:
        return None
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        return None


def parse_sdp(text: str) -> SdpInfo | None:
    session_attrs: list[str] = []
    medias: list[tuple[str, list[str]]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        key, value = line[0], line[2:]
        if key == "m":
            mtype = value.split(" ", 1)[0].strip().lower()
            medias.append((mtype, []))
        elif key == "a":
            if medias:
                medias[-1][1].append(value)
            else:
                session_attrs.append(value)
    session_control: str | None = None
    for a in session_attrs:
        if a.lower().startswith("control:"):
            session_control = a[8:].strip()
            break
    for mtype, attrs in medias:
        if mtype != "video":
            continue
        pt: int | None = None
        for a in attrs:
            if a.lower().startswith("rtpmap:"):
                parts = a[7:].strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    enc = parts[1].strip().split("/")
                    if len(enc) >= 2 and enc[0].strip().upper() == "H264" and enc[1].strip() == "90000":
                        pt = int(parts[0])
                        break
        if pt is None:
            continue
        control: str | None = None
        sprop: list[bytes] = []
        for a in attrs:
            low = a.lower()
            if low.startswith("control:") and control is None:
                control = a[8:].strip()
            elif low.startswith("fmtp:"):
                parts = a[5:].strip().split(None, 1)
                if len(parts) == 2 and parts[0] == str(pt):
                    for param in parts[1].split(";"):
                        k, _, v = param.strip().partition("=")
                        if k.strip().lower() == "sprop-parameter-sets":
                            for item in v.split(","):
                                d = _b64(item)
                                if d:
                                    sprop.append(d)
        return SdpInfo(session_control, pt, control, sprop)
    return None


# ---------------------------------------------------------------- SPS


class BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def bit(self) -> int:
        byte = self.pos >> 3
        if byte >= len(self.data):
            raise ValueError("end of SPS")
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


def _unescape(data: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


_HIGH_PROFILES = frozenset({100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135})


def _skip_scaling_list(r: BitReader, size: int) -> None:
    last = 8
    nxt = 8
    for _ in range(size):
        if nxt != 0:
            delta = r.se()
            nxt = (last + delta + 256) % 256
        last = nxt if nxt != 0 else last


def sps_dimensions(nal: bytes) -> tuple[int, int] | None:
    """Frame size in pixels after cropping, or None if the SPS cannot be read."""
    try:
        r = BitReader(_unescape(nal[1:]))
        profile = r.bits(8)
        r.bits(8)
        r.bits(8)
        r.ue()  # seq_parameter_set_id
        chroma = 1
        separate = 0
        if profile in _HIGH_PROFILES:
            chroma = r.ue()
            if chroma == 3:
                separate = r.bit()
            r.ue()  # bit_depth_luma_minus8
            r.ue()  # bit_depth_chroma_minus8
            r.bit()  # qpprime_y_zero_transform_bypass_flag
            if r.bit():  # seq_scaling_matrix_present_flag
                for i in range(8 if chroma != 3 else 12):
                    if r.bit():
                        _skip_scaling_list(r, 16 if i < 6 else 64)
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
        r.bit()  # gaps_in_frame_num_value_allowed_flag
        width_mbs = r.ue() + 1
        height_map_units = r.ue() + 1
        frame_mbs_only = r.bit()
        if not frame_mbs_only:
            r.bit()  # mb_adaptive_frame_field_flag
        r.bit()  # direct_8x8_inference_flag
        cl = cr = ct = cb = 0
        if r.bit():  # frame_cropping_flag
            cl = r.ue()
            cr = r.ue()
            ct = r.ue()
            cb = r.ue()
        width = width_mbs * 16
        height = (2 - frame_mbs_only) * height_map_units * 16
        chroma_array_type = 0 if separate else chroma
        if chroma_array_type == 0:
            crop_x = 1
            crop_y = 2 - frame_mbs_only
        else:
            sub_w = 1 if chroma == 3 else 2
            sub_h = 2 if chroma == 1 else 1
            crop_x = sub_w
            crop_y = sub_h * (2 - frame_mbs_only)
        width -= crop_x * (cl + cr)
        height -= crop_y * (ct + cb)
        if width <= 0 or height <= 0:
            return None
        return width, height
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------- recorder


@dataclass(slots=True)
class OutFrame:
    key: bool
    pts: int
    nals: list[bytes]
    sps: bytes
    pps: bytes
    width: int
    height: int
    size: int


def _message(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack("!I", len(body)) + body


def _frame_message(f: OutFrame) -> bytes:
    body_len = 9 + sum(4 + len(n) for n in f.nals)
    parts: list[bytes] = [b"F", struct.pack("!IBQ", body_len, 1 if f.key else 0, f.pts)]
    for n in f.nals:
        parts.append(struct.pack("!I", len(n)))
        parts.append(n)
    return b"".join(parts)


def _config_message(sps: bytes, pps: bytes) -> bytes:
    body = struct.pack("!H", len(sps)) + sps + struct.pack("!H", len(pps)) + pps
    return _message(b"C", body)


class SinkWriter:
    """One recorder connection (reopened on failure) for one camera session."""

    def __init__(self, camera: str, addr: tuple[str, int]) -> None:
        self.camera = camera
        self.addr = addr
        self.epoch = 0
        self.queue: deque[OutFrame] = deque()
        self.queued = 0
        self.dropping = True  # the first frame queued must be a keyframe
        self.ending = False
        self.wake = asyncio.Event()
        self.end_event = asyncio.Event()
        self.task = _spawn(self._run())

    def push(self, f: OutFrame) -> bool:
        if self.ending:
            return False
        if self.dropping and not f.key:
            return False
        if self.queued + f.size > SINK_LIMIT:
            self.dropping = True
            return False
        self.dropping = False
        self.queue.append(f)
        self.queued += f.size
        self.wake.set()
        return True

    def drop_until_key(self) -> None:
        self.dropping = True

    def finish(self) -> None:
        self.ending = True
        self.wake.set()
        self.end_event.set()

    def _pop(self) -> None:
        f = self.queue.popleft()
        self.queued -= f.size

    async def _drain(self, w: asyncio.StreamWriter) -> None:
        while True:
            try:
                await asyncio.wait_for(w.drain(), 0.5)
                return
            except TimeoutError:
                if self.ending:
                    raise

    @staticmethod
    async def _close(w: asyncio.StreamWriter) -> None:
        try:
            w.close()
            await asyncio.wait_for(w.wait_closed(), 1.0)
        except Exception:
            w.transport.abort()

    async def _run(self) -> None:
        w: asyncio.StreamWriter | None = None
        dims: tuple[int, int] | None = None
        last_cfg: tuple[bytes, bytes] | None = None
        next_attempt = 0.0
        try:
            while True:
                if not self.queue:
                    if self.ending:
                        return
                    self.wake.clear()
                    await self.wake.wait()
                    continue
                f = self.queue[0]
                if w is not None and (f.width, f.height) != dims:
                    await self._close(w)
                    w = None
                    next_attempt = 0.0  # reopen at once for the new frame size
                if w is None:
                    if not f.key:
                        self._pop()
                        continue
                    now = time.monotonic()
                    if now < next_attempt:
                        if self.ending:
                            return
                        try:
                            await asyncio.wait_for(self.end_event.wait(), next_attempt - now)
                        except TimeoutError:
                            pass
                        continue
                    next_attempt = now + 1.0
                    try:
                        _, w = await asyncio.wait_for(
                            asyncio.open_connection(self.addr[0], self.addr[1]),
                            1.0 if self.ending else 2.0,
                        )
                    except Exception as e:
                        log.warning("%s: recorder connect failed: %s", self.camera, e)
                        w = None
                        if self.ending:
                            return
                        continue
                    f = self.queue[0]
                    dims = (f.width, f.height)
                    last_cfg = None
                    header = json.dumps(
                        {"camera": self.camera, "epoch": self.epoch, "width": f.width, "height": f.height}
                    ).encode("utf-8")
                    w.write(_message(b"H", header))
                try:
                    cfg = (f.sps, f.pps)
                    if cfg != last_cfg:
                        w.write(_config_message(f.sps, f.pps))
                        last_cfg = cfg
                    w.write(_frame_message(f))
                    await self._drain(w)
                except Exception as e:
                    log.warning("%s: recorder connection failed: %s", self.camera, e)
                    w.transport.abort()
                    w = None
                    if self.ending:
                        return
                    continue
                self._pop()
        finally:
            if w is not None:
                await self._close(w)
            self.queue.clear()
            self.queued = 0


# ---------------------------------------------------------------- camera session


@dataclass(frozen=True, slots=True)
class Camera:
    camera: str
    url: str
    username: str
    password: str


class Frame:
    __slots__ = ("ext", "nals", "cfg", "key", "lost", "fu")

    def __init__(self, ext: int) -> None:
        self.ext = ext
        self.nals: list[bytes] = []
        self.cfg: list[bytes] = []
        self.key = False
        self.lost = False
        self.fu: list[bytes] | None = None


class Session:
    def __init__(
        self,
        cam: Camera,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        sink: SinkWriter,
    ) -> None:
        self.cam = cam
        self.reader = reader
        self.writer = writer
        self.sink = sink
        self.cseq = 0
        self.pending: dict[int, asyncio.Future[Message]] = {}
        self.auth: Auth | None = None
        self.session_id: str | None = None
        self.timeout = DEFAULT_SESSION_TIMEOUT
        self.aggregate = cam.url
        self.rtp_ch: int | None = None
        self.rtcp_ch: int | None = None
        self.pt: int | None = None
        self.ssrc: int | None = None
        self.last_seq: int | None = None
        self.cur: Frame | None = None
        self.need_key = False
        self.ts_last: int | None = None
        self.sr_ext: int | None = None
        self.sps: bytes | None = None
        self.pps: bytes | None = None
        self.dims: tuple[int, int] | None = None
        self.passed = False
        self.play_sent = time.monotonic()
        self.last_rtp = time.monotonic()
        self.ended = asyncio.Event()
        self.aux: set[asyncio.Task[None]] = set()

    # ---- lifecycle

    async def run(self) -> None:
        main = [asyncio.create_task(self._read_loop()), asyncio.create_task(self._control())]
        try:
            await self.ended.wait()
        finally:
            self.cur = None
            tasks = main + list(self.aux)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for fut in self.pending.values():
                if not fut.done():
                    fut.cancel()
            self.pending.clear()
            try:
                self.writer.close()
            except Exception:
                pass
            self.sink.finish()

    async def _control(self) -> None:
        try:
            await self._start()
            interval = self.timeout / 3.0 * 0.8
            next_ka = self.play_sent + interval
            while True:
                await asyncio.sleep(0.2)
                now = time.monotonic()
                if now - self.last_rtp > RTP_TIMEOUT:
                    log.warning("%s: no RTP for %.0f s", self.cam.camera, RTP_TIMEOUT)
                    return
                if now >= next_ka:
                    next_ka = now + interval
                    t = asyncio.create_task(self._keepalive())
                    self.aux.add(t)
                    t.add_done_callback(self.aux.discard)
        except Exception as e:
            log.warning("%s: session failed: %r", self.cam.camera, e)
        finally:
            self.ended.set()

    async def _keepalive(self) -> None:
        headers = [("Session", self.session_id)] if self.session_id else []
        try:
            await self.request("GET_PARAMETER", self.aggregate, headers)
        except TimeoutError:
            pass
        except Exception as e:
            log.warning("%s: keepalive failed: %r", self.cam.camera, e)
            self.ended.set()

    async def _start(self) -> None:
        url = self.cam.url
        resp = await self.request("DESCRIBE", url, [("Accept", "application/sdp")])
        base_hdr = resp.get("content-base") or resp.get("content-location")
        base = resolve(url, base_hdr.strip()) if base_hdr else url
        sdp = parse_sdp(resp.body.decode("utf-8", "replace"))
        if sdp is None:
            raise RtspError("no H264/90000 video media in SDP")
        self.pt = sdp.pt
        if sdp.session_control is not None:
            self.aggregate = resolve_control(base, sdp.session_control)
        else:
            self.aggregate = url
        control = resolve_control(base, sdp.control) if sdp.control is not None else self.aggregate
        for ps in sdp.sprop:
            t = ps[0] & 0x1F
            if t == 7:
                self._set_sps(ps)
            elif t == 8:
                self.pps = ps

        resp = await self.request("SETUP", control, [("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")])
        channels = None
        transport = resp.get("transport")
        if transport:
            try:
                channels = parse_interleaved(transport)
            except ValueError:
                raise RtspError(f"bad Transport {transport!r}") from None
        self.rtp_ch, self.rtcp_ch = channels if channels is not None else (0, 1)
        sess = resp.get("session")
        if sess:
            self.session_id, self.timeout = parse_session_header(sess)

        headers = [("Range", "npt=0.000-")]
        if self.session_id:
            headers.insert(0, ("Session", self.session_id))
        self.play_sent = time.monotonic()
        self.last_rtp = self.play_sent
        await self.request("PLAY", self.aggregate, headers)
        log.info("%s: playing", self.cam.camera)

    # ---- requests

    async def request(self, method: str, url: str, extra: list[tuple[str, str]]) -> Message:
        stale_done = False
        loop = asyncio.get_running_loop()
        while True:
            self.cseq += 1
            cseq = self.cseq
            lines = [f"{method} {url} RTSP/1.0", f"CSeq: {cseq}", "User-Agent: nuhk-rtsp-py"]
            for k, v in extra:
                lines.append(f"{k}: {v}")
            used_auth = self.auth is not None
            if self.auth is not None:
                lines.append("Authorization: " + self.auth.header(method, url))
            fut: asyncio.Future[Message] = loop.create_future()
            self.pending[cseq] = fut
            self.writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
            try:
                resp = await asyncio.wait_for(fut, REQUEST_TIMEOUT)
            finally:
                self.pending.pop(cseq, None)
            if resp.status == 401:
                chals = parse_challenges(resp.get_all("www-authenticate"))
                if not used_auth:
                    auth = Auth.from_challenges(chals, self.cam.username, self.cam.password)
                    if auth is None:
                        raise RtspError(f"{method}: 401 with no usable challenge")
                    self.auth = auth
                    continue
                stale = any(
                    s.lower() == "digest" and p.get("stale", "").strip().lower() == "true" for s, p in chals
                )
                if stale and not stale_done:
                    auth = Auth.from_challenges(chals, self.cam.username, self.cam.password)
                    if auth is None:
                        raise RtspError(f"{method}: bad stale challenge")
                    self.auth = auth
                    stale_done = True
                    continue
                raise RtspError(f"{method}: 401 Unauthorized")
            if not 200 <= resp.status < 300:
                raise RtspError(f"{method}: {resp.start}")
            return resp

    # ---- reading

    async def _read_loop(self) -> None:
        r = self.reader
        try:
            while True:
                b = await r.readexactly(1)
                if b == b"$":
                    hdr = await r.readexactly(3)
                    n = (hdr[1] << 8) | hdr[2]
                    data = await r.readexactly(n)
                    self._on_interleaved(hdr[0], data)
                elif b == b"\r" or b == b"\n":
                    continue
                else:
                    await self._read_message(b)
        except asyncio.IncompleteReadError:
            log.warning("%s: camera closed the connection", self.cam.camera)
        except Exception as e:
            log.warning("%s: unreadable input: %r", self.cam.camera, e)
        finally:
            self.ended.set()

    async def _read_line(self) -> str:
        raw = await self.reader.readline()
        if not raw.endswith(b"\n"):
            raise asyncio.IncompleteReadError(raw, None)
        return raw.decode("utf-8", "replace").rstrip("\r\n")

    async def _read_message(self, first: bytes) -> None:
        start = (first + await self.reader.readline())
        if not start.endswith(b"\n"):
            raise asyncio.IncompleteReadError(start, None)
        start_line = start.decode("utf-8", "replace").strip()
        headers: list[tuple[str, str]] = []
        while True:
            line = await self._read_line()
            if line == "":
                break
            if len(headers) >= MAX_HEADER_LINES:
                raise RtspError("too many header lines")
            if line[0] in " \t" and headers:
                name, value = headers[-1]
                headers[-1] = (name, value + " " + line.strip())
                continue
            name, sep, value = line.partition(":")
            if not sep:
                raise RtspError(f"bad header line {line!r}")
            headers.append((name.strip().lower(), value.strip()))
        body = b""
        for k, v in headers:
            if k == "content-length":
                n = int(v)
                if n < 0 or n > MAX_BODY:
                    raise RtspError("bad Content-Length")
                if n:
                    body = await self.reader.readexactly(n)
                break
        msg = Message(start_line, headers, body)
        cseq_hdr = msg.get("cseq")
        if start_line.startswith("RTSP/"):
            if cseq_hdr is None:
                return
            fut = self.pending.get(int(cseq_hdr.strip()))
            if fut is not None and not fut.done():
                fut.set_result(msg)
            return
        parts = start_line.split()
        if len(parts) != 3 or not parts[2].startswith("RTSP/"):
            raise RtspError(f"bad request line {start_line!r}")
        reply = "RTSP/1.0 501 Not Implemented\r\n"
        if cseq_hdr is not None:
            reply += f"CSeq: {cseq_hdr.strip()}\r\n"
        reply += "\r\n"
        self.writer.write(reply.encode("utf-8"))

    def _on_interleaved(self, channel: int, data: bytes) -> None:
        if self.rtp_ch is not None and channel == self.rtp_ch:
            self._on_rtp(data)
        elif self.rtcp_ch is not None and channel == self.rtcp_ch:
            self._on_rtcp(data)

    def _unwrap(self, ts: int) -> int:
        if self.ts_last is None:
            self.ts_last = ts
        else:
            d = (ts - self.ts_last) & 0xFFFFFFFF
            if d >= 0x80000000:
                d -= 0x100000000
            self.ts_last += d
        return self.ts_last

    def _on_rtcp(self, data: bytes) -> None:
        off = 0
        n = len(data)
        while off + 4 <= n:
            if data[off] >> 6 != 2:
                return
            pt = data[off + 1]
            length = (((data[off + 2] << 8) | data[off + 3]) + 1) * 4
            if off + length > n:
                return
            if pt == 200 and length >= 28 and self.sr_ext is None:
                ssrc, ntp_sec, ntp_frac, rtp_ts = struct.unpack_from("!IIII", data, off + 4)
                if self.ssrc is None or ssrc == self.ssrc:
                    self.sr_ext = self._unwrap(rtp_ts)
                    self.sink.epoch = (ntp_sec - NTP_UNIX_OFFSET) * 1000 + ((ntp_frac * 1000) >> 32)
            off += length

    def _on_rtp(self, data: bytes) -> None:
        n = len(data)
        if n < 12:
            raise RtspError("short RTP packet")
        b0 = data[0]
        if b0 >> 6 != 2:
            raise RtspError("RTP version is not 2")
        off = 12 + 4 * (b0 & 0x0F)
        if b0 & 0x10:
            if off + 4 > n:
                raise RtspError("bad RTP extension")
            ext_words = (data[off + 2] << 8) | data[off + 3]
            off += 4 + 4 * ext_words
        end = n
        if b0 & 0x20:
            pad = data[n - 1]
            end -= pad
        if off > end:
            raise RtspError("bad RTP packet length")
        self.last_rtp = time.monotonic()
        b1 = data[1]
        if (b1 & 0x7F) != self.pt:
            return
        seq, ts, ssrc = struct.unpack_from("!HII", data, 2)
        if self.ssrc is None:
            self.ssrc = ssrc
        elif ssrc != self.ssrc:
            return
        self._depacketize(seq, self._unwrap(ts), bool(b1 & 0x80), data[off:end])

    # ---- H.264 depacketization

    def _depacketize(self, seq: int, ext: int, marker: bool, payload: bytes) -> None:
        gap = False
        if self.last_seq is not None:
            d = (seq - self.last_seq) & 0xFFFF
            if d == 0:
                return  # duplicate
            gap = d != 1
        self.last_seq = seq
        cur = self.cur
        if gap:
            # The frame in progress (not complete) and the frame of this packet are lost.
            self.need_key = True
            if cur is not None and cur.ext == ext:
                cur.lost = True
            else:
                cur = Frame(ext)
                cur.lost = True
                self.cur = cur
        else:
            if cur is not None and cur.ext != ext:
                self._complete()
                cur = None
            if cur is None:
                cur = Frame(ext)
                self.cur = cur
        if not cur.lost:
            self._add_payload(cur, payload)
        if marker:
            self._complete()

    def _add_payload(self, cur: Frame, payload: bytes) -> None:
        if not payload:
            cur.lost = True
            return
        h = payload[0]
        t = h & 0x1F
        if 1 <= t <= 23:
            if cur.fu is not None:
                cur.lost = True
                return
            self._add_nal(cur, payload)
        elif t == 24:
            if cur.fu is not None:
                cur.lost = True
                return
            nals: list[bytes] = []
            i = 1
            n = len(payload)
            while i < n:
                if i + 2 > n:
                    cur.lost = True
                    return
                size = (payload[i] << 8) | payload[i + 1]
                i += 2
                if size == 0 or i + size > n:
                    cur.lost = True
                    return
                nal = payload[i : i + size]
                i += size
                if not 1 <= (nal[0] & 0x1F) <= 23:
                    cur.lost = True
                    return
                nals.append(nal)
            if not nals:
                cur.lost = True
                return
            for nal in nals:
                self._add_nal(cur, nal)
        elif t == 28:
            if len(payload) < 2:
                cur.lost = True
                return
            fh = payload[1]
            if fh & 0x80:
                nt = fh & 0x1F
                if cur.fu is not None or not 1 <= nt <= 23:
                    cur.lost = True
                    return
                cur.fu = [bytes(((h & 0xE0) | nt,)), payload[2:]]
            else:
                if cur.fu is None:
                    cur.lost = True
                    return
                cur.fu.append(payload[2:])
            if fh & 0x40:
                nal = b"".join(cur.fu)
                cur.fu = None
                self._add_nal(cur, nal)
        else:
            cur.lost = True

    @staticmethod
    def _add_nal(cur: Frame, nal: bytes) -> None:
        t = nal[0] & 0x1F
        if t == 7 or t == 8:
            cur.cfg.append(nal)
        else:
            cur.nals.append(nal)
            if t == 5:
                cur.key = True

    def _set_sps(self, sps: bytes) -> None:
        if sps != self.sps:
            self.sps = sps
            self.dims = sps_dimensions(sps)

    def _complete(self) -> None:
        f = self.cur
        self.cur = None
        if f is None:
            return
        if f.lost or f.fu is not None:
            self.need_key = True
            return
        for nal in f.cfg:
            if nal[0] & 0x1F == 7:
                self._set_sps(nal)
            else:
                self.pps = nal
        if not f.nals:
            return  # configuration only: not a frame
        if self.need_key:
            if not f.key:
                return
            self.need_key = False
        if self.sr_ext is None:
            return
        pts = f.ext - self.sr_ext
        if pts < 0:
            return
        if self.sps is None or self.pps is None or self.dims is None:
            self.sink.drop_until_key()
            return
        size = 14 + sum(4 + len(n) for n in f.nals)
        out = OutFrame(f.key, pts, f.nals, self.sps, self.pps, self.dims[0], self.dims[1], size)
        if self.sink.push(out):
            self.passed = True


# ---------------------------------------------------------------- main


async def camera_loop(cam: Camera, sink_addr: tuple[str, int]) -> None:
    delay = 1.0
    while True:
        passed = False
        try:
            host, port = url_host_port(cam.url)
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT)
            sink = SinkWriter(cam.camera, sink_addr)
            session = Session(cam, reader, writer, sink)
            try:
                await session.run()
            finally:
                passed = session.passed
        except Exception as e:
            log.warning("%s: %r", cam.camera, e)
        if passed:
            delay = 1.0
        log.info("%s: reconnecting in %.0f s", cam.camera, delay)
        await asyncio.sleep(delay)
        delay = min(delay * 2.0, 30.0)


def load_cameras(path: str) -> list[Camera]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    cams: list[Camera] = []
    for item in raw:
        cams.append(
            Camera(
                camera=str(item["camera"]),
                url=str(item["url"]),
                username=str(item.get("username") or ""),
                password=str(item.get("password") or ""),
            )
        )
    return cams


async def main() -> None:
    cams = load_cameras(os.environ["CAMERAS"])
    sink_addr = split_host_port(os.environ["SINK"], 0)
    tasks = [asyncio.create_task(camera_loop(c, sink_addr)) for c in cams]
    if not tasks:
        await asyncio.Event().wait()
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

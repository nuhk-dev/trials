#!/usr/bin/env python3
"""RTSP camera -> recorder H.264 frame relay.

Pulls H.264 video from IP cameras over RTSP (RTP/RTCP interleaved on one
TCP connection each), assembles access units, and passes complete, unbroken
frames to a recorder over TCP.  See NOTES.md for the correctness notes.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

import rfc3986

log = logging.getLogger("rtsp")

MAX_PENDING_BYTES: int = 8 * 1024 * 1024
RTP_IDLE_LIMIT_S: float = 5.0
BACKOFF_MAX_S: float = 30.0
NTP_UNIX_DELTA_S: int = 2208988800
MD5_PROFILES: frozenset[int] = frozenset(
    {100, 110, 122, 144, 244, 44, 83, 86, 118, 128, 138, 139, 135, 134, 135}
)


class SessionOver(Exception):
    """The camera session must end (and later be reconnected)."""


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Camera:
    name: str
    url: str
    host: str
    port: int
    username: str
    password: str


def load_cameras(path: Optional[str]) -> list[Camera]:
    """Read and validate the cameras JSON file named by $CAMERAS."""
    if not path:
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        log.exception("cannot read cameras file %s", path)
        return []
    out: list[Camera] = []
    seen: set[str] = set()
    for entry in raw if isinstance(raw, list) else []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("camera", ""))
        url = str(entry.get("url", ""))
        if not re.fullmatch(r"[a-z0-9-]{1,40}", name) or name in seen:
            log.warning("skipping camera entry %r", entry)
            continue
        m = re.fullmatch(r"rtsp://([^:/]+)(?::(\d{1,5}))?(/.*)?", url)
        if not m:
            log.warning("skipping camera %s: bad url %r", name, url)
            continue
        seen.add(name)
        out.append(
            Camera(
                name=name,
                url=url,
                host=m.group(1),
                port=int(m.group(2) or 554),
                username=str(entry.get("username") or ""),
                password=str(entry.get("password") or ""),
            )
        )
    return out


def parse_host_port(spec: str) -> tuple[str, int]:
    host, _, port = spec.rpartition(":")
    return host or "127.0.0.1", int(port or "0")


# --------------------------------------------------------------------------
# Bit reading and SPS parsing (H.264 spec section 7.4.3)
# --------------------------------------------------------------------------


def strip_emulation_prevention(data: bytes) -> bytes:
    out = bytearray(data)
    i = 2
    while i + 1 < len(out):
        if out[i] == 3 and out[i - 2] == 0 and out[i - 1] == 0:
            del out[i]
            i += 1
        else:
            i += 1
    return bytes(out)


class BitReader:
    """Bit-level reader over an RBSP byte string (unsignedExp-Golomb)."""

    def __init__(self, data: bytes) -> None:
        self._bits: int = int.from_bytes(data, "big")
        self._total: int = len(data) * 8
        self._pos: int = 0

    def u(self, n: int) -> int:
        if self._pos + n > self._total:
            raise ValueError("bitstream exhausted")
        val = (self._bits >> (self._total - self._pos - n)) & ((1 << n) - 1)
        self._pos += n
        return val

    def ue(self) -> int:
        zeros = 0
        while self._pos < self._total and self.u(1) == 0:
            zeros += 1
            if zeros > 32:
                raise ValueError("bad ue(v)")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.u(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k % 2 == 1 else -(k // 2)


def _skip_scaling_list(br: BitReader, size: int) -> None:
    last, nxt = 8, 8
    for j in range(size):
        if nxt != 0:
            nxt = (last + br.se() + 256) & 0xFF
            if nxt == 0 and j == 0:
                nxt = last
        if nxt != 0:
            last = nxt


def sps_size(nal: bytes) -> Optional[tuple[int, int]]:
    """(width, height) in pixels after cropping, from an SPS NAL unit."""
    if len(nal) < 4 or (nal[0] & 0x1F) != 7:
        return None
    try:
        br = BitReader(strip_emulation_prevention(nal[1:]))
        profile = br.u(8)
        br.u(8)  # constraint_set flags + reserved
        br.u(8)  # level_idc
        br.ue()  # seq_parameter_set_id
        chroma = 1
        if profile in MD5_PROFILES:
            chroma = br.ue()
            if chroma == 3:
                br.u(1)  # separate_colour_plane_flag
            br.ue()  # bit_depth_luma_minus8
            br.ue()  # bit_depth_chroma_minus8
            br.u(1)  # qpprime_y_zero_transform_bypass_flag
            if br.u(1):  # seq_scaling_matrix_present_flag
                for i in range(12 if chroma == 3 else 8):
                    if br.u(1):
                        _skip_scaling_list(br, 16 if i < 6 else 64)
        br.ue()  # log2_max_frame_num_minus4
        poc_type = br.ue()
        if poc_type == 0:
            br.ue()  # log2_max_pic_order_cnt_lsb_minus4
        elif poc_type == 1:
            br.u(1)
            br.se()
            br.se()
            for _ in range(br.ue()):
                br.se()
        br.ue()  # num_ref_frames
        br.u(1)  # gaps_in_frame_num_value_allowed_flag
        width_in_mbs = (br.ue() + 1) * 16
        height_in_map_units = (br.ue() + 1) * 16
        mbs_only = br.u(1)
        if not mbs_only:
            br.u(1)  # mb_adaptive_frame_field_flag
        br.u(1)  # direct_8x8_inference_flag
        crop = br.u(1)
        crop_l = crop_r = crop_t = crop_b = 0
        if crop:
            crop_l, crop_r, crop_t, crop_b = br.ue(), br.ue(), br.ue(), br.ue()
        if chroma == 0:
            crop_unit_x, crop_unit_y = 1, 2 - mbs_only
        elif chroma == 1:
            crop_unit_x, crop_unit_y = 2, 2 * (2 - mbs_only)
        elif chroma == 2:
            crop_unit_x, crop_unit_y = 2, 2 - mbs_only
        else:
            crop_unit_x, crop_unit_y = 1, 2 - mbs_only
        width = width_in_mbs - crop_unit_x * (crop_l + crop_r)
        height = (2 - mbs_only) * height_in_map_units - crop_unit_y * (crop_t + crop_b)
        if width <= 0 or height <= 0:
            return None
        return width, height
    except (ValueError, IndexError, KeyError):
        return None


# --------------------------------------------------------------------------
# RTP / RTCP (RFC 3550)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RtpPacket:
    marker: bool
    payload_type: int
    seq: int
    timestamp: int
    ssrc: int
    payload: bytes


def parse_rtp(data: bytes) -> Optional[RtpPacket]:
    if len(data) < 12:
        return None
    b0, b1 = data[0], data[1]
    if b0 >> 6 != 2:
        return None
    cc = b0 & 0x0F
    has_ext = (b0 >> 4) & 1
    has_pad = (b0 >> 5) & 1
    off = 12 + 4 * cc
    if len(data) < off:
        return None
    if has_ext:
        if len(data) < off + 4:
            return None
        off += 4 + 4 * int.from_bytes(data[off + 2 : off + 4], "big")
        if len(data) < off:
            return None
    payload = data[off:]
    if has_pad:
        if not payload:
            return None
        pad_len = payload[-1]
        if pad_len == 0 or pad_len > len(payload):
            return None
        payload = payload[:-pad_len]
    return RtpPacket(
        marker=bool(b1 & 0x80),
        payload_type=b1 & 0x7F,
        seq=int.from_bytes(data[2:4], "big"),
        timestamp=int.from_bytes(data[4:8], "big"),
        ssrc=int.from_bytes(data[8:12], "big"),
        payload=payload,
    )


@dataclass(frozen=True)
class SenderReport:
    ntp_ms: int
    rtp_timestamp: int


def ntp_to_unix_ms(ntp64: int) -> int:
    """NTP 64-bit timestamp -> Unix milliseconds, rounded down."""
    return ((ntp64 - (NTP_UNIX_DELTA_S << 32)) * 1000) >> 32


def parse_rtcp(data: bytes) -> list[SenderReport]:
    srs: list[SenderReport] = []
    off = 0
    while off + 8 <= len(data):
        if data[off] >> 6 != 2:
            break
        ptype = data[off + 1]
        total = (int.from_bytes(data[off + 2 : off + 4], "big") + 1) * 4
        if total < 8 or off + total > len(data):
            break
        if ptype == 200 and total >= 20:  # SR: 4 header + 4 ssrc + 8 ntp + 4 rtp ts
            ntp64 = int.from_bytes(data[off + 8 : off + 16], "big")
            rtp_ts = int.from_bytes(data[off + 16 : off + 20], "big")
            srs.append(SenderReport(ntp_to_unix_ms(ntp64), rtp_ts))
        off += total
    return srs


# --------------------------------------------------------------------------
# SDP (the slice we need: first video H264/90000 media, controls, sprop)
# --------------------------------------------------------------------------


@dataclass
class SdpInfo:
    payload_type: int
    control: Optional[str]
    aggregate: Optional[str]
    sps: Optional[bytes]
    pps: Optional[bytes]


def _b64pad(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4))


def parse_sdp(text: str) -> Optional[SdpInfo]:
    lines = [ln.strip() for ln in text.replace("\r\n", "\n").split("\n")]
    aggregate: Optional[str] = None
    selected: Optional[SdpInfo] = None
    i = 0
    while i < len(lines) and not lines[i].startswith("m="):
        line = lines[i]
        if line == "a=control" or line.startswith("a=control:"):
            aggregate = line[len("a=control") :].lstrip(":").strip()
        i += 1
    while i < len(lines):
        if not lines[i].startswith("m="):
            i += 1
            continue
        parts = lines[i][len("m=") :].split()
        media_type = parts[0] if parts else ""
        attrs: list[str] = []
        i += 1
        while i < len(lines) and not lines[i].startswith("m="):
            if lines[i].startswith("a="):
                attrs.append(lines[i][2:])
            i += 1
        if media_type != "video" or selected is not None:
            continue
        pt: Optional[int] = None
        for attr in attrs:
            m = re.match(r"rtpmap:(\d+)\s+([A-Za-z0-9.-]+)/(\d+)(/1)?$", attr)
            if m and m.group(2).upper() == "H264" and m.group(3) == "90000":
                pt = int(m.group(1))
                break
        if pt is None:
            continue
        control: Optional[str] = None
        sps: Optional[bytes] = None
        pps: Optional[bytes] = None
        for attr in attrs:
            if attr == "control" or attr.startswith("control:"):
                control = attr[len("control") :].lstrip(":").strip()
            fm = re.match(rf"fmtp:{pt}\s+(.*)$", attr)
            if fm:
                for param in fm.group(1).split(";"):
                    name, _, value = param.strip().partition("=")
                    if name == "sprop-parameter-sets" and value:
                        sets = value.split(",")
                        try:
                            if sets and sets[0]:
                                sps = _b64pad(sets[0])
                            if len(sets) > 1 and sets[1]:
                                pps = _b64pad(sets[1])
                        except (binascii.Error, ValueError):
                            sps = pps = None
        selected = SdpInfo(
            payload_type=pt, control=control, aggregate=aggregate, sps=sps, pps=pps
        )
    return selected


def _unsplit(scheme: str, authority: str, path: str, query: Optional[str]) -> str:
    url = (scheme + ":") if scheme else ""
    if authority:
        url += "//" + str(authority)
    url += path
    if query:
        url += "?" + query
    return url


def _merge_paths(base: rfc3986.URIReference, relative: str) -> str:
    """RFC 3986 5.2.3 merge."""
    if base.authority and not base.path:
        return "/" + relative
    if base.path.endswith("/"):
        return base.path + relative
    idx = base.path.rfind("/")
    return base.path[: idx + 1] + relative if idx >= 0 else relative


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 5.2.4."""
    out: list[str] = []
    while path:
        if path.startswith("../"):
            path = path[3:]
        elif path.startswith("./"):
            path = path[2:]
        elif path.startswith("/./"):
            path = "/" + path[3:]
        elif path == "/.":
            path = "/"
        elif path.startswith("/../"):
            path = "/" + path[4:]
            out.pop() if out else None
        elif path == "/..":
            path = "/"
            out.pop() if out else None
        elif path in (".", ".."):
            path = ""
        else:
            seg_end = path.find("/", 1)
            if seg_end == -1:
                seg_end = len(path)
            out.append(path[:seg_end])
            path = path[seg_end:]
    return "".join(out)


def resolve_control(control: str, base: str, fallback: str) -> str:
    """Resolve an SDP a=control against the base per RFC 3986 (5.2.2)."""
    if control == "*":
        return base
    try:
        ref = rfc3986.uri_reference(control)
        if ref.scheme:
            return _unsplit(
                ref.scheme, str(ref.authority), _remove_dot_segments(ref.path), ref.query
            )
        b = rfc3986.uri_reference(base)
        if ref.authority:
            return _unsplit(
                b.scheme, str(ref.authority), _remove_dot_segments(ref.path), ref.query
            )
        if not ref.path:
            path = b.path
            query = ref.query if ref.query is not None else b.query
        else:
            path = _remove_dot_segments(_merge_paths(b, ref.path))
            query = ref.query
        return _unsplit(b.scheme, str(b.authority), path, query)
    except (rfc3986.exceptions.RFC3986Exception, ValueError):
        return fallback


# --------------------------------------------------------------------------
# RTSP authentication (RFC 2617)
# --------------------------------------------------------------------------


@dataclass
class Challenge:
    scheme: str  # "basic" | "digest"
    realm: str = ""
    nonce: str = ""
    opaque: Optional[str] = None
    qop: Optional[str] = None
    stale: bool = False


_WWW_TOKEN = re.compile(
    r"""(?ix)
    (?:\b(?P<scheme>basic|digest)(?!\s*=))         # bare scheme token
    | (?P<key>[a-z][a-z0-9_-]*)\s*=\s*(?:"(?P<vq>[^"]*)"|(?P<vb>[^,]+))
    """
)


def parse_www_authenticate(value: str) -> list[Challenge]:
    challenges: list[Challenge] = []
    current: Optional[Challenge] = None
    for m in _WWW_TOKEN.finditer(value):
        if m.group("scheme"):
            current = Challenge(scheme=m.group("scheme").lower())
            challenges.append(current)
        elif current is not None:
            key = m.group("key").lower()
            val = m.group("vq") if m.group("vq") is not None else m.group("vb")
            val = val.strip() if val else ""
            if key == "realm":
                current.realm = val
            elif key == "nonce":
                current.nonce = val
            elif key == "opaque":
                current.opaque = val
            elif key == "qop":
                if "auth" in [q.strip().lower() for q in val.split(",")]:
                    current.qop = "auth"
            elif key == "stale":
                current.stale = val.lower() == "true"
    return challenges


class AuthState:
    """Sends Basic or Digest credentials on every request of a connection."""

    def __init__(self, username: str, password: str, challenge: Challenge) -> None:
        self.username = username
        self.password = password
        self.challenge = challenge
        self._nc = 0

    def header(self, method: str, uri: str) -> str:
        if self.challenge.scheme == "basic":
            raw = f"{self.username}:{self.password}".encode("utf-8")
            return "Basic " + base64.b64encode(raw).decode("ascii")
        self._nc += 1

        def md5(s: str) -> str:
            return hashlib.md5(s.encode("utf-8")).hexdigest()

        ha1 = md5(f"{self.username}:{self.challenge.realm}:{self.password}")
        ha2 = md5(f"{method}:{uri}")
        parts = [
            f'username="{self.username}"',
            f'realm="{self.challenge.realm}"',
            f'nonce="{self.challenge.nonce}"',
            f'uri="{uri}"',
        ]
        if self.challenge.qop == "auth":
            cnonce = os.urandom(8).hex()
            response = md5(
                f"{ha1}:{self.challenge.nonce}:{self._nc:08x}:{cnonce}:auth:{ha2}"
            )
            parts += ["qop=auth", f"nc={self._nc:08x}", f'cnonce="{cnonce}"']
        else:
            response = md5(f"{ha1}:{self.challenge.nonce}:{ha2}")
        parts.append(f"response={response}")
        parts.append("algorithm=MD5")
        if self.challenge.opaque:
            parts.append(f'opaque="{self.challenge.opaque}"')
        return "Digest " + ", ".join(parts)


# --------------------------------------------------------------------------
# RTSP connection: framing, CSeq matching, interleaved events
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RtspResponse:
    code: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class Interleaved:
    channel: int
    data: bytes


@dataclass(frozen=True)
class Closed:
    reason: str


class RtspConn:
    """One RTSP 1.0 TCP connection, RTP/RTCP interleaved on it."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self.cseq: int = 0
        self.auth: Optional[AuthState] = None
        self.username: str = ""
        self.password: str = ""
        self.events: asyncio.Queue[Interleaved | Closed] = asyncio.Queue()
        self._pending: dict[int, asyncio.Future[RtspResponse]] = {}
        self._task: asyncio.Task[None] = asyncio.create_task(self._read_loop())
        self._failed = False

    def fail(self, reason: str) -> None:
        if not self._failed:
            self._failed = True
            self.events.put_nowait(Closed(reason))

    async def _read_loop(self) -> None:
        # Bulk framing: read big chunks, then slice complete units out of one
        # buffer with an offset (no per-byte reads: that starves the loop and
        # the other cameras at a few Mbit/s per camera).
        reason = "closed"
        buf = bytearray()
        pos = 0
        try:
            while True:
                chunk = await self._reader.read(65536)
                if not chunk:
                    break
                buf += chunk
                while True:
                    if pos >= len(buf):
                        break
                    if buf[pos] == 0x24:  # '$' interleaved RTP/RTCP frame
                        avail = len(buf) - pos
                        if avail < 4:
                            break
                        length = int.from_bytes(buf[pos + 2 : pos + 4], "big")
                        if avail < 4 + length:
                            break
                        self.events.put_nowait(
                            Interleaved(buf[pos + 1], bytes(buf[pos + 4 : pos + 4 + length]))
                        )
                        pos += 4 + length
                        continue
                    sep = buf.find(b"\r\n\r\n", pos)
                    if sep == -1:
                        if len(buf) - pos > (1 << 20):
                            raise ValueError("unreadable stream: header too large")
                        break
                    head_lines = bytes(buf[pos:sep]).split(b"\r\n")
                    first_line = head_lines[0].decode("latin-1")
                    headers: dict[str, str] = {}
                    for line in head_lines[1:]:
                        name, _, value = line.decode("latin-1").partition(":")
                        headers[name.strip().lower()] = value.strip()
                    cl = headers.get("content-length", "")
                    body_len = int(cl) if cl.isdigit() else 0
                    end = sep + 4 + body_len
                    if len(buf) < end:
                        break
                    body = bytes(buf[sep + 4 : end])
                    pos = end
                    if first_line.startswith("RTSP/1.0 "):
                        fields = first_line.split(" ", 2)
                        code = int(fields[1])
                        fut = self._pending.pop(int(headers.get("cseq", "0")), None)
                        if fut is not None and not fut.done():
                            fut.set_result(RtspResponse(code, headers, body))
                    elif first_line.endswith(" RTSP/1.0"):
                        cseq = headers.get("cseq", "0")
                        self._writer.write(
                            f"RTSP/1.0 501 Not Implemented\r\nCSeq: {cseq}\r\n\r\n".encode(
                                "latin-1"
                            )
                        )
                    else:
                        raise ValueError("unreadable stream: bad request line")
                if pos:
                    del buf[:pos]
                    pos = 0
                await self._writer.drain()
        except (
            asyncio.IncompleteReadError,
            ConnectionResetError,
            BrokenPipeError,
            OSError,
            ValueError,
        ):
            reason = "unreadable stream"
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(ConnectionError(reason))
        self._pending.clear()
        self.events.put_nowait(Closed(reason))

    async def _send_request(
        self, method: str, uri: str, headers: dict[str, str], body: bytes
    ) -> RtspResponse:
        self.cseq += 1
        cseq = self.cseq
        hdrs = dict(headers)
        hdrs["CSeq"] = str(cseq)
        hdrs.setdefault("User-Agent", "rtsp-py")
        if body:
            hdrs["Content-Length"] = str(len(body))
        if self.auth is not None:
            hdrs["Authorization"] = self.auth.header(method, uri)
        text = (
            f"{method} {uri} RTSP/1.0\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
            + "\r\n"
        )
        self._writer.write(text.encode("latin-1") + body)
        await self._writer.drain()
        fut: asyncio.Future[RtspResponse] = asyncio.get_running_loop().create_future()
        self._pending[cseq] = fut
        return await fut

    async def request(
        self, method: str, uri: str, headers: Optional[dict[str, str]] = None
    ) -> RtspResponse:
        """Send a request, matching the response by CSeq; answer 401 once."""
        resp = await self._send_request(method, uri, headers or {}, b"")
        if resp.code == 401:
            if not self.username:
                raise SessionOver(f"{method}: 401 and no credentials")
            challenges = parse_www_authenticate(resp.headers.get("www-authenticate", ""))
            digest = next((c for c in challenges if c.scheme == "digest"), None)
            basic = next((c for c in challenges if c.scheme == "basic"), None)
            chosen = digest if digest is not None else basic
            if chosen is None:
                raise SessionOver(f"{method}: 401 without a usable challenge")
            self.auth = AuthState(self.username, self.password, chosen)
            # answers the challenge; also the "stale=true -> resend once" path
            resp = await self._send_request(method, uri, headers or {}, b"")
        return resp

    def close(self) -> None:
        self._task.cancel()
        try:
            self._writer.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Recorder sink
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class FrameMsg:
    pts: int
    key: bool
    nals: tuple[bytes, ...]
    sps: bytes
    pps: bytes
    width: int
    height: int
    epoch: int

    def wire(self) -> bytes:
        body = bytearray([1 if self.key else 0])
        body += self.pts.to_bytes(8, "big")
        for nal in self.nals:
            body += len(nal).to_bytes(4, "big")
            body += nal
        return bytes(body)


class Sink:
    """One recorder TCP connection per camera session: H, C, F messages."""

    def __init__(self, host: str, port: int, camera: str) -> None:
        self._host = host
        self._port = port
        self._camera = camera
        self._q: deque[FrameMsg] = deque()
        self._qbytes: int = 0
        self._wake = asyncio.Event()
        self._eos = False
        self._reopen = False
        self._task: asyncio.Task[None] = asyncio.create_task(self._run())

    def enqueue(self, msg: FrameMsg) -> None:
        self._q.append(msg)
        self._qbytes += len(msg.wire()) + 5
        self._wake.set()

    def pending_bytes(self) -> int:
        return self._qbytes

    def purge_frames(self) -> None:
        self._q.clear()
        self._qbytes = 0

    def request_reopen(self) -> None:
        self._reopen = True
        self._wake.set()

    async def close(self, timeout: float) -> None:
        self._eos = True
        self._wake.set()
        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            self._task.cancel()

    async def _connect(self) -> Optional[asyncio.StreamWriter]:
        while True:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(self._host, self._port),
                    1.0 if self._eos else 5.0,
                )
                return writer
            except (OSError, asyncio.TimeoutError):
                if self._eos:
                    return None
            await asyncio.sleep(1.0)

    @staticmethod
    async def _send(writer: asyncio.StreamWriter, typ: bytes, body: bytes) -> None:
        writer.write(typ + len(body).to_bytes(4, "big") + body)
        await writer.drain()

    async def _run(self) -> None:
        writer: Optional[asyncio.StreamWriter] = None
        dims: Optional[tuple[int, int]] = None
        sent_cfg: Optional[tuple[bytes, bytes]] = None
        need_key = True
        try:
            while True:
                while not self._q:
                    if self._eos:
                        return
                    self._wake.clear()
                    await self._wake.wait()
                msg = self._q.popleft()
                self._qbytes -= len(msg.wire()) + 5
                if self._reopen:
                    self._reopen = False
                    if writer is not None:
                        writer.close()
                        writer = None
                while True:
                    if writer is None:
                        writer = await self._connect()
                        if writer is None:
                            return  # recorder gone at session end: give up
                        dims = None
                        sent_cfg = None
                        need_key = True
                    try:
                        if dims is None:  # new connection: H first
                            dims = (msg.width, msg.height)
                            head = json.dumps(
                                {
                                    "camera": self._camera,
                                    "epoch": msg.epoch,
                                    "width": msg.width,
                                    "height": msg.height,
                                },
                                separators=(",", ":"),
                            ).encode("utf-8")
                            await self._send(writer, b"H", head)
                        if need_key:
                            # a new connection starts at a keyframe: drop what is before it
                            if not msg.key:
                                break
                            need_key = False
                        cfg = (msg.sps, msg.pps)
                        if cfg != sent_cfg:
                            cbody = (
                                len(msg.sps).to_bytes(2, "big")
                                + msg.sps
                                + len(msg.pps).to_bytes(2, "big")
                                + msg.pps
                            )
                            await self._send(writer, b"C", cbody)
                            sent_cfg = cfg
                        await self._send(writer, b"F", msg.wire())
                        break
                    except (OSError, ConnectionError):
                        writer.close()
                        writer = None
                        if self._eos:
                            return
                        await asyncio.sleep(1.0)
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, ConnectionError):
                    pass


# --------------------------------------------------------------------------
# Camera session: RTP assembly, loss rules, delivery
# --------------------------------------------------------------------------


@dataclass
class _Frame:
    timestamp: int
    nals: list[bytes] = field(default_factory=list)
    complete: bool = False
    lost: bool = False
    fu: Optional[bytearray] = None


class CameraSession:
    def __init__(self, camera: Camera, sink_addr: tuple[str, int]) -> None:
        self.cam = camera
        self.sink_addr = sink_addr
        self.delivered: int = 0
        self.pt: int = -1
        self.rtp_channel: int = 0
        self.rtcp_channel: int = 1
        self.aggregate: str = ""
        self.session_id: str = ""
        self.ssrc: Optional[int] = None
        self.expected_seq: Optional[int] = None
        self.cur: Optional[_Frame] = None
        self.recovering: bool = False
        self.sps: Optional[bytes] = None
        self.pps: Optional[bytes] = None
        self.dims: Optional[tuple[int, int]] = None
        self.baseline: Optional[SenderReport] = None
        self.last_rtp: float = 0.0
        self.sink: Optional[Sink] = None
        self.sink_dims: Optional[tuple[int, int]] = None
        self.connected: bool = False  # TCP connect to the camera succeeded

    # -- RTP payload -> NAL units (RFC 6184) ---------------------------------

    def _add_payload(self, fr: _Frame, payload: bytes) -> None:
        if not payload:
            fr.lost = True
            return
        nal_type = payload[0] & 0x1F
        if 1 <= nal_type <= 23:
            fr.nals.append(payload)
        elif nal_type == 24:  # STAP-A: 1-byte indicator, 2-byte size, NAL units
            off = 1
            while off + 2 <= len(payload):
                size = int.from_bytes(payload[off : off + 2], "big")
                if size == 0 or off + 2 + size > len(payload):
                    fr.lost = True
                    return
                fr.nals.append(payload[off + 2 : off + 2 + size])
                off += 2 + size
        elif nal_type == 28:  # FU-A: fragmented NAL unit
            if len(payload) < 2:
                fr.lost = True
                return
            fu_header = payload[1]
            start = bool(fu_header & 0x80)
            end = bool(fu_header & 0x40)
            frag_type = fu_header & 0x1F
            if start:
                fr.fu = bytearray([payload[0] & 0xE0 | frag_type])
                fr.fu += payload[2:]
            elif fr.fu is not None:
                fr.fu += payload[2:]
            if end and fr.fu is not None:
                fr.nals.append(bytes(fr.fu))
                fr.fu = None
        else:
            fr.lost = True  # any other type loses the frame it is in

    # -- frame assembly ------------------------------------------------------

    def handle_rtp(self, data: bytes) -> None:
        self.last_rtp = time.monotonic()
        pkt = parse_rtp(data)
        if pkt is None:
            raise SessionOver("malformed RTP packet")
        if pkt.payload_type != self.pt:
            return
        if self.ssrc is None:
            self.ssrc = pkt.ssrc
        elif pkt.ssrc != self.ssrc:
            return
        gap = self.expected_seq is not None and pkt.seq != self.expected_seq
        self.expected_seq = (pkt.seq + 1) & 0xFFFF
        fr = self.cur
        if gap and fr is not None and not fr.complete:
            fr.lost = True  # a gap loses the frame in progress (if not complete)
        if fr is not None and fr.timestamp != pkt.timestamp:
            self._finalize(fr)  # complete when a packet with another timestamp arrives
            fr = self.cur
        if fr is None:
            fr = _Frame(timestamp=pkt.timestamp)
            self.cur = fr
        if gap:
            fr.lost = True  # and the frame of the packet after the gap
        self._add_payload(fr, pkt.payload)
        if pkt.marker:
            fr.complete = True
            self._finalize(fr)

    def handle_rtcp(self, data: bytes) -> None:
        if self.baseline is None:
            for sr in parse_rtcp(data):
                self.baseline = sr
                return

    def _set_config(self, nal: bytes) -> None:
        nal_type = nal[0] & 0x1F
        if nal_type == 7:
            self.sps = nal
            self.dims = sps_size(nal)
        elif nal_type == 8:
            self.pps = nal

    def _finalize(self, fr: _Frame) -> None:
        self.cur = None
        kept: list[bytes] = []
        key = False
        for nal in fr.nals:
            nal_type = nal[0] & 0x1F
            if nal_type in (7, 8):
                self._set_config(nal)  # configuration; a later one replaces an earlier
                continue
            if nal_type == 5:
                key = True
            kept.append(nal)
        if fr.lost:
            self.recovering = True  # checked before "not kept": a frame lost via an
            return  # unsupported packet (e.g. FU-B) may hold no NAL unit at all
        if not kept:
            return  # a frame with nothing else left in it is not a frame
        if self.recovering:
            if not key:
                return  # a lost frame takes every frame after it with it
            self.recovering = False
        pts = self._pts(fr.timestamp)
        if pts is None or pts < 0:
            return
        if self.sps is None or self.pps is None or self.dims is None:
            return
        self._deliver(pts, key, kept)

    def _pts(self, timestamp: int) -> Optional[int]:
        if self.baseline is None:
            return None  # nothing is passed on before the first sender report
        delta = (timestamp - self.baseline.rtp_timestamp) & 0xFFFFFFFF
        if delta >= 0x80000000:
            delta -= 0x100000000
        return delta

    def _deliver(self, pts: int, key: bool, nals: list[bytes]) -> None:
        assert self.sink is not None and self.sps is not None
        assert self.pps is not None and self.dims is not None
        assert self.baseline is not None
        if self.sink_dims is not None and self.dims != self.sink_dims:
            self.sink.request_reopen()  # frame size change -> new recorder connection
        self.sink_dims = self.dims
        if self.sink.pending_bytes() > MAX_PENDING_BYTES:
            if not key:
                return  # drop frames until a keyframe that fits
            self.sink.purge_frames()
        self.sink.enqueue(
            FrameMsg(
                pts=pts,
                key=key,
                nals=tuple(nals),
                sps=self.sps,
                pps=self.pps,
                width=self.dims[0],
                height=self.dims[1],
                epoch=self.baseline.ntp_ms,
            )
        )
        self.delivered += 1

    # -- session driver ------------------------------------------------------

    async def _keepalive(self, conn: RtspConn, timeout: float) -> None:
        interval = max(0.5, (timeout / 3.0) * 0.9)
        while True:
            await asyncio.sleep(interval)
            try:
                resp = await conn.request(
                    "GET_PARAMETER", self.aggregate, {"Session": self.session_id}
                )
            except (ConnectionError, SessionOver, OSError):
                return
            if not 200 <= resp.code < 300:
                conn.fail(f"keepalive -> {resp.code}")
                return

    async def _watchdog(self, conn: RtspConn) -> None:
        while True:
            await asyncio.sleep(0.5)
            if time.monotonic() - self.last_rtp > RTP_IDLE_LIMIT_S:
                conn.fail("no RTP for 5 seconds")
                return

    def _set_config_from_sdp(self, sdp: SdpInfo) -> None:
        if sdp.sps is not None:
            self._set_config(sdp.sps)
        if sdp.pps is not None:
            self._set_config(sdp.pps)

    async def run(self) -> bool:
        """Run one session; return True if at least one frame was passed on."""
        conn: Optional[RtspConn] = None
        tasks: list[asyncio.Task[None]] = []
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.cam.host, self.cam.port), 5
            )
            self.connected = True
            conn = RtspConn(reader, writer)
            conn.username, conn.password = self.cam.username, self.cam.password

            resp = await conn.request(
                "DESCRIBE", self.cam.url, {"Accept": "application/sdp"}
            )
            if resp.code != 200:
                raise SessionOver(f"DESCRIBE -> {resp.code}")
            base = (
                resp.headers.get("content-base")
                or resp.headers.get("content-location")
                or self.cam.url
            )
            sdp = parse_sdp(resp.body.decode("utf-8", "replace"))
            if sdp is None:
                raise SessionOver("no video H264/90000 media in SDP")
            self.pt = sdp.payload_type
            self._set_config_from_sdp(sdp)
            control = resolve_control(
                sdp.control if sdp.control is not None else "*", base, self.cam.url
            )
            self.aggregate = (
                resolve_control(sdp.aggregate, base, self.cam.url)
                if sdp.aggregate is not None
                else self.cam.url
            )

            resp = await conn.request(
                "SETUP",
                control,
                {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"},
            )
            if resp.code != 200:
                raise SessionOver(f"SETUP -> {resp.code}")
            m = re.search(r"interleaved=(\d+)-(\d+)", resp.headers.get("transport", ""))
            if m:
                self.rtp_channel, self.rtcp_channel = int(m.group(1)), int(m.group(2))
            session_hdr = resp.headers.get("session", "")
            self.session_id = session_hdr.split(";")[0].strip()
            timeout = 60.0
            tm = re.search(r"timeout=(\d+)", session_hdr)
            if tm:
                timeout = max(1.0, float(tm.group(1)))

            resp = await conn.request(
                "PLAY",
                self.aggregate,
                {"Range": "npt=0.000-", "Session": self.session_id},
            )
            if resp.code != 200:
                raise SessionOver(f"PLAY -> {resp.code}")

            self.last_rtp = time.monotonic()
            self.sink = Sink(*self.sink_addr, camera=self.cam.name)
            tasks = [
                asyncio.create_task(self._keepalive(conn, timeout)),
                asyncio.create_task(self._watchdog(conn)),
            ]
            while True:
                event = await conn.events.get()
                if isinstance(event, Interleaved):
                    if event.channel == self.rtp_channel:
                        self.handle_rtp(event.data)
                    elif event.channel == self.rtcp_channel:
                        self.handle_rtcp(event.data)
                else:
                    log.info("%s: session over: %s", self.cam.name, event.reason)
                    break
        except (
            SessionOver,
            ConnectionError,
            OSError,
            asyncio.TimeoutError,
            ValueError,
        ) as exc:
            log.info("%s: session over: %s", self.cam.name, exc)
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if conn is not None:
                conn.close()
            if self.sink is not None:
                await self.sink.close(1.0)
        return self.delivered > 0


async def camera_loop(
    camera: Camera, sink_addr: tuple[str, int], status: dict[str, str]
) -> None:
    delay = 1.0
    while True:
        status[camera.name] = "connecting"
        session = CameraSession(camera, sink_addr)
        try:
            delivered = await session.run()
        except Exception:
            log.exception("%s: session crashed", camera.name)
            delivered = session.delivered > 0
        if delivered:
            # after a session that passed on a frame, it is 1 s again
            status[camera.name] = "streaming"
            delay = 1.0
            await asyncio.sleep(delay)
        elif session.connected:
            # an ended session: retry 1 s, doubling up to 30 s on failures
            status[camera.name] = f"down, retry in {delay:g}s"
            await asyncio.sleep(delay)
            delay = min(delay * 2.0, BACKOFF_MAX_S)
        else:
            # the camera port has never answered: keep trying every second so
            # every camera is connected within 5 s of start; doubling is for
            # reconnects of sessions that once existed
            status[camera.name] = "down, retry in 1s"
            delay = 1.0
            await asyncio.sleep(delay)


# --------------------------------------------------------------------------
# Entrypoint
# --------------------------------------------------------------------------


async def _status_handler(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, status: dict[str, str]
) -> None:
    try:
        await asyncio.wait_for(reader.readline(), 5)
        body = json.dumps({"ok": True, "cameras": status}, separators=(",", ":")).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
            + body
        )
        await writer.drain()
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()


async def amain() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    cameras = load_cameras(os.environ.get("CAMERAS"))
    sink_addr = parse_host_port(os.environ.get("SINK", ""))
    port = int(os.environ.get("PORT", "8080"))
    status: dict[str, str] = {}
    server = await asyncio.start_server(
        lambda r, w: _status_handler(r, w, status), "0.0.0.0", port
    )
    log.info(
        "listening on :%d, %d cameras, sink %s:%d",
        port,
        len(cameras),
        sink_addr[0],
        sink_addr[1],
    )
    for cam in cameras:
        asyncio.create_task(camera_loop(cam, sink_addr, status))
    async with server:
        await server.serve_forever()


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()

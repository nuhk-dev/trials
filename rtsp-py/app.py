"""RTSP H.264 camera puller that forwards frames to a recorder sink.

One asyncio task per camera. Stdlib only: asyncio for I/O, hashlib for
Digest auth, struct for wire formats. No third-party library fits the
strict per-frame loss accounting the contract demands, so the RTP/RTSP
plumbing here is deliberately small and testable.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import struct
import sys
import time
from dataclasses import dataclass
from typing import Optional, Union
from urllib.parse import urljoin

MAX_PENDING_BYTES = 8 * 1024 * 1024
RTP_TIMEOUT = 5.0
DEFAULT_TIMEOUT = 60.0
MAX_BACKOFF = 30.0
PENDING_BEFORE_SR = 150
NTP_UNIX_DELTA = 2_208_988_800
HIGH_PROFILES = frozenset(
    {100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135}
)


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Bitstream: Exp-Golomb + SPS dimensions


class BitReader:
    """MSB-first bit reader over bytes."""

    def __init__(self, data: bytes) -> None:
        self._d = data
        self._pos = 0

    def u(self, n: int) -> int:
        v = 0
        for _ in range(n):
            v = (v << 1) | ((self._d[self._pos >> 3] >> (7 - (self._pos & 7))) & 1)
            self._pos += 1
        return v

    def ue(self) -> int:
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 32:
                raise ValueError("bad exp-golomb")
        return (1 << zeros) - 1 + (self.u(zeros) if zeros else 0)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k % 2 else -((k + 1) // 2)


def strip_emulation(nal: bytes) -> bytes:
    """Remove emulation-prevention 0x03 bytes (RBSP from NAL payload)."""
    out = bytearray(nal)
    i = 2
    while i < len(out) - 1:
        if out[i - 2] == 0 and out[i - 1] == 0 and out[i] == 3 and out[i + 1] <= 3:
            del out[i]
        i += 1
    return bytes(out)


def sps_dimensions(nal: bytes) -> Optional[tuple[int, int]]:
    """(width, height) in pixels after cropping, or None if unparseable."""
    try:
        data = strip_emulation(nal)
        if len(data) < 4:
            return None
        r = BitReader(data[1:])
        profile = r.u(8)
        r.u(8)  # constraint flags
        r.u(8)  # level
        r.ue()  # seq_parameter_set_id
        chroma = 1
        if profile in HIGH_PROFILES:
            chroma = r.ue()
            if chroma == 3:
                r.u(1)  # separate_colour_plane_flag
            r.ue()  # bit_depth_luma_minus8
            r.ue()  # bit_depth_chroma_minus8
            r.u(1)  # qpprime_y_zero_transform_bypass_flag
            if r.u(1):  # seq_scaling_matrix_present_flag: 8 lists (6x 4x4, 2x 8x8)
                for i in range(8):
                    if r.u(1):
                        size = 16 if i < 6 else 64
                        last = nxt = 8
                        for j in range(size):
                            if nxt != 0:
                                nxt = (last + r.se()) & 0xFF
                                if j == 0 or nxt != 0:
                                    last = nxt
        r.ue()  # log2_max_frame_num_minus4
        poc = r.ue()
        if poc == 0:
            r.ue()  # log2_max_pic_order_cnt_lsb_minus4
        elif poc == 1:
            r.se()  # delta_pic_order_cnt_bottom
            for _ in range(r.ue()):
                r.ue()  # offset_for_ref_frame
            r.se()  # offset_for_non_ref_pic
            r.se()  # offset_for_top_to_bottom_field
        r.ue()  # max_num_ref_frames
        if r.u(1):
            pass  # gaps_in_frame_num_value_allowed_flag
        width = (r.ue() + 1) * 16
        height = (r.ue() + 1) * 16
        frame_mbs_only = r.u(1)
        if not frame_mbs_only:
            r.u(1)  # mb_adaptive_frame_field_flag
        r.u(1)  # direct_8x8_inference_flag
        crop_l = crop_r = crop_t = crop_b = 0
        if r.u(1):
            crop_l = r.ue()
            crop_r = r.ue()
            crop_t = r.ue()
            crop_b = r.ue()
        sub_w = {0: 1, 1: 2, 2: 2, 3: 1}.get(chroma, 2)
        sub_h = {0: 1, 1: 2, 2: 1, 3: 1}.get(chroma, 2)
        # CropUnitX = SubWidthC; CropUnitY = (2 - frame_mbs_only_flag) * SubHeightC
        # (interlaced chroma crops are in field rows: 1080i needs a factor of 4).
        width -= sub_w * (crop_l + crop_r)
        height = height * (2 - frame_mbs_only) - (2 - frame_mbs_only) * sub_h * (
            crop_t + crop_b
        )
        if width <= 0 or height <= 0:
            return None
        return width, height
    except (IndexError, ValueError):
        return None


# ---------------------------------------------------------------------------
# RTP (RFC 3550) / RTCP sender report


@dataclass
class RtpPacket:
    marker: bool
    pt: int
    seq: int
    timestamp: int
    ssrc: int
    payload: bytes


def unpack_rtp(buf: bytes) -> Optional[RtpPacket]:
    """Parse an RTP v2 packet, honouring CSRC list, extension and padding."""
    if len(buf) < 12:
        return None
    b0 = buf[0]
    if (b0 >> 6) != 2:
        return None
    pad = bool(b0 & 0x20)
    ext = bool(b0 & 0x10)
    cc = b0 & 0x0F
    b1 = buf[1]
    seq, ts, ssrc = struct.unpack_from(">HII", buf, 2)
    off = 12 + cc * 4
    if ext:
        if len(buf) < off + 4:
            return None
        off += 4 + struct.unpack_from(">H", buf, off + 2)[0] * 4
    end = len(buf)
    if pad:
        p = buf[-1]
        if p == 0 or off + p > end:
            return None
        end -= p
    if off > end:
        return None
    return RtpPacket(
        marker=bool(b1 & 0x80), pt=b1 & 0x7F, seq=seq, timestamp=ts,
        ssrc=ssrc, payload=buf[off:end],
    )


def iter_rtcp(buf: bytes) -> list[tuple[int, bytes]]:
    """Split a (possibly compound) RTCP packet into (payload_type, body)."""
    out: list[tuple[int, bytes]] = []
    i = 0
    while i + 4 <= len(buf):
        if (buf[i] >> 6) != 2:
            raise ValueError("bad rtcp")
        pt = buf[i + 1]
        words = struct.unpack_from(">H", buf, i + 2)[0]
        total = (words + 1) * 4
        if words == 0 or i + total > len(buf):
            raise ValueError("bad rtcp")
        out.append((pt, buf[i + 4:i + total]))
        i += total
    if i != len(buf):
        raise ValueError("bad rtcp")
    return out


@dataclass
class SenderReport:
    ntp_ms: int
    rtp_ts: int


def sender_report_from_rtcp(buf: bytes) -> Optional[SenderReport]:
    """First SR in a compound RTCP packet, or None."""
    for pt, body in iter_rtcp(buf):
        if pt == 200:
            if len(body) < 20:
                raise ValueError("short sr")
            # body: ssrc(4) ntp_sec(4) ntp_frac(4) rtp_ts(4) packets(4) octets(4)
            ntp_sec, ntp_frac, rtp_ts = struct.unpack_from(">III", body, 4)
            epoch_ms = (ntp_sec - NTP_UNIX_DELTA) * 1000 + (ntp_frac * 1000 >> 32)
            return SenderReport(ntp_ms=epoch_ms, rtp_ts=rtp_ts)
    return None


def unwrap_diff(a: int, b: int) -> int:
    """a - b, both 32-bit RTP timestamps, unwrapped into a signed int."""
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


# ---------------------------------------------------------------------------
# H.264 RTP payload (RFC 6184) -> access units


@dataclass
class AccessUnit:
    timestamp: int
    nalus: list[bytes]
    lost: bool


class Depacketizer:
    """One RTP session's worth of frame assembly and loss tracking.

    push() returns the access units that completed with this packet.
    A gap loses the in-progress (incomplete) frame and flags the frame of
    the packet after the gap as lost.
    """

    def __init__(self, pt: int) -> None:
        self.pt = pt
        self.ssrc: Optional[int] = None
        self._next_seq: Optional[int] = None
        self._cur: Optional[AccessUnit] = None
        self._fu: Optional[bytearray] = None

    def push(self, pkt: RtpPacket) -> list[AccessUnit]:
        out: list[AccessUnit] = []
        if pkt.pt != self.pt:
            return out
        if self.ssrc is None:
            self.ssrc = pkt.ssrc
        elif pkt.ssrc != self.ssrc:
            return out
        gap = False
        if self._next_seq is not None:
            d = (pkt.seq - self._next_seq) & 0xFFFF
            if d == 0:
                pass  # the packet we expected
            elif 1 <= d <= 0x7FFF:
                gap = True  # 1..32767 packets missing
            else:
                return out  # duplicate or very late packet
        self._next_seq = (pkt.seq + 1) & 0xFFFF
        if gap:
            self._cur = None  # gap loses the incomplete in-progress frame
            self._fu = None
        if self._cur is None or self._cur.timestamp != pkt.timestamp:
            if self._cur is not None:
                out.append(self._cur)  # completed by a new timestamp
            self._cur = AccessUnit(pkt.timestamp, [], gap)
            self._fu = None
        self._ingest(pkt.payload)
        if pkt.marker:
            out.append(self._cur)
            self._cur = None
            self._fu = None
        return out

    def _ingest(self, payload: bytes) -> None:
        cur = self._cur
        assert cur is not None
        if not payload:
            cur.lost = True
            return
        t = payload[0] & 0x1F
        if 1 <= t <= 23:
            cur.nalus.append(payload)
        elif t == 24:  # STAP-A
            i = 1
            while i + 2 <= len(payload):
                n = struct.unpack_from(">H", payload, i)[0]
                i += 2
                if n == 0 or i + n > len(payload):
                    cur.lost = True
                    return
                cur.nalus.append(payload[i:i + n])
                i += n
            if i != len(payload):
                cur.lost = True
        elif t == 28:  # FU-A
            if len(payload) < 2:
                cur.lost = True
                return
            fu = payload[1]
            if fu & 0x80:  # start
                self._fu = bytearray([payload[0] & 0xE0 | (fu & 0x1F)])
                self._fu += payload[2:]
                if fu & 0x40:  # start and end in one packet
                    cur.nalus.append(bytes(self._fu))
                    self._fu = None
            else:
                if self._fu is None:
                    return  # fragments without a start are dropped
                self._fu += payload[2:]
                if fu & 0x40:  # end
                    cur.nalus.append(bytes(self._fu))
                    self._fu = None
        else:  # 0, 25-27, 29-31: loses the frame it is in
            cur.lost = True


# ---------------------------------------------------------------------------
# SDP


@dataclass
class SdpVideo:
    pt: int
    media_control: Optional[str]
    session_control: Optional[str]
    sps: Optional[bytes]
    pps: Optional[bytes]


def _b64nal(s: str) -> Optional[bytes]:
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None


def parse_sdp(text: str) -> Optional[SdpVideo]:
    """First m=video section whose rtpmap says H264/90000."""
    session: list[str] = []
    blocks: list[list[str]] = []
    for ln in text.splitlines():
        if ln.startswith("m="):
            blocks.append([ln])
        elif blocks:
            blocks[-1].append(ln)
        else:
            session.append(ln)
    sc: Optional[str] = None
    for ln in session:
        if ln.startswith("a=control:"):
            sc = ln[10:].strip()
    for blk in blocks:
        parts = blk[0].split()
        if len(parts) < 4 or parts[0] != "m=video":
            continue
        pts = parts[3:]
        rtpmap: dict[str, str] = {}
        fmtp: dict[str, str] = {}
        control: Optional[str] = None
        for ln in blk[1:]:
            if ln.startswith("a=rtpmap:"):
                body = ln[9:]
                i = body.find(" ")
                if i > 0:
                    rtpmap[body[:i].strip()] = body[i + 1:].strip()
            elif ln.startswith("a=control:"):
                control = ln[10:].strip()
            elif ln.startswith("a=fmtp:"):
                body = ln[7:]
                i = body.find(" ")
                if i > 0:
                    fmtp[body[:i].strip()] = body[i + 1:].strip()
        for pt in pts:
            if rtpmap.get(pt) == "H264/90000":
                sps = pps = None
                for kv in fmtp.get(pt, "").split(";"):
                    k, _, v = kv.strip().partition("=")
                    if k == "sprop-parameter-sets" and v:
                        sets = v.split(",")
                        if sets and sets[0]:
                            sps = _b64nal(sets[0])
                        if len(sets) > 1 and sets[1]:
                            pps = _b64nal(sets[1])
                return SdpVideo(int(pt), control, sc, sps, pps)
    return None


def resolve_url(base: str, control: str) -> str:
    if control == "*":
        return base
    return urljoin(base, control)


# ---------------------------------------------------------------------------
# Auth (RFC 2617, MD5)


@dataclass
class AuthChallenge:
    scheme: str  # "Digest" or "Basic"
    realm: str
    nonce: str
    qop: Optional[str]
    opaque: Optional[str]
    stale: bool


_PARAM_RE = re.compile(r'([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^",; ]+))')


def parse_params(s: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _PARAM_RE.finditer(s):
        out[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    return out


def _md5hex(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def digest_response(
    user: str, password: str, realm: str, nonce: str, method: str, uri: str,
    qop: Optional[str], cnonce: str, nc: int,
) -> str:
    ha1 = _md5hex(f"{user}:{realm}:{password}")
    ha2 = _md5hex(f"{method}:{uri}")
    if qop:
        return _md5hex(f"{ha1}:{nonce}:{nc:08x}:{cnonce}:{qop}:{ha2}")
    return _md5hex(f"{ha1}:{nonce}:{ha2}")


def parse_www_authenticate(headers: list[tuple[str, str]]) -> Optional[AuthChallenge]:
    digest: Optional[AuthChallenge] = None
    basic: Optional[AuthChallenge] = None
    for name, val in headers:
        if name.lower() != "www-authenticate":
            continue
        v = val.strip()
        if v[:6].lower() == "digest":
            p = parse_params(v[6:])
            if p.get("algorithm", "MD5").upper().strip('"') not in ("MD5", ""):
                continue
            qop = p.get("qop")
            if qop:
                choices = [c.strip() for c in qop.split(",")]
                qop = "auth" if "auth" in choices else choices[0]
            digest = AuthChallenge(
                "Digest", p.get("realm", ""), p.get("nonce", ""), qop,
                p.get("opaque"), p.get("stale", "").lower() == "true",
            )
        elif v[:5].lower() == "basic":
            p = parse_params(v[5:])
            basic = AuthChallenge("Basic", p.get("realm", ""), "", None, None, False)
    return digest or basic  # prefer Digest


def auth_header_value(
    auth: AuthChallenge, method: str, uri: str, user: str, password: str, nc: int
) -> str:
    if auth.scheme == "Basic":
        tok = base64.b64encode(f"{user}:{password}".encode()).decode()
        return f"Basic {tok}"
    ha1 = _md5hex(f"{user}:{auth.realm}:{password}")
    ha2 = _md5hex(f"{method}:{uri}")
    parts = [
        f'username="{user}"',
        f'realm="{auth.realm}"',
        f'nonce="{auth.nonce}"',
        f'uri="{uri}"',
    ]
    if auth.qop:
        cnonce = os.urandom(8).hex()
        resp = digest_response(
            user, password, auth.realm, auth.nonce, method, uri, auth.qop, cnonce, nc
        )
        parts += [f"qop={auth.qop}", f"nc={nc:08x}", f'cnonce="{cnonce}"']
    else:
        resp = digest_response(
            user, password, auth.realm, auth.nonce, method, uri, None, "", 1
        )
    parts.append(f'response="{resp}"')
    if auth.opaque:
        parts.append(f'opaque="{auth.opaque}"')
    return "Digest " + ", ".join(parts)


# ---------------------------------------------------------------------------
# Recorder sink protocol


def build_h(camera: str, epoch: int, width: int, height: int) -> bytes:
    body = json.dumps(
        {"camera": camera, "epoch": epoch, "width": width, "height": height}
    ).encode()
    return b"H" + struct.pack(">I", len(body)) + body


def build_c(sps: Optional[bytes], pps: Optional[bytes]) -> bytes:
    s = sps or b""
    p = pps or b""
    body = struct.pack(">H", len(s)) + s + struct.pack(">H", len(p)) + p
    return b"C" + struct.pack(">I", len(body)) + body


def build_f(nalus: list[bytes], key: bool, pts: int) -> bytes:
    body = bytearray([1 if key else 0]) + struct.pack(">Q", pts)
    for n in nalus:
        body += struct.pack(">I", len(n)) + n
    return b"F" + struct.pack(">I", len(body)) + bytes(body)


_OPEN = object()  # queue sentinel: reopen the connection (frame size changed)


@dataclass
class SavedFrame:
    """Keyframe carried over from an old connection after a resize."""

    nalus: list[bytes]
    key: bool
    pts: int
    sps: Optional[bytes]
    pps: Optional[bytes]


class SinkLink:
    """One recorder TCP connection per camera session, with backpressure."""

    def __init__(self, camera: str, endpoint: tuple[str, int]) -> None:
        self._camera = camera
        self._host, self._port = endpoint
        self._queue: asyncio.Queue[Union[bytes, None, object]] = asyncio.Queue()
        self._pending = 0
        self._connected = False
        self._header_sent = False
        self._await_key = True
        self._last_cfg: Optional[tuple[Optional[bytes], Optional[bytes]]] = None
        self._drop_mode = False
        self._epoch: Optional[int] = None
        self._width = 0
        self._height = 0
        self._closed = False
        self._resize_frame: Optional[SavedFrame] = None
        self._reopen_sent = False
        self._carry: list[bytes] = []
        self._carry_bytes = 0
        self._task: Optional[asyncio.Task[None]] = None
        self._writer: Optional[asyncio.StreamWriter] = None

    def _waiting(self) -> int:
        n = self._pending + self._carry_bytes
        if self._writer is not None:
            with contextlib.suppress(Exception):
                n += self._writer.transport.get_write_buffer_size()
        return n

    def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._run())

    def set_epoch(self, epoch_ms: int) -> None:
        self._epoch = epoch_ms

    def submit(
        self, nalus: list[bytes], key: bool, pts: int,
        sps: Optional[bytes], pps: Optional[bytes],
    ) -> bool:
        """Queue one frame; returns True if it was accepted."""
        if self._closed or (self._resize_frame is None and not self._connected):
            return False
        frame = build_f(nalus, key, pts)
        rf = self._resize_frame
        if rf is not None and (not self._connected or self._header_sent):
            # A frame-size change is in flight: the old connection is being
            # replaced, so frames that arrive before the new one is up are
            # buffered here and go out after H/C/the carried keyframe.
            if key and (sps, pps) != (rf.sps, rf.pps):
                # yet another size change before the reopen completed
                self._resize_frame = SavedFrame(nalus, key, pts, sps, pps)
                self._carry.clear()
                self._carry_bytes = 0
                return True
            if self._waiting() + len(frame) <= MAX_PENDING_BYTES:
                self._carry.append(frame)
                self._carry_bytes += len(frame)
                return True
            return False
        if rf is not None:
            # new connection after a frame-size change: the keyframe that
            # carried the new configuration opens it, H/C and all, then the
            # frames that arrived while the reopen was in progress
            self._resize_frame = None
            self._send(rf.nalus, rf.key, rf.pts, rf.sps, rf.pps)
            for b in self._carry:
                self._enqueue(b)
            self._carry.clear()
            self._carry_bytes = 0
        if self._await_key and not key:
            return False
        if self._drop_mode:
            if not (key and self._waiting() + len(frame) <= MAX_PENDING_BYTES):
                return False
            self._drop_mode = False
        elif self._waiting() + len(frame) > MAX_PENDING_BYTES:
            self._drop_mode = True
            return False
        cfg: tuple[Optional[bytes], Optional[bytes]] = (sps, pps)
        dims = sps_dimensions(sps) if sps else None
        if not self._header_sent:
            if self._epoch is None:
                return False
            w, h = dims if dims is not None else (0, 0)
            self._width, self._height = w, h
            self._enqueue(build_h(self._camera, self._epoch, w, h))
            self._enqueue(build_c(sps, pps))
            self._header_sent = True
            self._last_cfg = cfg
        elif cfg != self._last_cfg:
            if dims is not None and dims != (self._width, self._height):
                # size changed: reopen the connection once; a keyframe is
                # carried over as the first frame of the new one
                if key:
                    self._resize_frame = SavedFrame(nalus, key, pts, sps, pps)
                if not self._reopen_sent:
                    self._reopen_sent = True
                    self._queue.put_nowait(_OPEN)
                return False
            self._enqueue(build_c(sps, pps))
            self._last_cfg = cfg
        self._enqueue(frame)
        # only the first frame on a connection must be a keyframe
        self._await_key = False
        return True

    def _send(
        self, nalus: list[bytes], key: bool, pts: int,
        sps: Optional[bytes], pps: Optional[bytes],
    ) -> None:
        """First frame of a new connection: H + C + F."""
        if self._epoch is None:
            return
        dims = sps_dimensions(sps) if sps else None
        w, h = dims if dims is not None else (self._width, self._height)
        self._width, self._height = w, h
        self._enqueue(build_h(self._camera, self._epoch, w, h))
        self._enqueue(build_c(sps, pps))
        self._header_sent = True
        self._last_cfg = (sps, pps)
        self._enqueue(build_f(nalus, key, pts))
        self._await_key = False

    def _enqueue(self, item: bytes) -> None:
        self._pending += len(item)
        self._queue.put_nowait(item)

    async def _run(self) -> None:
        while not self._closed:
            try:
                _, w = await asyncio.wait_for(
                    asyncio.open_connection(self._host, self._port), timeout=5.0
                )
            except (OSError, asyncio.TimeoutError):
                await asyncio.sleep(1.0)
                continue
            self._writer = w
            self._connected = True
            self._header_sent = False
            self._await_key = True
            self._last_cfg = None
            self._drop_mode = False
            self._reopen_sent = False
            self._purge()
            if self._closed:
                with contextlib.suppress(Exception):
                    w.close()
                self._writer = None
                break
            try:
                await self._pump(w)
            except OSError:
                pass
            finally:
                self._connected = False
                with contextlib.suppress(Exception):
                    w.close()
                self._writer = None

    async def _pump(self, w: asyncio.StreamWriter) -> None:
        while True:
            item = await self._queue.get()
            if item is None:
                return
            if item is _OPEN:
                return
            assert isinstance(item, bytes)
            self._pending -= len(item)
            w.write(item)
            await w.drain()

    def _purge(self) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            if isinstance(item, bytes):
                self._pending -= len(item)
            elif item is None:
                self._closed = True

    async def close(self) -> None:
        """Flush queued frames, then close the connection, within 1 second."""
        if self._closed:
            task = self._task
            self._task = None
        else:
            self._closed = True
            task = self._task
            self._task = None
            with contextlib.suppress(Exception):
                self._queue.put_nowait(None)
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=1.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        if self._writer is not None:
            with contextlib.suppress(Exception):
                self._writer.close()


# ---------------------------------------------------------------------------
# RTSP wire format


@dataclass
class RtspMsg:
    kind: str  # "response" or "request"
    status: int  # response only
    method: str  # request only
    url: str
    cseq: int
    headers: list[tuple[str, str]]
    body: bytes


@dataclass
class Interleaved:
    channel: int
    payload: bytes


@dataclass
class ErrorItem:
    reason: str


Item = Union[RtspMsg, Interleaved, ErrorItem]


def feed_messages(buf: bytearray) -> list[Item]:
    """Consume complete interleaved frames / RTSP messages from buf."""
    out: list[Item] = []
    while True:
        if not buf:
            return out
        if buf[0:1] == b"$":
            if len(buf) < 4:
                return out
            ln = struct.unpack_from(">H", buf, 2)[0]
            if len(buf) < 4 + ln:
                return out
            ch = buf[1]
            payload = bytes(buf[4:4 + ln])
            del buf[: 4 + ln]
            out.append(Interleaved(ch, payload))
            continue
        idx = buf.find(b"\r\n\r\n")
        if idx < 0:
            return out
        head = bytes(buf[: idx + 4]).decode("latin-1")
        lines = head.split("\r\n")[:-2]
        first = lines[0]
        kind = ""
        status = 0
        method = ""
        url = ""
        if first.startswith("RTSP/"):
            parts = first.split(" ", 2)
            kind = "response"
            if len(parts) < 2:
                del buf[:]
                return [ErrorItem("bad status line")]
            try:
                status = int(parts[1])
            except ValueError:
                del buf[:]
                return [ErrorItem("bad status line")]
        else:
            parts = first.split(" ")
            kind = "request"
            if len(parts) < 3 or not parts[2].startswith("RTSP/"):
                del buf[:]
                return [ErrorItem("bad request line")]
            method, url = parts[0], parts[1]
        headers: list[tuple[str, str]] = []
        body_len = 0
        cseq = 0
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            k = k.strip()
            v = v.strip()
            headers.append((k, v))
            kl = k.lower()
            if kl == "content-length":
                with contextlib.suppress(ValueError):
                    body_len = int(v)
            elif kl == "cseq":
                with contextlib.suppress(ValueError):
                    cseq = int(v)
        if kind == "response" and len(buf) < idx + 4 + body_len:
            return out  # body not complete yet
        body = bytes(buf[idx + 4:idx + 4 + body_len])
        del buf[: idx + 4 + body_len]
        out.append(RtspMsg(kind, status, method, url, cseq, headers, body))


def get_header(msg: RtspMsg, name: str) -> Optional[str]:
    for k, v in msg.headers:
        if k.lower() == name.lower():
            return v
    return None


def parse_session(h: Optional[str]) -> tuple[Optional[str], Optional[float]]:
    if not h:
        return None, None
    sid, _, rest = h.partition(";")
    timeout: Optional[float] = None
    for part in rest.split(";"):
        k, _, v = part.strip().partition("=")
        if k.strip().lower() == "timeout":
            try:
                timeout = float(v)
            except ValueError:
                pass
    return sid.strip() or None, timeout


def parse_transport(h: Optional[str]) -> tuple[int, int]:
    rtp_ch, rtcp_ch = 0, 1
    if h:
        for part in h.split(";"):
            k, _, v = part.strip().partition("=")
            if k.strip().lower() == "interleaved":
                a, _, b = v.partition("-")
                with contextlib.suppress(ValueError):
                    rtp_ch = int(a)
                    rtcp_ch = int(b) if b else rtp_ch + 1
    return rtp_ch, rtcp_ch


def split_rtsp(url: str) -> tuple[str, int]:
    m = re.match(r"rtsp://([^/:]+)(?::(\d+))?(/.*)?$", url)
    if not m:
        raise ValueError(f"bad rtsp url: {url}")
    return m.group(1), int(m.group(2) or 554)


# ---------------------------------------------------------------------------
# Per-camera session


class SessionEnd(Exception):
    pass


@dataclass
class PendingFrame:
    nalus: list[bytes]
    key: bool
    timestamp: int
    sps: Optional[bytes]
    pps: Optional[bytes]


@dataclass
class Camera:
    name: str
    url: str
    username: str
    password: str


class Session:
    """One RTSP TCP session: handshake, media loop, keepalive, sink."""

    def __init__(self, cfg: Camera, sink: tuple[str, int]) -> None:
        self.cfg = cfg
        self.sink_endpoint = sink
        self.delivered = False
        self._last_cseq = 0
        self._auth: Optional[AuthChallenge] = None
        self._nc = 0
        self._session_id: Optional[str] = None
        self._aggregate = cfg.url
        self._timeout = DEFAULT_TIMEOUT
        self._sps: Optional[bytes] = None
        self._pps: Optional[bytes] = None
        self._dep: Optional[Depacketizer] = None
        self._rtp_ch = 0
        self._rtcp_ch = 1
        self._sr: Optional[SenderReport] = None
        self._pending_au: list[PendingFrame] = []
        self._resync = True  # first frame on a session must be a keyframe
        self._stop_reason: Optional[str] = None
        self._keep_task: Optional[asyncio.Task[None]] = None
        self._pump_task: Optional[asyncio.Task[None]] = None
        self._buf = bytearray()
        self._inbox: asyncio.Queue[Item] = asyncio.Queue()
        self._pending_resp: dict[int, asyncio.Future[RtspMsg]] = {}
        self._last_rtp = 0.0
        self._keepalive_at = 0.0
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._sink: Optional[SinkLink] = None

    # -- lifecycle ---------------------------------------------------------

    async def run(self) -> bool:
        try:
            await self._run()
        except SessionEnd as exc:
            log(f"{self.cfg.name}: session over: {exc}")
        except (OSError, asyncio.TimeoutError, ValueError) as exc:
            log(f"{self.cfg.name}: session error: {exc!r}")
        finally:
            await self._cleanup()
        return self.delivered

    async def _cleanup(self) -> None:
        for task in (self._keep_task, self._pump_task):
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        if self._writer is not None:
            with contextlib.suppress(Exception):
                self._writer.close()
        if self._sink is not None:
            await self._sink.close()

    def end(self, reason: str) -> None:
        if self._stop_reason is None:
            self._stop_reason = reason
        for fut in list(self._pending_resp.values()):
            if not fut.done():
                fut.set_exception(SessionEnd(reason))
        with contextlib.suppress(Exception):
            self._inbox.put_nowait(ErrorItem(reason))

    # -- RTSP requests -----------------------------------------------------

    def _build_request(
        self, method: str, url: str, extra: list[tuple[str, str]]
    ) -> tuple[int, bytes]:
        self._last_cseq += 1
        cseq = self._last_cseq
        lines = [f"{method} {url} RTSP/1.0", f"CSeq: {cseq}"]
        if self._session_id is not None:
            lines.append(f"Session: {self._session_id}")
        if self._auth is not None:
            self._nc += 1
            lines.append(
                "Authorization: "
                + auth_header_value(
                    self._auth, method, url, self.cfg.username,
                    self.cfg.password, self._nc,
                )
            )
        lines += [f"{k}: {v}" for k, v in extra]
        return cseq, ("\r\n".join(lines) + "\r\n\r\n").encode()

    async def _request(
        self, method: str, url: str, extra: Optional[list[tuple[str, str]]] = None,
        timeout: float = 5.0,
    ) -> RtspMsg:
        auth_retried = False
        stale_retried = False
        loop = asyncio.get_running_loop()
        while True:
            cseq, data = self._build_request(method, url, extra or [])
            fut: asyncio.Future[RtspMsg] = loop.create_future()
            self._pending_resp[cseq] = fut
            if self._writer is None:
                raise SessionEnd("no connection")
            self._writer.write(data)
            try:
                resp = await self._await_response(fut, timeout)
            finally:
                self._pending_resp.pop(cseq, None)
            if resp.status != 401:
                return resp
            challenge = parse_www_authenticate(resp.headers)
            if challenge is None:
                return resp
            if self._auth is None and not auth_retried:
                self._auth = challenge
                auth_retried = True
                continue
            if self._auth is not None and challenge.stale and not stale_retried:
                self._auth = challenge
                stale_retried = True
                continue
            return resp  # 401 that cannot be answered

    async def _await_response(
        self, fut: asyncio.Future[RtspMsg], timeout: float
    ) -> RtspMsg:
        """Wait for a response, dispatching whatever else arrives meanwhile."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not fut.done():
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise SessionEnd("request timeout")
            try:
                item = await asyncio.wait_for(self._inbox.get(), remaining)
            except asyncio.TimeoutError:
                raise SessionEnd("request timeout") from None
            await self._dispatch(item)
        return fut.result()

    # -- handshake and media loop -------------------------------------------

    async def _run(self) -> bool:
        host, port = split_rtsp(self.cfg.url)
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=5.0
        )
        self._pump_task = asyncio.get_running_loop().create_task(self._pump())
        self._sink = SinkLink(self.cfg.name, self.sink_endpoint)
        self._sink.start()

        resp = await self._request(
            "DESCRIBE", self.cfg.url, [("Accept", "application/sdp")]
        )
        if not 200 <= resp.status < 300:
            raise SessionEnd(f"DESCRIBE {resp.status}")
        sdp = parse_sdp(resp.body.decode("utf-8", "replace"))
        if sdp is None:
            raise SessionEnd("no H264/90000 video in SDP")
        self._dep = Depacketizer(sdp.pt)
        base = (
            get_header(resp, "Content-Base")
            or get_header(resp, "Content-Location")
            or self.cfg.url
        ).strip()
        media_url = resolve_url(base, sdp.media_control if sdp.media_control else "*")
        aggregate = (
            resolve_url(base, sdp.session_control)
            if sdp.session_control
            else self.cfg.url
        )
        if sdp.sps:
            self._sps = sdp.sps
        if sdp.pps:
            self._pps = sdp.pps

        resp = await self._request(
            "SETUP", media_url,
            [("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")],
        )
        if not 200 <= resp.status < 300:
            raise SessionEnd(f"SETUP {resp.status}")
        self._rtp_ch, self._rtcp_ch = parse_transport(get_header(resp, "Transport"))
        sid, to = parse_session(get_header(resp, "Session"))
        self._session_id = sid

        resp = await self._request("PLAY", aggregate)
        if not 200 <= resp.status < 300:
            raise SessionEnd(f"PLAY {resp.status}")
        _, to2 = parse_session(get_header(resp, "Session"))
        self._timeout = to or to2 or DEFAULT_TIMEOUT
        self._aggregate = aggregate

        loop = asyncio.get_running_loop()
        self._last_rtp = loop.time()
        self._keepalive_at = self._last_rtp + self._timeout / 3.0

        while True:
            if self._stop_reason is not None:
                raise SessionEnd(self._stop_reason)
            try:
                item = self._inbox.get_nowait()
            except asyncio.QueueEmpty:
                wait = self._wait_time(loop.time())
                try:
                    item = await asyncio.wait_for(self._inbox.get(), wait)
                except asyncio.TimeoutError:
                    self._on_timers(loop.time())
                    continue
            await self._dispatch(item)
            if self._stop_reason is not None:
                raise SessionEnd(self._stop_reason)
        return self.delivered  # unreachable

    def _wait_time(self, now: float) -> float:
        rtp_deadline = self._last_rtp + RTP_TIMEOUT
        w = min(rtp_deadline, self._keepalive_at) - now
        return max(0.0, min(w, 30.0))

    def _on_timers(self, now: float) -> None:
        if self._keepalive_at <= now and (
            self._keep_task is None or self._keep_task.done()
        ):
            self._keepalive_at = now + max(self._timeout / 3.0, 0.1)
            self._schedule_keepalive()
        if self._last_rtp + RTP_TIMEOUT <= now:
            raise SessionEnd("no RTP for 5s")

    def _schedule_keepalive(self) -> None:
        async def run() -> None:
            try:
                resp = await self._request("GET_PARAMETER", self._aggregate)
                if not 200 <= resp.status < 300:
                    self.end(f"keepalive {resp.status}")
            except (SessionEnd, asyncio.TimeoutError):
                pass
            except OSError:
                self.end("keepalive write failed")

        self._keep_task = asyncio.get_running_loop().create_task(run())

    # -- inbound stream ------------------------------------------------------

    async def _pump(self) -> None:
        reader = self._reader
        assert reader is not None
        while True:
            try:
                data = await reader.read(65536)
            except (ConnectionError, OSError):
                with contextlib.suppress(Exception):
                    self._inbox.put_nowait(ErrorItem("connection closed"))
                return
            if not data:
                with contextlib.suppress(Exception):
                    self._inbox.put_nowait(ErrorItem("connection closed"))
                return
            self._buf.extend(data)
            for item in feed_messages(self._buf):
                with contextlib.suppress(Exception):
                    self._inbox.put_nowait(item)

    async def _dispatch(self, item: Item) -> None:
        if isinstance(item, ErrorItem):
            raise SessionEnd(item.reason)
        if isinstance(item, Interleaved):
            if item.channel == self._rtp_ch:
                self._on_rtp(item.payload)
            elif item.channel == self._rtcp_ch:
                self._on_rtcp(item.payload)
            return
        msg = item
        if msg.kind == "request":
            assert self._writer is not None
            reply = (
                f"RTSP/1.0 501 Not Implemented\r\nCSeq: {msg.cseq}\r\n\r\n"
            ).encode()
            self._writer.write(reply)
            return
        fut = self._pending_resp.get(msg.cseq)
        if fut is not None and not fut.done():
            fut.set_result(msg)

    def _on_rtp(self, payload: bytes) -> None:
        assert self._dep is not None
        self._last_rtp = asyncio.get_running_loop().time()
        pkt = unpack_rtp(payload)
        if pkt is None:
            raise SessionEnd("unreadable rtp")
        for au in self._dep.push(pkt):
            self._on_au(au)

    def _on_rtcp(self, payload: bytes) -> None:
        try:
            sr = sender_report_from_rtcp(payload)
        except ValueError as exc:
            raise SessionEnd(str(exc)) from None
        if sr is not None and self._sr is None:
            self._sr = sr
            assert self._sink is not None
            self._sink.set_epoch(sr.ntp_ms)
            self._flush_pending()

    def _on_au(self, au: AccessUnit) -> None:
        for n in au.nalus:
            t = n[0] & 0x1F if n else 0
            if t == 7:
                self._sps = n
            elif t == 8:
                self._pps = n
        if au.lost:
            # a lost frame (even a lost keyframe, even one that only held
            # an unusable payload type) takes every later frame with it,
            # up to a keyframe that is not lost
            self._resync = True
            return
        body = [n for n in au.nalus if (n[0] & 0x1F) not in (7, 8)]
        if not body:
            return  # a frame with nothing else in it is not a frame
        key = any((n[0] & 0x1F) == 5 for n in au.nalus)
        if self._resync:
            if not key:
                return
            self._resync = False
        if self._sr is None:
            assert self._sink is not None
            self._pending_au.append(
                PendingFrame(body, key, au.timestamp, self._sps, self._pps)
            )
            if len(self._pending_au) > PENDING_BEFORE_SR:
                self._pending_au.pop(0)
            return
        pts = unwrap_diff(au.timestamp, self._sr.rtp_ts)
        if pts < 0:
            return
        assert self._sink is not None
        if self._sink.submit(body, key, pts, self._sps, self._pps):
            self.delivered = True

    def _flush_pending(self) -> None:
        assert self._sink is not None and self._sr is not None
        for pf in self._pending_au:
            pts = unwrap_diff(pf.timestamp, self._sr.rtp_ts)
            if pts < 0:
                continue
            if self._sink.submit(pf.nalus, pf.key, pts, pf.sps, pf.pps):
                self.delivered = True
        self._pending_au.clear()


# ---------------------------------------------------------------------------
# Top level


def load_cameras(path: str) -> list[Camera]:
    with open(path) as f:
        data = json.load(f)
    out: list[Camera] = []
    seen: set[str] = set()
    for item in data:
        name = str(item["camera"])
        if not re.fullmatch(r"[a-z0-9-]{1,40}", name) or name in seen:
            raise ValueError(f"bad camera name: {name!r}")
        seen.add(name)
        url = str(item["url"])
        split_rtsp(url)
        out.append(
            Camera(name, url, str(item.get("username") or ""),
                   str(item.get("password") or ""))
        )
    return out


def parse_sink(spec: str) -> tuple[str, int]:
    host, sep, port = spec.rpartition(":")
    if not sep or not host:
        raise ValueError(f"bad sink: {spec!r}")
    return host, int(port)


async def camera_task(cfg: Camera, sink: tuple[str, int]) -> None:
    fails = 0
    while True:
        delivered = False
        try:
            delivered = await Session(cfg, sink).run()
        except Exception as exc:  # one camera never takes another down
            log(f"{cfg.name}: {exc!r}")
        if delivered:
            fails = 0
        else:
            fails += 1
        delay = 1.0 if delivered else min(2.0 ** (fails - 1), MAX_BACKOFF)
        await asyncio.sleep(delay)


async def main() -> None:
    port = int(os.environ.get("PORT", "0") or "0")
    if port > 0:

        async def idle(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            with contextlib.suppress(Exception):
                await reader.read(1)
            with contextlib.suppress(Exception):
                writer.close()

        await asyncio.start_server(idle, "0.0.0.0", port)

    sink: Optional[tuple[str, int]] = None
    spec = os.environ.get("SINK", "")
    if spec:
        try:
            sink = parse_sink(spec)
        except ValueError as exc:
            log(f"bad SINK: {exc}")
    cameras: list[Camera] = []
    path = os.environ.get("CAMERAS", "")
    if path:
        try:
            cameras = load_cameras(path)
        except Exception as exc:
            log(f"bad CAMERAS file: {exc}")
    if sink is None:
        log("SINK not set; idling")
        while True:
            await asyncio.sleep(3600)
    log(f"starting {len(cameras)} camera(s)")
    tasks = [asyncio.create_task(camera_task(c, sink)) for c in cameras]
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

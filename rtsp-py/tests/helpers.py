"""Builders for H.264 / RTP / RTCP test data, independent of app.py."""

from __future__ import annotations

import struct

MD5_PROFILES = frozenset(
    {100, 110, 122, 144, 244, 44, 83, 86, 118, 128, 138, 139, 135, 134, 135}
)


class BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def u(self, n: int, value: int) -> None:
        for i in range(n - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def ue(self, value: int) -> None:
        k = value + 1
        n = k.bit_length()
        self.u(n - 1, 0)
        self.u(n, k)

    def se(self, value: int) -> None:
        self.ue(2 * value - 1 if value > 0 else -2 * value)

    def to_bytes_ep3(self) -> bytes:
        bits = self.bits + [0] * ((8 - len(self.bits) % 8) % 8)
        out = bytearray()
        for i in range(0, len(bits), 8):
            out.append(int("".join(map(str, bits[i : i + 8])), 2))
        res = bytearray()
        zeros = 0
        for b in out:
            if zeros == 2 and b <= 3:
                res.append(3)
                zeros = 0
            res.append(b)
            zeros = zeros + 1 if b == 0 else 0
        return bytes(res)


def build_sps(
    width_mbs: int,
    height_mbs: int,
    crop: tuple[int, int, int, int] = (0, 0, 0, 0),
    profile: int = 66,
    scaling_lists: bool = False,
) -> bytes:
    bw = BitWriter()
    bw.u(8, profile)
    bw.u(8, 0x00)  # constraint flags
    bw.u(8, 30)  # level
    bw.ue(0)  # seq_parameter_set_id
    if profile in MD5_PROFILES:
        bw.ue(1)  # chroma_format_idc 4:2:0
        bw.ue(0)  # bit_depth_luma_minus8
        bw.ue(0)  # bit_depth_chroma_minus8
        bw.u(1, 0)  # qpprime_y_zero_transform_bypass_flag
        bw.u(1, 1 if scaling_lists else 0)
        if scaling_lists:
            for i in range(8):
                if i == 0:
                    bw.u(1, 1)
                    for _ in range(16):
                        bw.se(0)
                else:
                    bw.u(1, 0)
    bw.ue(0)  # log2_max_frame_num_minus4
    bw.ue(0)  # pic_order_cnt_type
    bw.ue(4)  # log2_max_pic_order_cnt_lsb_minus4
    bw.ue(1)  # num_ref_frames
    bw.u(1, 1)  # gaps_in_frame_num_value_allowed_flag
    bw.ue(width_mbs - 1)
    bw.ue(height_mbs - 1)
    bw.u(1, 1)  # frame_mbs_only_flag
    bw.u(1, 1)  # direct_8x8_inference_flag
    if any(crop):
        bw.u(1, 1)
        for c in crop:
            bw.ue(c)
    else:
        bw.u(1, 0)
    return bytes([0x67]) + bw.to_bytes_ep3()


def build_pps() -> bytes:
    bw = BitWriter()
    bw.ue(0)  # pic_parameter_set_id
    bw.ue(0)  # seq_parameter_set_id
    bw.u(1, 0)  # entropy_coding_mode_flag
    bw.u(1, 0)  # bottom_field_pic_order_in_frame_present_flag
    bw.ue(0)  # num_slice_groups_minus1
    bw.ue(0)  # num_ref_idx_l0_default_active_minus1
    bw.ue(0)  # num_ref_idx_l1_default_active_minus1
    bw.u(1, 0)  # weighted_pred_flag
    bw.u(2, 0)  # weighted_bipred_idc
    bw.u(1, 0)  # pic_init_qp_minus26 sign
    bw.se(0)  # pic_init_qp_minus26
    bw.se(0)  # pic_init_qs_minus26
    bw.se(0)  # chroma_qp_index_offset
    bw.u(1, 1)  # deblocking_filter_control_present_flag
    bw.u(1, 0)  # constrained_intra_pred_flag
    bw.u(1, 0)  # redundant_pic_cnt_present_flag
    return bytes([0x68]) + bw.to_bytes_ep3()


def nalu(nal_type: int, body: bytes = b"\x11\x22\x33", nri: int = 0x40) -> bytes:
    return bytes([0x80 | nri | nal_type]) + body


def slice_nal(nal_type: int) -> bytes:
    return nalu(nal_type)


def stap_a(nals: list[bytes]) -> bytes:
    out = bytearray([0x78])  # NRI=3, type 24
    for nal in nals:
        out += len(nal).to_bytes(2, "big")
        out += nal
    return bytes(out)


def fu_a_fragments(nal: bytes, chunks: list[int]) -> list[bytes]:
    nal_type = nal[0] & 0x1F
    indicator = (nal[0] & 0xE0) | 28
    body = nal[1:]
    out: list[bytes] = []
    pos = 0
    for i, size in enumerate(chunks):
        part = body[pos : pos + size]
        pos += size
        fu_header = nal_type | (0x80 if i == 0 else 0) | (0x40 if i == len(chunks) - 1 else 0)
        out.append(bytes([indicator, fu_header]) + part)
    return out


def rtp_packet(
    payload: bytes,
    seq: int,
    timestamp: int,
    ssrc: int = 0x1234,
    pt: int = 96,
    marker: bool = False,
    csrcs: list[int] | None = None,
    extension: bytes | None = None,
    padding: int = 0,
) -> bytes:
    cc = len(csrcs or [])
    b0 = 0x80 | (0x20 if padding else 0) | (0x10 if extension else 0) | cc
    b1 = pt | (0x80 if marker else 0)
    head = struct.pack(">BBHII", b0, b1, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
    head += b"".join(struct.pack(">I", c) for c in csrcs or [])
    if extension:
        head += b"\x00\x01" + (len(extension) // 4).to_bytes(2, "big") + extension
    data = head + payload
    if padding:
        # the count byte is included in the padding (RFC 3550)
        data += bytes([0] * (padding - 1)) + bytes([padding])
    return data


def rtcp_sr(ssrc: int, ntp64: int, rtp_timestamp: int) -> bytes:
    return (
        struct.pack(">BBH", 0x80, 200, 6)
        + struct.pack(">I", ssrc)
        + struct.pack(">Q", ntp64)
        + struct.pack(">III", rtp_timestamp, 0, 0)
    )


def parse_sink_messages(buf: bytes) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    i = 0
    while i < len(buf):
        typ = buf[i : i + 1]
        length = int.from_bytes(buf[i + 1 : i + 5], "big")
        out.append((typ, buf[i + 5 : i + 5 + length]))
        i += 5 + length
    return out


def parse_f(body: bytes) -> tuple[int, int, list[bytes]]:
    flags = body[0]
    pts = int.from_bytes(body[1:9], "big")
    nals: list[bytes] = []
    i = 9
    while i < len(body):
        n = int.from_bytes(body[i : i + 4], "big")
        nals.append(body[i + 4 : i + 4 + n])
        i += 4 + n
    return flags, pts, nals


def parse_c(body: bytes) -> tuple[bytes, bytes]:
    n1 = int.from_bytes(body[0:2], "big")
    sps = body[2 : 2 + n1]
    n2 = int.from_bytes(body[2 + n1 : 4 + n1], "big")
    return sps, body[4 + n1 : 4 + n1 + n2]

from app import sps_size, strip_emulation_prevention
from helpers import build_pps, build_sps


def test_strip_emulation_prevention() -> None:
    assert strip_emulation_prevention(b"\x00\x00\x03\x01\x00\x00\x03\x02") == b"\x00\x00\x01\x00\x00\x02"
    assert strip_emulation_prevention(b"\x00\x00\x00") == b"\x00\x00\x00"  # 0x00 kept


def test_sps_baseline_no_crop() -> None:
    assert sps_size(build_sps(2, 2)) == (32, 32)
    assert sps_size(build_sps(40, 30)) == (640, 480)


def test_sps_with_crop() -> None:
    assert sps_size(build_sps(2, 2, crop=(2, 2, 2, 2))) == (24, 24)
    # 16*4=64 wide, crop left 1 right 3 -> 64 - 2*4 = 56
    assert sps_size(build_sps(4, 2, crop=(1, 3, 0, 2))) == (56, 28)


def test_sps_high_profile_with_scaling_lists() -> None:
    assert sps_size(build_sps(20, 15, profile=100, scaling_lists=True)) == (320, 240)


def test_sps_bad_input() -> None:
    assert sps_size(b"") is None
    assert sps_size(b"\x67\x42") is None
    assert sps_size(b"\x68\x42\x00\x1e\x01\x23") is None  # not an SPS
    assert sps_size(b"\x67\x42\x00\x1e") is None  # truncated bitstream


def test_pps_is_a_pps() -> None:
    pps = build_pps()
    assert pps[0] & 0x1F == 8

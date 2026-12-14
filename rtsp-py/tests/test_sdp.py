import base64

from app import parse_sdp, resolve_control
from helpers import build_pps, build_sps

SDP = (
    "v=0\r\n"
    "o=- 0 0 IN IP4 127.0.0.1\r\n"
    "s=No Name\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "t=0 0\r\n"
    "a=control:rtsp://cam.example/live/agg\r\n"
    "m=audio 0 RTP/AVP 0\r\n"
    "a=rtpmap:0 PCMU/8000\r\n"
    "a=control:audio\r\n"
    "m=video 0 RTP/AVP 96 97\r\n"
    "a=rtpmap:96 MP4V-ES/90000\r\n"
    "a=rtpmap:97 H264/90000\r\n"
    "a=fmtp:97 profile-level-id=4d001f;sprop-parameter-sets={sps},{pps}\r\n"
    "a=control:video\r\n"
    "m=video 0 RTP/AVP 98\r\n"
    "a=rtpmap:98 H264/90000\r\n"
    "a=control:video2\r\n"
)


def _sdp() -> str:
    sps = base64.b64encode(build_sps(2, 2)).decode()
    pps = base64.b64encode(build_pps()).decode()
    return SDP.format(sps=sps, pps=pps)


def test_picks_first_video_media_with_h264_90000() -> None:
    info = parse_sdp(_sdp())
    assert info is not None
    assert info.payload_type == 97
    assert info.control == "video"
    assert info.aggregate == "rtsp://cam.example/live/agg"
    assert (info.sps[0] & 0x1F) == 7
    assert (info.pps[0] & 0x1F) == 8


def test_no_h264_media_returns_none() -> None:
    assert parse_sdp("v=0\r\nm=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n") is None


def test_aggregate_none_when_no_session_control() -> None:
    info = parse_sdp(
        "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=1\r\n"
    )
    assert info is not None
    assert info.aggregate is None
    assert info.control == "trackID=1"
    assert info.sps is None and info.pps is None


def test_sprop_missing_ok() -> None:
    info = parse_sdp(
        "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
        "a=fmtp:96 profile-level-id=4d001f\r\n"
    )
    assert info is not None
    assert info.sps is None and info.pps is None


def test_resolve_control_cases() -> None:
    base = "rtsp://cam.example:554/base/session-123"
    assert resolve_control("*", base, "fb") == base
    assert resolve_control("rtsp://other/x", base, "fb") == "rtsp://other/x"
    # relative reference merges with the base's directory
    assert resolve_control("trackID=1", base, "fb") == "rtsp://cam.example:554/base/trackID=1"
    # base with a trailing slash keeps the directory
    assert resolve_control("sub/x", "rtsp://h/live/", "fb") == "rtsp://h/live/sub/x"

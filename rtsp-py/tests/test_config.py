import json

from app import load_cameras, parse_host_port


def write(tmp_path, entries) -> str:
    p = tmp_path / "cameras.json"
    p.write_text(json.dumps(entries), encoding="utf-8")
    return str(p)


def test_valid_cameras(tmp_path) -> None:
    path = write(
        tmp_path,
        [
            {"camera": "cam-1", "url": "rtsp://10.0.0.5:554/live/ch01", "username": "u", "password": "p"},
            {"camera": "cam-2", "url": "rtsp://host/path", "username": "", "password": ""},
        ],
    )
    cams = load_cameras(path)
    assert [c.name for c in cams] == ["cam-1", "cam-2"]
    assert cams[0].host == "10.0.0.5" and cams[0].port == 554
    assert cams[1].port == 554 and cams[1].username == "" and cams[1].password == ""


def test_rejects_bad_names_duplicates_and_urls(tmp_path) -> None:
    path = write(
        tmp_path,
        [
            {"camera": "Cam", "url": "rtsp://h/live"},
            {"camera": "ok", "url": "rtsp://h/live"},
            {"camera": "ok", "url": "rtsp://h2/live"},
            {"camera": "bad-name!!", "url": "rtsp://h/live"},
            {"camera": "rtsp-here", "url": "http://h/live"},
            {"camera": "very-long-name-very-long-name-very-long-name-xx", "url": "rtsp://h/live"},
        ],
    )
    cams = load_cameras(path)
    assert [c.name for c in cams] == ["ok"]


def test_missing_file(tmp_path) -> None:
    assert load_cameras(str(tmp_path / "nope.json")) == []
    assert load_cameras(None) == []


def test_parse_host_port() -> None:
    assert parse_host_port("rec:2222") == ("rec", 2222)
    assert parse_host_port("127.0.0.1:1") == ("127.0.0.1", 1)

"""End-to-end tests: server process, camera protocol, segment files."""

from __future__ import annotations

import random
import time
from pathlib import Path

import mp4lite
from testutil import (EPOCH, PPS, SPS, Server, config, frame, hello, msg,
                      open_stream, recv_eof, sample_au, seg_name, wait_for)


def frags_of(buf: bytes) -> list[dict]:
    """Parse moof+mdat pairs after the moov."""
    out: list[dict] = []
    tops = mp4lite.boxes(buf, 0, len(buf))
    for i, t in enumerate(tops):
        if t.typ == b"moof":
            assert tops[i + 1].typ == b"mdat"
            frag = mp4lite.parse_moof(buf, t)
            payload = buf[tops[i + 1].start + 8:tops[i + 1].end]
            out.append({"frag": frag, "payload": payload})
    return out


def samples_of(buf: bytes) -> list[bytes]:
    """The access units in file order."""
    out: list[bytes] = []
    for item in frags_of(buf):
        pos = 0
        for _dur, size, _fl in item["frag"]["samples"]:
            out.append(item["payload"][pos:pos + size])
            pos += size
        assert pos == len(item["payload"])
    return out


def test_structure_single_frame(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam1")
        c.sendall(frame(0, True))
        c.close()
        assert wait_for(lambda: srv.segs("cam1") ==
                        [seg_name(EPOCH, 0, 0, 3600)])
        buf = srv.read("cam1", srv.segs("cam1")[0])
        tops = [t.typ for t in mp4lite.boxes(buf, 0, len(buf))]
        assert tops == [b"ftyp", b"moov", b"moof", b"mdat"]
        m = mp4lite.parse_moov(buf, mp4lite.boxes(buf, 0, len(buf))[1])
        assert m["timescale"] == 90000
        assert m["mdhd_timescale"] == 90000
        assert m["track_id"] == 1
        assert m["handler"] == b"vide"
        assert m["width"] == 640 and m["height"] == 480
        assert m["sps"] == SPS and m["pps"] == PPS
        assert m["trex_track"] == 1
        fs = frags_of(buf)
        assert len(fs) == 1
        assert fs[0]["frag"]["seq"] == 1
        assert fs[0]["frag"]["tfdt"] == 0
        assert fs[0]["frag"]["count"] == 1
        assert not fs[0]["frag"]["samples"][0][2] & 0x01000000  # sync
        assert fs[0]["payload"] == sample_au(0)
    finally:
        srv.stop()


def test_multi_frame_sync_flags(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam2")
        pts = list(range(0, 10801, 3600))  # 0, 3600, 7200, 10800
        c.sendall(b"".join(frame(p, p == 0) for p in pts))
        c.close()
        assert wait_for(lambda: srv.segs("cam2") ==
                        [seg_name(EPOCH, 0, 10800, 3600)])
        buf = srv.read("cam2", srv.segs("cam2")[0])
        fs = frags_of(buf)
        all_samples = [s for f in fs for s in f["frag"]["samples"]]
        assert len(all_samples) == 4
        assert not all_samples[0][2] & 0x01000000
        for s in all_samples[1:]:
            assert s[2] & 0x01000000
        assert samples_of(buf) == [sample_au(p) for p in pts]
    finally:
        srv.stop()


def test_two_second_rule(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam3")
        pts1 = list(range(0, 176401, 3600))          # 49 frames, key at 0
        pts2 = list(range(180000, 216001, 3600))     # 11 frames, key at 180000
        c.sendall(b"".join(frame(p, p % 180000 == 0) for p in pts1 + pts2))
        c.close()
        want = [seg_name(EPOCH, 0, 176400, 3600),
                seg_name(EPOCH, 180000, 216000, 3600)]
        # seg 1: (176400+3600)/90 = 2000 ms; seg 2: (216000+3600-180000)/90 = 440
        assert want == [f"{EPOCH:013d}-2000.mp4",
                        f"{EPOCH + 2000:013d}-440.mp4"]
        assert wait_for(lambda: srv.segs("cam3") == want)
        b1 = srv.read("cam3", want[0])
        b2 = srv.read("cam3", want[1])
        assert samples_of(b1) == [sample_au(p) for p in pts1]
        assert samples_of(b2) == [sample_au(p) for p in pts2]
        # mfhd sequence numbers rise from 1 in each file
        assert [f["frag"]["seq"] for f in frags_of(b1)][0] == 1
        assert [f["frag"]["seq"] for f in frags_of(b2)][0] == 1
    finally:
        srv.stop()


def test_config_change(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam4")
        c.sendall(frame(0, True) + frame(3600, False) + frame(7200, False))
        sps2 = SPS + b"\x01"
        c.sendall(config(sps2))
        c.sendall(frame(10800, False) + frame(14400, False))  # not recorded
        c.sendall(frame(18000, True))
        c.close()
        want = [seg_name(EPOCH, 0, 7200, 3600), seg_name(EPOCH, 18000, 18000, 3600)]
        assert want == [f"{EPOCH:013d}-120.mp4",
                        f"{EPOCH + 200:013d}-40.mp4"]
        assert wait_for(lambda: srv.segs("cam4") == want)
        assert samples_of(srv.read("cam4", want[0])) == \
            [sample_au(p) for p in (0, 3600, 7200)]
        buf2 = srv.read("cam4", want[1])
        assert samples_of(buf2) == [sample_au(18000)]
        m = mp4lite.parse_moov(buf2, mp4lite.boxes(buf2, 0, len(buf2))[1])
        assert m["sps"] == sps2  # new config in the new segment
    finally:
        srv.stop()


def test_pts_rules(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam5")
        c.sendall(frame(0, True) + frame(3600, False) + frame(7200, False))
        c.sendall(frame(500000, False))       # > 5 s jump: ends the segment
        c.sendall(frame(503600, True) + frame(507200, False))  # new segment
        c.close()
        want = [seg_name(EPOCH, 0, 7200, 3600),
                seg_name(EPOCH, 503600, 507200, 3600)]
        assert want == [f"{EPOCH:013d}-120.mp4",
                        f"{EPOCH + 5595:013d}-80.mp4"]
        assert wait_for(lambda: srv.segs("cam5") == want)
        assert samples_of(srv.read("cam5", want[1])) == \
            [sample_au(503600), sample_au(507200)]
    finally:
        srv.stop()


def test_sixty_second_rule(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam6")
        pts = list(range(0, 5396401, 3600))   # ends at 59.96 s
        c.sendall(b"".join(frame(p, p == 0) for p in pts))
        c.close()
        assert wait_for(lambda: srv.segs("cam6") ==
                        [seg_name(EPOCH, 0, pts[-1], 3600)])
        assert srv.segs("cam6") == [f"{EPOCH:013d}-60000.mp4"]
        buf = srv.read("cam6", srv.segs("cam6")[0])
        assert len(samples_of(buf)) == len(pts)
    finally:
        srv.stop()


def test_malformed_closes_and_keeps(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam7")
        c.sendall(frame(0, True) + frame(3600, False))
        c.sendall(msg(b"X", b"junk"))  # unknown type ends the connection
        assert recv_eof(c)
        assert wait_for(lambda: srv.segs("cam7") ==
                        [seg_name(EPOCH, 0, 3600, 3600)])
    finally:
        srv.stop()


def test_frame_before_config_closes(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = srv.connect()
        c.sendall(hello("cam8") + frame(0, True))  # F before any C
        assert recv_eof(c)
        time.sleep(0.3)
        assert srv.segs("cam8") == []
    finally:
        srv.stop()


def test_second_hello_closes(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam9")
        c.sendall(frame(0, True) + hello("cam9"))
        assert recv_eof(c)
        assert wait_for(lambda: srv.segs("cam9") ==
                        [seg_name(EPOCH, 0, 0, 3600)])
    finally:
        srv.stop()


def test_body_too_long_closes(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam10")
        c.sendall(b"F" + (4 * 1024 * 1024 + 1).to_bytes(4, "big"))
        assert recv_eof(c)
    finally:
        srv.stop()


def test_replace_camera(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c1 = open_stream(srv, "cam11")
        c1.sendall(frame(0, True) + frame(3600, False))
        c2 = open_stream(srv, "cam11")
        assert recv_eof(c1)  # the old connection ends
        assert wait_for(lambda: srv.segs("cam11") ==
                        [seg_name(EPOCH, 0, 3600, 3600)])
        c2.sendall(frame(0, True))
        c2.close()
        assert wait_for(lambda: len(srv.segs("cam11")) == 2)
    finally:
        srv.stop()


def test_dot_file_then_named(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam12")
        c.sendall(frame(0, True) + frame(3600, False))
        time.sleep(1.3)  # let the flush loop write a fragment
        mid = srv.files("cam12")
        assert any(n.startswith(".") for n in mid)
        assert srv.segs("cam12") == []
        c.close()
        assert wait_for(lambda: srv.segs("cam12") ==
                        [seg_name(EPOCH, 0, 3600, 3600)])
        assert srv.files("cam12") == srv.segs("cam12")  # no dot files left
    finally:
        srv.stop()


def test_kill_recovery(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    pts = list(range(0, 356401, 3600))  # 100 frames, ~4 s of video
    try:
        c = open_stream(srv, "cam13")
        c.sendall(b"".join(frame(p, p == 0) for p in pts))
        time.sleep(2.3)  # frames were received > 1 s before the kill
        srv.kill()
        srv.start()  # restart: recovery must name the in-progress file
        names = srv.segs("cam13")
        assert len(names) == 1
        buf = srv.read("cam13", names[0])
        samples = samples_of(buf)
        # every frame except the last (whose next had not arrived) survives
        assert len(samples) == len(pts) - 1
        assert samples == [sample_au(p) for p in pts[:-1]]
        assert names[0] == seg_name(EPOCH, 0, pts[-2], 3600)
    finally:
        srv.stop()


def test_restart_accepts_fast(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam14")
        c.sendall(frame(0, True) + frame(3600, True))
        time.sleep(1.2)  # the first frame is durable; the tail is not
        srv.kill()
        t0 = time.time()
        srv.start()
        assert time.time() - t0 < 10  # listening well inside 10 s
        # recovery named the killed camera's segment before the port opened
        assert srv.segs("cam14") == [f"{EPOCH:013d}-40.mp4"]
        c2 = open_stream(srv, "cam14")
        c2.sendall(frame(7200, True))
        c2.close()
        assert wait_for(lambda: len(srv.segs("cam14")) == 2)
    finally:
        srv.stop()


def test_config_same_bytes_noop(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam15")
        c.sendall(frame(0, True) + config() + frame(3600, False))
        c.close()
        assert wait_for(lambda: srv.segs("cam15") ==
                        [seg_name(EPOCH, 0, 3600, 3600)])
        buf = srv.read("cam15", srv.segs("cam15")[0])
        assert len(samples_of(buf)) == 2  # one segment, no split
    finally:
        srv.stop()


def test_no_frames_before_keyframe(tmp_path: Path) -> None:
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam16")
        c.sendall(frame(0, False) + frame(3600, False) + frame(7200, True) +
                  frame(10800, False))
        c.close()
        assert wait_for(lambda: srv.segs("cam16") ==
                        [seg_name(EPOCH, 7200, 10800, 3600)])
        buf = srv.read("cam16", srv.segs("cam16")[0])
        assert samples_of(buf) == [sample_au(7200), sample_au(10800)]
    finally:
        srv.stop()


def test_cut_at_keyframes_25fps(tmp_path: Path) -> None:
    # 175 frames, key every 25: cut at the first key >= 2 s into a segment
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam17")
        pts = [i * 3600 for i in range(175)]
        c.sendall(b"".join(frame(p, i % 25 == 0) for i, p in enumerate(pts)))
        c.close()
        want = [f"{EPOCH:013d}-2000.mp4", f"{EPOCH + 2000:013d}-2000.mp4",
                f"{EPOCH + 4000:013d}-2000.mp4", f"{EPOCH + 6000:013d}-1000.mp4"]
        assert wait_for(lambda: srv.segs("cam17") == want)
        seen: list[bytes] = []
        for name in want:
            seen += samples_of(srv.read("cam17", name))
        assert seen == [sample_au(p) for p in pts]
    finally:
        srv.stop()


def test_exact_durations_random_pts(tmp_path: Path) -> None:
    # per-sample durations must be the exact pts gap to the next frame
    rnd = random.Random(7)
    pts = [123456789]
    for _ in range(59):
        pts.append(pts[-1] + rnd.choice([3600, 3000, 3003, 4500]))
    srv = Server(tmp_path)
    srv.start()
    try:
        c = open_stream(srv, "cam18")
        c.sendall(b"".join(frame(p, i % 25 == 0)
                           for i, p in enumerate(pts)))
        c.close()
        assert wait_for(lambda: srv.segs("cam18") != [])
        names = srv.segs("cam18")
        seen: list[bytes] = []
        durs: list[tuple[int, int]] = []  # (pts, dur) per sample in file order
        for name in names:
            buf = srv.read("cam18", name)
            for item in frags_of(buf):
                pos = 0
                for dur, size, _fl in item["frag"]["samples"]:
                    seen.append(item["payload"][pos:pos + size])
                    pos += size
                    durs.append((item["frag"], dur))
        assert seen == [sample_au(p) for p in pts]
        # every sample's duration is the gap to the next recorded frame,
        # the last is the previous gap
        gaps = [pts[i + 1] - pts[i] for i in range(len(pts) - 1)]
        flat = [d for _f, d in durs]
        assert flat[:len(gaps)] == gaps
        assert flat[-1] == gaps[-1]
    finally:
        srv.stop()


def test_realtime_kill(tmp_path: Path) -> None:
    # stream 25 fps in real time, keyframe each second, SIGKILL mid-stream
    srv = Server(tmp_path)
    srv.start()
    pts = [i * 3600 for i in range(25 * 3)]
    try:
        c = open_stream(srv, "cam19")
        t_send: dict[int, float] = {}
        for i, p in enumerate(pts[:60]):
            c.sendall(frame(p, i % 25 == 0))
            t_send[p] = time.time()
            time.sleep(0.04)
        srv.kill()
        srv.start()  # restart; recovery within 10 s of listening
        assert srv.files("cam19") == srv.segs("cam19")  # no dot files
        seen: list[bytes] = []
        for name in srv.segs("cam19"):
            seen += samples_of(srv.read("cam19", name))
        must = [p for p, t in t_send.items() if time.time() - t > 1.0]
        assert len(must) >= 40
        expected = [sample_au(p) for p in sorted(must)]
        assert seen[:len(expected)] == expected
        # a frame whose next had not arrived may be lost: seen is a prefix
        all_sent = [sample_au(p) for p in pts[:60]]
        assert all_sent[:len(seen)] == seen
        assert len(seen) >= len(expected)
    finally:
        srv.stop()

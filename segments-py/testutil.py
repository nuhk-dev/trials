"""Test helpers: camera-protocol client and server process management."""

from __future__ import annotations

import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

APP_PY = Path(__file__).resolve().parent / "app.py"
EPOCH = 1_700_000_000_000
SPS = bytes([0x67, 0x42, 0x00, 0x1F, 0x91])
PPS = bytes([0x68, 0xCE, 0x3C, 0x80])


def msg(t: bytes, body: bytes) -> bytes:
    return t + struct.pack(">I", len(body)) + body


def hello(cam: str, epoch: int = EPOCH, width: int = 640,
          height: int = 480) -> bytes:
    body = json.dumps({"camera": cam, "epoch": epoch, "width": width,
                       "height": height}).encode()
    return msg(b"H", body)


def config(sps: bytes = SPS, pps: bytes = PPS) -> bytes:
    body = (struct.pack(">H", len(sps)) + sps + struct.pack(">H", len(pps)) +
            pps)
    return msg(b"C", body)


def nal(pts: int, n: int = 40) -> bytes:
    return bytes([0x41]) + bytes((pts + i * 13) % 253 for i in range(n))


def frame(pts: int, key: bool, n: int = 40) -> bytes:
    unit = nal(pts, n)
    body = (bytes([1 if key else 0]) + struct.pack(">Q", pts) +
            struct.pack(">I", len(unit)) + unit)
    return msg(b"F", body)


def sample_au(pts: int, n: int = 40) -> bytes:
    """The access unit bytes of frame(pts): 4-byte NAL length + NAL."""
    unit = nal(pts, n)
    return struct.pack(">I", len(unit)) + unit


def seg_name(epoch: int, first_pts: int, last_pts: int, last_dur: int) -> str:
    start = epoch + first_pts // 90
    length = (last_pts + last_dur - first_pts) // 90
    return f"{start:013d}-{length}.mp4"


class Server:
    """Runs app.py as a subprocess on a free port."""

    def __init__(self, video_dir: Path) -> None:
        self.video_dir = Path(video_dir)
        self.proc: subprocess.Popen[bytes] | None = None
        self.port = 0

    def start(self) -> None:
        port = 0
        for _ in range(50):
            p = random.randint(20000, 45000)
            s = socket.socket()
            try:
                s.bind(("127.0.0.1", p))
                port = p
                s.close()
                break
            except OSError:
                s.close()
        assert port, "no free port found"
        self.port = port
        env = {k: v for k, v in os.environ.items() if k not in
               ("PORT", "VIDEO_DIR")}
        env["PORT"] = str(port)
        env["VIDEO_DIR"] = str(self.video_dir)
        self.proc = subprocess.Popen([sys.executable, str(APP_PY)], env=env,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = b""
                if self.proc.stderr is not None:
                    err = self.proc.stderr.read()
                raise AssertionError(
                    "server exited: " + err.decode("utf-8", "replace"))
            try:
                c = socket.create_connection(("127.0.0.1", port), 0.5)
                c.close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("server did not listen within 10 s")

    def kill(self) -> None:
        assert self.proc is not None
        self.proc.kill()
        self.proc.wait()

    def stop(self) -> None:
        assert self.proc is not None
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()

    def connect(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.port), 5)

    def segs(self, cam: str) -> list[str]:
        d = self.video_dir / cam
        if not d.is_dir():
            return []
        return sorted(p.name for p in d.iterdir()
                      if p.suffix == ".mp4" and not p.name.startswith("."))

    def files(self, cam: str) -> list[str]:
        d = self.video_dir / cam
        if not d.is_dir():
            return []
        return sorted(p.name for p in d.iterdir())

    def read(self, cam: str, name: str) -> bytes:
        return (self.video_dir / cam / name).read_bytes()


def wait_for(pred: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


def recv_eof(s: socket.socket, timeout: float = 5.0) -> bool:
    """True when the server closes the connection."""
    s.settimeout(timeout)
    try:
        return s.recv(1) == b""
    except socket.timeout:
        return False


def open_stream(srv: Server, cam: str,
                epoch: int = EPOCH) -> socket.socket:
    c = srv.connect()
    c.sendall(hello(cam, epoch) + config())
    return c

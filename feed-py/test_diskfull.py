"""Disk-full behaviour tests.

A real full filesystem cannot be created inside this sandbox, so a file-size
rlimit is used instead: writes that would extend a file past the limit fail
(just like they fail on a full disk), while reads keep working.  The hard
limit is left unlimited, so the in-process test can "free space" again by
raising the soft limit.
"""

from __future__ import annotations

import json
import os
import resource
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

APP = str(Path(__file__).resolve().parent)

BIG = "x" * 30000


class Resp:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self.body = body


def _request(
    port: int, method: str, path: str,
    body: Optional[dict[str, Any]] = None, timeout: float = 30.0,
) -> Resp:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return Resp(r.status, json.loads(r.read().decode("utf-8")))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return Resp(e.code, parsed)


class LimitedServerProc:
    """app.py running with RLIMIT_FSIZE set inside the child process."""

    def __init__(self, port: int, data_dir: str, limit: int, log_path: str) -> None:
        self.port = port
        self.log = open(log_path, "wb")
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = data_dir

        def _limits() -> None:  # runs in the child after fork
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

        self.proc = subprocess.Popen(
            [sys.executable, "app.py"], cwd=APP, env=env,
            stdout=self.log, stderr=self.log, preexec_fn=_limits,
        )
        deadline = time.monotonic() + 20.0
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("server did not start")
                time.sleep(0.05)

    def kill(self) -> None:
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait(timeout=10)

    def close_log(self) -> None:
        self.log.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _read_app_log(path: str) -> str:
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _fill_until_refused(port: int, max_tries: int = 3000) -> tuple[list[int], Any]:
    """PUT large changes (30 KB, key fk<i>) until one is not 200.

    Returns (acknowledged n list, first failing status-or-exception).
    """
    acked: list[int] = []
    for i in range(max_tries):
        body = json.dumps({"id": f"fk{i}", "data": BIG, "key": f"fk{i}"}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/put", data=body, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=20.0) as r:
                acked.append(json.loads(r.read().decode("utf-8"))["n"])
        except urllib.error.HTTPError as e:
            return acked, e.code
        except Exception as exc:  # connection reset, timeout, ...
            return acked, exc
    return acked, None


def _read_all(port: int, log_hint: str = "") -> list[dict[str, Any]]:
    """Page through /since until exhausted; every page must answer 200."""
    out: list[dict[str, Any]] = []
    n = 0
    while True:
        r = _request(port, "GET", f"/since?n={n}&limit=1000")
        assert r.status == 200, (
            f"since answered {r.status} while full; app log:\n"
            f"{_read_app_log(log_hint)[-2000:] if log_hint else ''}"
        )
        assert isinstance(r.body, dict)
        page = r.body["changes"]
        assert [c["n"] for c in page] == list(range(n + 1, n + 1 + len(page)))
        out.extend(page)
        if not page:
            assert r.body["last"] == n
            return out
        n += len(page)


def test_full_disk_507_reads_and_restart(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    port = _free_port()
    log_path = str(tmp_path / "app1.log")
    srv = LimitedServerProc(port, str(data_dir), 24 * 1024 * 1024, log_path)
    try:
        acked, fail = _fill_until_refused(port)
        assert len(acked) > 50, f"only {len(acked)} puts succeeded"
        assert fail == 507, f"first failing put was {fail!r} not 507"

        # Reading the whole feed must work while "full".
        changes = _read_all(port, log_path)
        assert len(changes) == len(acked)
        assert [c["n"] for c in changes] == list(range(1, len(acked) + 1))
    finally:
        srv.kill()
        srv.close_log()

    # Restart on the still-full disk must come up and answer reads.
    port2 = _free_port()
    log2 = str(tmp_path / "app2.log")
    srv2 = LimitedServerProc(port2, str(data_dir), 24 * 1024 * 1024, log2)
    try:
        changes = _read_all(port2, log2)
        assert len(changes) == len(acked), (
            f"feed lost changes on restart: {len(changes)} != {len(acked)}; "
            f"app log:\n{_read_app_log(log2)[-2000:]}"
        )
    finally:
        srv2.kill()
        srv2.close_log()


def test_space_returns_writes_resume_in_process(tmp_path: Path) -> None:
    """Feed level: writes fail while the size limit bites, reads keep
    working, and writes resume as soon as the limit is raised."""
    import app as appmod

    old_soft, old_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    old_sigxfsz = signal.getsignal(signal.SIGXFSZ)
    try:
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        feed = appmod.Feed(str(tmp_path / "feed.db"))
        assert feed.put("a", "hello", "k1") == 1

        resource.setrlimit(resource.RLIMIT_FSIZE, (6 * 1024 * 1024, old_hard))
        acked = 1
        failed = False
        for i in range(2000):
            try:
                feed.put(f"fk{i}", BIG, f"fk{i}")
                acked += 1
            except appmod.DiskFullError:
                failed = True
                break
        assert failed and acked > 20, f"acked={acked} failed={failed}"

        # Reads still work while "full".
        changes, last = feed.since(0, 1000, 0)
        assert last == acked and len(changes) == acked

        # Idempotent replay while full still answers with the original n.
        assert feed.put("a", "hello", "k1") == 1

        # "Free" the space: raising the soft limit to the hard limit is
        # always allowed.
        resource.setrlimit(resource.RLIMIT_FSIZE, (old_hard, old_hard))
        n = feed.put("after", "space back", "kback")
        assert n == acked + 1
        changes, last = feed.since(0, 2000, 0)
        assert last == n
        assert [c["n"] for c in changes] == list(range(1, n + 1))
    finally:
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (old_soft, old_hard))
        except Exception:
            pass
        signal.signal(signal.SIGXFSZ, old_sigxfsz)

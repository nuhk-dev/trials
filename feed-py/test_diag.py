"""Temporary: how do journal modes behave under RLIMIT_FSIZE?  Each mode in
its own tmp_path, child process under the cap, 8 x 30KB puts, report the
codes and file sizes.  Fails with the observations."""
from __future__ import annotations

import os
import resource
import signal
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

CHILD = r"""
import os, sqlite3, sys, signal
db, mode = sys.argv[1], sys.argv[2]
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
c = sqlite3.connect(db, isolation_level=None)
c.execute("PRAGMA journal_mode=" + mode)
c.execute("PRAGMA synchronous=FULL")
c.execute("CREATE TABLE IF NOT EXISTS t (n INTEGER PRIMARY KEY, d TEXT)")
codes = []
for i in range(8):
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT INTO t VALUES (?, ?)", (i, "y" * 30000))
        c.execute("COMMIT")
        codes.append(200)
    except sqlite3.Error as e:
        codes.append(f"{type(e).__name__}:{e}:{getattr(e, 'sqlite_errorcode', None)}")
        try:
            c.execute("ROLLBACK")
        except sqlite3.Error:
            pass
sizes = {f: os.path.getsize(os.path.join(os.path.dirname(db), f)) for f in os.listdir(os.path.dirname(db))}
print("RESULT", mode, codes, sizes, flush=True)
"""


def run(mode: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "feed.db")
        old = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024, old[1]))
        try:
            p = subprocess.run(
                [sys.executable, "-c", CHILD, db, mode],
                capture_output=True,
                text=True,
                timeout=60,
            )
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, old)
        out = p.stdout.strip() + "||rc=%d" % p.returncode + "||err=" + p.stderr.strip()[:200]
        sizes = {f.name: f.stat().st_size for f in Path(d).iterdir()}
        return f"{mode}: {out} final_files={sizes}"


def test_diag_journal_modes(tmp_path: Path) -> None:
    lines = [f"sqlite={sqlite3.sqlite_version}"]
    for mode in ("DELETE", "TRUNCATE", "PERSIST", "WAL", "MEMORY", "OFF"):
        lines.append(run(mode))
    pytest.fail("\n".join(lines))

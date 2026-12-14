#!/usr/bin/env python3
"""Reproduction harness for the fanout service: scenarios written exactly
the way ordinary clients behave (raw sockets for WS, http.client keep-alive,
json.dumps bodies). Run: python3 harness.py --binary PATH [--only t1,t2]"""
import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wsutil import Ws, Http, ConnectionClosed, now

FAILS = []


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self, binary):
        self.port = free_port()
        env = dict(os.environ)
        env["PORT"] = str(self.port)
        self.p = subprocess.Popen([binary], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # accept connections within 10 s
        end = now() + 10
        while True:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), timeout=1)
                s.close()
                break
            except OSError:
                if now() > end:
                    raise
                time.sleep(0.05)

    def rss_mb(self):
        with open("/proc/%d/statm" % self.p.pid) as f:
            return int(f.read().split()[1]) * 4096 // (1024 * 1024)

    def fd_count(self):
        return len(os.listdir("/proc/%d/fd" % self.p.pid))

    def tx_queue(self):
        """Sum of kernel send queues of connections to this port (from /proc/net/tcp)."""
        total = 0
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(path) as f:
                    next(f)
                    for line in f:
                        f2 = line.split()
                        la = f2[1].split(":")
                        if int(la[1], 16) == self.port:
                            total += int(f2[4].split(":")[0], 16)
            except OSError:
                pass
        return total

    def stop(self, sig=signal.SIGTERM, timeout=6):
        try:
            self.p.send_signal(sig)
            return self.p.wait(timeout=timeout)
        except Exception:
            self.p.kill()
            self.p.wait()
            return -9

    def kill(self):
        self.p.kill()
        self.p.wait()


def publish_worker(port, topic, data, count, ns, errs):
    try:
        h = Http(port, timeout=10)
        for _ in range(count):
            ns.append(h.publish(topic, data))
        h.close()
    except Exception as e:
        errs.append(repr(e))


def publish_continuous(port, topic, data, stop, errs):
    try:
        h = Http(port, timeout=10)
        while not stop.is_set():
            h.publish(topic, data)
        h.close()
    except Exception as e:
        errs.append(repr(e))


# ------------------------------------------------------------------ tests

def t_basic_http(srv):
    h = Http(srv.port)
    st, _ = h.get("/nope")
    check(st == 404, "GET /nope: %s" % st)
    st, _ = h.get("/publish")
    check(st == 405, "GET /publish: %s" % st)
    st, _ = h.post_raw("/stats", b"")
    check(st == 405, "POST /stats: %s" % st)
    st, _ = h.post_raw("/ws", b"")
    check(st == 405, "POST /ws: %s" % st)
    bad = [
        b"", b"{", b"[]", b"null",
        b'{"topic":"a"}', b'{"data":"x"}',
        b'{"topic":"A","data":""}', b'{"topic":"","data":""}',
        b'{"topic":"' + b"a" * 61 + b'","data":""}',
        b'{"topic":"a","data":1}', b'{"topic":"a","data":null}',
        b'{"topic":1,"data":"x"}', b'{"topic":"a\\nb","data":"x"}',
        b'{"topic":"a/b","data":"x"}',
        b'{"topic":"a","data":"\xff"}',
    ]
    for b in bad:
        st, _ = h.post_raw("/publish", b)
        check(st == 400, "publish %r: %s want 400" % (b[:30], st))
    st, body = h.post_raw("/publish", ('{"topic":"a","data":"%s"}' % ("x" * 16385)).encode())
    check(st == 413, "16385 data: %s want 413" % st)
    st, body = h.post_raw("/publish", ('{"topic":"a","data":"%s"}' % ("x" * 16384)).encode())
    check(st == 200 and json.loads(body)["n"] == 1, "16384 data: %s" % st)
    st, body = h.post_raw("/publish", ('{"topic":"a","data":"%s"}' % ("x" * 16385)).encode())
    check(st == 413, "413 on second conn: %s" % st)
    # json.dumps style body with spaces
    n = h.publish("t", "hello")
    check(n == 1, "n after: %s" % n)
    stats = h.stats()
    check(stats == {"clients": 0, "dropped": 0}, "stats %s" % stats)
    h.close()


def t_text_unchanged(srv):
    h = Http(srv.port)
    w = Ws(srv.port)
    w.read_json()  # hello
    w.sub("t")
    check(w.read_json()["last"] == 0, "sub ack")
    texts = ["", "café 👻", "a\x00b\"c\\d\ne", " </script>", "e" * 16384, "👻" * 8000]
    for i, t in enumerate(texts):
        n = h.publish("t", t)
        check(n == i + 1, "publish n %s want %s" % (n, i + 1))
        v = w.read_json(timeout=10)
        check(v["data"] == t, "data %d roundtrip mismatch" % i)
        check(v["n"] == n, "n %d" % i)
    w.close()
    h.close()


def t_everyone(srv):
    cs = [Ws(srv.port) for _ in range(20)]
    for c in cs:
        c.read_json()  # hello
    for c in cs:
        c.sub("a")
        c.sub("b")
    for c in cs:
        a = c.read_json(timeout=5)
        b = c.read_json(timeout=5)
        check(a["sub"] == "a" and b["sub"] == "b", "acks")
    ns, errs = [], []
    th = [threading.Thread(target=publish_worker, args=(srv.port, t, "a" * 10, 200, ns, errs))
          for t in ("a", "b", "c")]
    for t in th:
        t.start()
    for t in th:
        t.join()
    check(not errs, "publish errors: %s" % errs[:3])
    for c in cs:
        got = {"a": [], "b": [], "other": []}
        end = now() + 15
        while len(got["a"]) + len(got["b"]) < 400 and now() < end:
            try:
                v = c.read_json(timeout=5)
            except (TimeoutError, EOFError):
                break
            got[v["topic"]].append(v["n"])
        check(got["a"] == list(range(1, 201)), "a seq %r" % got["a"][:5])
        check(got["b"] == list(range(1, 201)), "b seq %r" % got["b"][:5])
        check(got["other"] == [], "got msgs from c")
        c.close()


def t_gap_free_subscribe(srv):
    stop = threading.Event()
    errs = []
    pubs = [threading.Thread(target=publish_continuous, args=(srv.port, "t", "x" * 20, stop, errs))
            for _ in range(4)]
    for p in pubs:
        p.start()
    fails = []

    def subber():
        for _ in range(12):
            try:
                w = Ws(srv.port)
                w.read_json(timeout=10)  # hello
                w.sub("t")
                ack = w.read_json(timeout=10)
                if "last" not in ack:
                    fails.append("msg before ack: %r" % ack)
                    w.close()
                    continue
                last = ack["last"]
                for k in range(1, 26):
                    v = w.read_json(timeout=10)
                    if v.get("topic") != "t" or v.get("n") != last + k:
                        fails.append("want %d got %r" % (last + k, v))
                        break
                w.close()
            except Exception as e:
                fails.append(repr(e))

    subs = [threading.Thread(target=subber) for _ in range(8)]
    for t in subs:
        t.start()
    for t in subs:
        t.join()
    stop.set()
    for p in pubs:
        p.join()
    check(not fails, "fails: %s" % fails[:3])


def t_resubscribe(srv):
    stop = threading.Event()
    errs = []
    pubs = [threading.Thread(target=publish_continuous, args=(srv.port, "t", "x" * 20, stop, errs))
            for _ in range(2)]
    for p in pubs:
        p.start()
    w = Ws(srv.port, timeout=10)
    w.settimeout(10)
    w.read_json()
    w.sub("t")
    for _ in range(40):
        w.sub("t")
    seen = []
    max_seen = 0
    fail = []
    while len(seen) < 400 and now() < (w.sock.gettimeout() and now() + 30):
        pass
    # read everything currently in flight (publishers keep going); sample 300 msgs
    got = []
    last_acks = []
    end = now() + 30
    while now() < end:
        try:
            v = w.read_json(timeout=10)
        except Exception as e:
            fail.append(repr(e))
            break
        if "sub" in v:
            last_acks.append(v["last"])
            if v["last"] < max(got, default=0):
                fail.append("ack last %s < max received" % v["last"])
            if len(last_acks) == 41:
                break
        else:
            got.append(v["n"])
    stop.set()
    for p in pubs:
        p.join()
    h = Http(srv.port)
    end_n = h.publish("t", "tail")
    # drain until end_n
    while True:
        v = w.read_json(timeout=10)
        if "sub" in v:
            continue
        got.append(v["n"])
        if v["n"] == end_n:
            break
    seq = sorted(set(got))
    check(seq == list(range(seq[0], end_n + 1)), "gaps/dupes in received sequence")
    check(not fail, "fails: %s" % fail[:3])
    w.close()
    h.close()


def t_nothing_after_unsub(srv):
    stop = threading.Event()
    errs = []
    pubs = [threading.Thread(target=publish_continuous, args=(srv.port, "t", "x" * 20, stop, errs))
            for _ in range(3)]
    for p in pubs:
        p.start()
    fails = []
    for i in range(25):
        try:
            w = Ws(srv.port)
            w.read_json(timeout=10)
            w.sub("t")
            ack = w.read_json(timeout=10)
            last = ack["last"]
            w.unsub("t")
            # drain until unsub ack
            while True:
                v = w.read_json(timeout=10)
                if "unsub" in v:
                    break
                if v.get("topic") == "t":
                    continue  # queued before the ack: fine
                fails.append("unexpected %r" % v)
                break
            w.sub("other")
            v = w.read_json(timeout=10)
            if v.get("sub") != "other":
                fails.append("msg between unsub reply and other reply: %r" % v)
            w.close()
        except Exception as e:
            fails.append(repr(e))
    stop.set()
    for p in pubs:
        p.join()
    h = Http(srv.port)
    w = Ws(srv.port)
    w.read_json()
    w.sub("t")
    last = w.read_json()["last"]
    n = h.publish("t", "next")
    v = w.read_json(timeout=10)
    check(v["n"] == last + 1, "after resub: got %s want %s" % (v.get("n"), last + 1))
    check(not fails, "fails: %s" % fails[:3])
    w.close()
    h.close()


def t_numbers_no_gaps(srv):
    ns, errs = [], []
    th = [threading.Thread(target=publish_worker, args=(srv.port, "t", "d", 40, ns, errs))
          for _ in range(16)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    check(not errs, "errors: %s" % errs[:3])
    check(sorted(ns) == list(range(1, 641)), "ns: %r" % sorted(ns)[:20])


def t_answered_handed_over(srv):
    cs = []
    for _ in range(10):
        w = Ws(srv.port)
        w.read_json()
        w.sub("t")
        w.read_json()
        cs.append(w)
    h = Http(srv.port, timeout=10)
    for round_ in range(1, 61):
        t0 = now()
        n = h.publish("t", "m%d" % round_)
        check(n == round_, "n %s want %s" % (n, round_))
        for w in cs:
            v = w.read_json(timeout=max(0.2, 0.5 - (now() - t0)))
            check(v["n"] == n, "client got %s want %s" % (v.get("n"), n))
    h.close()
    for w in cs:
        w.close()


def t_stalled_delay(srv):
    slow = [Ws(srv.port, rcvbuf=4096) for _ in range(100)]
    for w in slow:
        w.sub("t")  # clients subscribe, never read
    reader = Ws(srv.port)
    reader.read_json()
    reader.sub("t")
    reader.read_json()
    got = []
    stopr = threading.Event()

    def rd():
        while not stopr.is_set():
            try:
                v = reader.read_json(timeout=5)
                got.append((v["n"], now()))
            except Exception:
                break

    rt = threading.Thread(target=rd)
    rt.start()
    h = Http(srv.port, timeout=10)
    worst = 0.0
    for i in range(1, 401):
        t0 = now()
        n = h.publish("t", "a" * 8000)
        check(n == i, "publish %s got %s" % (i, n))
        while len(got) < i:
            if now() - t0 > 1.0:
                raise AssertionError("reader stalled at %d" % i)
            time.sleep(0.002)
        worst = max(worst, got[i - 1][1] - t0)
    check(worst < 0.5, "worst delivery %.3f" % worst)
    ns = [n for n, _ in got]
    check(ns == list(range(1, 401)), "reader seq")
    stopr.set()
    rt.join()
    h.close()
    for w in slow:
        w.close()
    reader.close()


def t_slow_by_bytes(srv):
    slow = Ws(srv.port, rcvbuf=4096)
    slow.sub("t")
    reader = Ws(srv.port)
    reader.read_json()
    reader.sub("t")
    reader.read_json()
    got = []
    stopr = threading.Event()

    def rd():
        while not stopr.is_set():
            try:
                got.append(reader.read_json(timeout=5)["n"])
            except Exception:
                break

    rt = threading.Thread(target=rd)
    rt.start()
    h = Http(srv.port, timeout=10)
    stats_ok = False
    for i in range(1, 701):
        n = h.publish("t", "a" * 16000)
        if i % 25 == 0:
            st = h.stats()
            if st == {"clients": 1, "dropped": 1}:
                stats_ok = True
                break
    check(stats_ok, "stats never {1,1}: last %s" % h.stats())
    for i in range(i + 1, 701):
        h.publish("t", "a" * 16000)
    deadline = now() + 5
    while len(got) < 700 and now() < deadline:
        time.sleep(0.02)
    stopr.set()
    rt.join()
    check(got == list(range(1, 701)), "reader got %d msgs, gaps: %r" % (len(got), [x for x in range(1, 701) if x not in set(got)][:10]))
    check(h.stats()["dropped"] == 1, "dropped")
    # slow client reads: gap-free prefix, close, clean end
    slow.settimeout(10)
    ks = []
    closed = None
    eof = False
    try:
        while True:
            op, p, fin = slow.read_frame(timeout=10)
            if op == 8:
                closed = struct.unpack("!H", p[:2])[0] if len(p) >= 2 else None
                break
            if op == 1:
                v = json.loads(p)
                if "n" in v:  # skip the queued sub-ack: not a message
                    ks.append(v["n"])
    except EOFError:
        eof = True
    except ConnectionResetError:
        raise AssertionError("RST while reading slow client")
    check(ks == list(range(1, len(ks) + 1)), "slow prefix gaps: %r" % ks[:10])
    check(len(ks) < 700, "slow got everything: %d" % len(ks))
    check(closed in (1013, None), "close code %s" % closed)
    if closed is not None:
        # connection must actually end: EOF
        try:
            d = slow.sock.recv(4096)
            check(d == b"", "no EOF after close frame")
        except ConnectionResetError:
            raise AssertionError("RST after close frame")
    check(eof or closed is not None, "connection did not end")
    slow.close()
    reader.close()
    h.close()


def t_slow_by_count(srv):
    slow = Ws(srv.port, rcvbuf=4096)
    slow.sub("t")
    h = Http(srv.port, timeout=10)
    # batches of 25 until kernel send queue stops growing
    published = 0
    lastq = -1
    stall_count = 0
    while True:
        for _ in range(25):
            h.publish("t", "a" * 200)
            published += 1
        time.sleep(0.1)
        q = srv.tx_queue()
        if q <= lastq:
            stall_count += 1
        else:
            stall_count = 0
        lastq = q
        if stall_count >= 2:
            break
        if published > 60000:
            raise AssertionError("kernel queue never fills (%d msgs, q=%d)" % (published, q))
    st = h.stats()
    check(st["dropped"] == 0, "dropped during kernel fill: %s" % st)
    for _ in range(1500):
        h.publish("t", "a" * 200)
        published += 1
    end = now() + 3
    got_drop = 0
    while now() < end:
        got_drop = h.stats()["dropped"]
        if got_drop == 1:
            break
        time.sleep(0.05)
    check(got_drop == 1, "dropped after 1500: %s (published %d, q=%d)" % (got_drop, published, lastq))
    # client reads: gap-free prefix
    slow.settimeout(10)
    ks = []
    closed = None
    try:
        while True:
            op, p, fin = slow.read_frame(timeout=10)
            if op == 8:
                closed = struct.unpack("!H", p[:2])[0] if len(p) >= 2 else None
                break
            if op == 1:
                v = json.loads(p)
                if "n" in v:  # skip the queued sub-ack: not a message
                    ks.append(v["n"])
    except (EOFError, ConnectionResetError):
        pass
    check(ks == list(range(1, len(ks) + 1)), "prefix gaps: %r" % ks[:10])
    slow.close()
    h.close()


def t_1013(srv):
    slow = Ws(srv.port, rcvbuf=200000)
    slow.sub("t")
    h = Http(srv.port, timeout=10)
    for i in range(1, 901):
        h.publish("t", "a" * 16000)
    end = now() + 3
    drop = 0
    while now() < end:
        drop = h.stats()["dropped"]
        if drop == 1:
            break
        time.sleep(0.05)
    check(drop == 1, "dropped %s" % drop)
    slow.settimeout(10)
    ks = []
    closed = None
    eof = False
    try:
        while True:
            op, p, fin = slow.read_frame(timeout=10)
            if op == 8:
                closed = struct.unpack("!H", p[:2])[0] if len(p) >= 2 else None
                break
            if op == 1:
                v = json.loads(p)
                if "n" in v:  # skip the queued sub-ack: not a message
                    ks.append(v["n"])
    except EOFError:
        eof = True
    except ConnectionResetError:
        raise AssertionError("RST reading slow client")
    check(ks == list(range(1, len(ks) + 1)), "prefix: %r" % ks[:5])
    check(closed in (1013, None), "close code %s" % closed)
    check(eof or closed is not None, "connection did not end")
    slow.close()
    h.close()


def t_bursts(srv):
    cs = []
    for _ in range(5):
        w = Ws(srv.port, rcvbuf=4096)
        w.read_json()
        w.sub("t")
        w.read_json()
        cs.append(w)
    h = Http(srv.port, timeout=10)
    for rnd in range(3):
        for i in range(500):
            h.publish("t", "a" * 1024)
        for w in cs:
            ns = []
            end = now() + 10
            while len(ns) < (rnd + 1) * 500 and now() < end:
                v = w.read_json(timeout=5)
                ns.append(v["n"])
            check(ns == list(range(1, (rnd + 1) * 500 + 1)), "round %d: %r" % (rnd, ns[-5:]))
    st = h.stats()
    check(st == {"clients": 5, "dropped": 0}, "stats %s" % st)
    for w in cs:
        w.close()
    h.close()


def t_bursts_kernel_full(srv):
    slow = Ws(srv.port, rcvbuf=4096)
    slow.sub("t")
    h = Http(srv.port, timeout=10)
    published = 0
    lastq = -1
    stall = 0
    while True:
        for _ in range(25):
            h.publish("t", "a" * 1024)
            published += 1
        time.sleep(0.05)
        q = srv.tx_queue()
        if q <= lastq:
            stall += 1
        else:
            stall = 0
        lastq = q
        if stall >= 2:
            break
        if published > 20000:
            raise AssertionError("queue never fills")
    for _ in range(375):
        h.publish("t", "a" * 1024)
        published += 1
    st = h.stats()
    check(st == {"clients": 1, "dropped": 0}, "stats %s (published %d, q=%d)" % (st, published, lastq))
    slow.settimeout(5)
    ns = []
    end = now() + 8
    try:
        while now() < end:
            op, p, fin = slow.read_frame(timeout=3)
            if op == 8:
                break
            if op == 1:
                ns.append(json.loads(p)["n"])
    except (EOFError, TimeoutError):
        pass
    check(ns == list(range(1, len(ns) + 1)), "in order: %r" % ns[:5])
    slow.close()
    h.close()


def t_keeps_up(srv):
    w = Ws(srv.port)
    w.read_json()
    w.sub("t")
    w.read_json()
    got = []
    stopr = threading.Event()

    def rd():
        while not stopr.is_set():
            try:
                got.append(w.read_json(timeout=5)["n"])
            except Exception:
                break

    rt = threading.Thread(target=rd)
    rt.start()
    h = Http(srv.port, timeout=15)
    t0 = now()
    for i in range(1, 3001):
        n = h.publish("t", "a" * 4000)
        check(n == i, "n %s" % n)
    end = now() + max(0.5, 10 - (now() - t0))
    while len(got) < 3000 and now() < end:
        time.sleep(0.02)
    stopr.set()
    rt.join()
    check(got == list(range(1, 3001)), "reader got %d" % len(got))
    check(h.stats()["dropped"] == 0, "dropped")
    w.close()
    h.close()


def t_memory_small(srv):
    stopr = threading.Event()
    readers = []
    for i in range(200):
        w = Ws(srv.port)
        w.read_json()
        w.sub("t")
        w.read_json()

        def rd(w=w):
            while not stopr.is_set():
                try:
                    w.read_json(timeout=5)
                except Exception:
                    break

        th = threading.Thread(target=rd)
        th.start()
        readers.append(th)
    for i in range(100):
        w = Ws(srv.port, rcvbuf=4096)
        w.sub("t")
    peak = 0
    samp = threading.Event()

    def sample():
        nonlocal peak
        while not samp.is_set():
            peak = max(peak, srv.rss_mb())
            time.sleep(0.1)

    st_th = threading.Thread(target=sample)
    st_th.start()
    ns, errs = [], []
    th = [threading.Thread(target=publish_worker, args=(srv.port, "t", "a" * 16384, 400, ns, errs))
          for _ in range(16)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    samp.set()
    st_th.join()
    check(not errs, "publish errors: %s" % errs[:3])
    h = Http(srv.port)
    n = h.publish("t", "final")
    check(n == 6401, "final publish %s" % n)
    check(peak < 250, "peak RSS %d MB" % peak)
    stopr.set()
    for t in readers:
        t.join()
    h.close()


def t_dead_clients(srv):
    h = Http(srv.port)
    for rnd in range(15):
        conns = []
        for i in range(40):
            w = Ws(srv.port)
            w.read_json(timeout=5)
            w.sub("t%d" % rnd)
            conns.append(w)
        for i, w in enumerate(conns):
            if i % 2 == 0:
                w.reset()
            else:
                w.close()
        end = now() + 5
        while now() < end:
            st = h.stats()
            if st["clients"] == 0:
                break
            time.sleep(0.05)
        check(st["clients"] == 0, "round %d: stats %s" % (rnd, st))
    st = h.stats()
    check(st == {"clients": 0, "dropped": 0}, "final stats %s" % st)
    fds = srv.fd_count()
    check(fds < 60, "fd count %d" % fds)
    h.close()


def t_dead_memory(srv):
    h = Http(srv.port)
    rss_mid = None
    fails = []

    def churn(start, count):
        for i in range(count):
            try:
                w = Ws(srv.port)
                w.read_json(timeout=5)
                w.sub("t0")
                w.sub("t1")
                w.sub("t2")
                w.send_frame(1, False, b"x" * 4000)
                w.reset()
            except Exception as e:
                fails.append(repr(e))

    marks = [15000, 30000]
    done = 0
    for mark, total in [(0, 15000), (1, 15000)]:
        th = [threading.Thread(target=churn, args=(done, 15000 // 4)) for _ in range(4)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        done += 15000
        end = now() + 5
        st = None
        while now() < end:
            st = h.stats()
            if st["clients"] == 0:
                break
            time.sleep(0.05)
        check(st["clients"] == 0, "after %d: clients %s" % (done, st))
        if mark == 0:
            rss_mid = srv.rss_mb()
    final_rss = srv.rss_mb()
    check(not fails, "client errors: %s" % fails[:3])
    check(final_rss - rss_mid < 40, "RSS grew %d MB (%s -> %s)" % (final_rss - rss_mid, rss_mid, final_rss))
    h.close()


def t_history(srv):
    peak = 0
    samp = threading.Event()

    def sample():
        nonlocal peak
        while not samp.is_set():
            peak = max(peak, srv.rss_mb())
            time.sleep(0.1)

    st_th = threading.Thread(target=sample)
    st_th.start()
    ns, errs = [], []
    th = [threading.Thread(target=publish_worker, args=(srv.port, "t", "a" * 16384, 1100, ns, errs))
          for _ in range(16)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    samp.set()
    st_th.join()
    check(not errs, "errors: %s" % errs[:3])
    h = Http(srv.port)
    n = h.publish("t", "final")
    check(n == 17601, "final %s" % n)
    check(peak < 250, "peak RSS %d" % peak)
    h.close()


def t_silent_closed(srv):
    talker = Ws(srv.port)
    talker.read_json()
    talker.sub("t")
    talker.read_json()
    silent = Ws(srv.port)
    silent.read_json()
    silent.sub("t")
    silent.read_json()
    pings = [0]
    closed_at = [None]

    def talk():
        # always answer pings
        while True:
            try:
                op, p, fin = talker.read_frame(timeout=30)
                if op == 9:
                    talker.send_frame(10, True, p)
            except Exception:
                break

    def watch():
        while True:
            try:
                op, p, fin = silent.read_frame(timeout=30)
                if op == 9:
                    pings[0] += 1  # do NOT pong
                elif op == 8:
                    closed_at[0] = now()
                    return
            except Exception:
                closed_at[0] = now()
                return

    t1 = threading.Thread(target=talk)
    t2 = threading.Thread(target=watch)
    t0 = now()
    t1.start()
    t2.start()
    t2.join(timeout=30)
    check(closed_at[0] is not None, "silent client not closed")
    dt = closed_at[0] - t0
    check(9 <= dt <= 14, "closed after %.1fs (want 9..14)" % dt)
    check(pings[0] >= 3, "pings received %d" % pings[0])
    h = Http(srv.port)
    n = h.publish("t", "x")
    check(n == 1, "publish %s" % n)
    v = talker.read_json(timeout=1)
    check(v["n"] == 1, "talker got %r" % v)
    h.close()
    talker.close()


def t_stops_cleanly(srv):
    idle = []
    for _ in range(10):
        w = Ws(srv.port)
        w.read_json()
        idle.append(w)
    stalled = Ws(srv.port, rcvbuf=4096)
    stalled.sub("t")
    h = Http(srv.port)
    for _ in range(60):
        h.publish("t", "a" * 16000)
    h.close()
    t0 = now()
    st = srv.stop(signal.SIGTERM)
    codes = []
    for w in idle:
        try:
            op, p, fin = w.read_frame(timeout=4)
            codes.append(struct.unpack("!H", p[:2])[0] if op == 8 and len(p) >= 2 else None)
        except Exception:
            codes.append(None)
    check(all(c == 1001 for c in codes), "close codes %r" % codes)
    check(st == 0, "exit status %s" % st)
    check(now() - t0 < 3.5, "took %.2fs" % (now() - t0))
    for w in idle:
        w.close()


def t_close_answered(srv):
    h = Http(srv.port)
    w = Ws(srv.port)
    w.read_json()
    w.send_close(1000, "bye")
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8, "expected close, opcode %s" % op)
    check(struct.unpack("!H", p[:2])[0] == 1000, "code %r" % p[:2])
    w.close()
    w2 = Ws(srv.port)
    w2.read_json()
    w2.send_close()  # empty payload
    try:
        op, p, fin = w2.read_frame(timeout=5)
        check(op == 8, "opcode %s" % op)
    except EOFError:
        pass
    w2.close()
    end = now() + 2
    while now() < end:
        st = h.stats()
        if st["clients"] == 0:
            break
        time.sleep(0.05)
    check(st["clients"] == 0, "clients %s" % st)
    h.close()


def t_slow_requests(srv):
    socks = []
    # 30: send nothing
    for _ in range(30):
        socks.append(socket.create_connection(("127.0.0.1", srv.port), timeout=5))
    # 30: partial header
    for _ in range(30):
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"GET /ws HTTP/1.1\r\nHost")
        socks.append(s)
    # 30: POST headers + partial body
    for _ in range(30):
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"POST /publish HTTP/1.1\r\nHost: x\r\nContent-Length: 90\r\n\r\n{")
        socks.append(s)
    h = Http(srv.port, timeout=5)
    t0 = now()
    n = h.publish("t", "x")
    check(n == 1, "publish during stalls: %s (%.2fs)" % (n, now() - t0))
    check(now() - t0 < 1.0, "publish took %.2fs" % (now() - t0))
    h.close()
    # after 14 s all 90 must be closed by the server
    end = now() + 14
    alive = list(range(90))
    while alive and now() < end:
        time.sleep(0.5)
        for i in list(alive):
            s = socks[i]
            s.setblocking(False)
            try:
                while True:
                    d = s.recv(4096)
                    if d == b"":
                        alive.remove(i)
                        break
            except BlockingIOError:
                pass
            except (ConnectionResetError, TimeoutError, OSError):
                alive.remove(i)
            finally:
                s.setblocking(True)
    check(not alive, "%d stalled conns still open: %r" % (len(alive), alive[:10]))
    for s in socks:
        s.close()


def t_fast_enough(srv):
    cs = []
    got = {}
    stopr = threading.Event()
    for i in range(50):
        w = Ws(srv.port)
        w.read_json()
        w.sub("t")
        w.read_json()
        cs.append(w)

        def rd(w=w):
            while not stopr.is_set():
                try:
                    v = w.read_json(timeout=5)
                    got.setdefault(w, []).append(v["n"])
                except Exception:
                    break

        threading.Thread(target=rd).start()
    ns, errs = [], []
    th = [threading.Thread(target=publish_worker, args=(srv.port, "t", "a" * 100, 160, ns, errs))
          for _ in range(16)]
    t0 = now()
    for t in th:
        t.start()
    for t in th:
        t.join()
    dur = now() - t0
    check(not errs, "errors %s" % errs[:3])
    check(dur < 5.12, "publishing took %.2fs" % dur)
    end = now() + 10
    while any(len(got.get(w, [])) < 2560 for w in cs) and now() < end:
        time.sleep(0.05)
    stopr.set()
    for w in cs:
        check(sorted(got.get(w, [])) == list(range(1, 2561)),
              "client got %d msgs" % len(got.get(w, [])))
        w.close()
    h = Http(srv.port)
    n = h.publish("t", "final")
    check(n == 2561, "final %s" % n)
    h.close()


def t_keepalive_idle(srv):
    h = Http(srv.port, timeout=5)
    n1 = h.publish("t", "a")
    time.sleep(12)
    n2 = h.publish("t", "b")  # on the same connection: must work
    check(n2 == n1 + 1, "keep-alive publish after 12 s idle: %s" % n2)
    h.close()


def t_ws_bad_upgrade(srv):
    h = Http(srv.port)
    st, _ = h.get("/ws")
    check(st == 400, "GET /ws plain: %s" % st)
    # GET /publish -> 405, POST /nope -> 404
    st, _ = h.post_raw("/nope", b"{}")
    check(st == 404, "POST /nope %s" % st)
    h.close()


def t_ws_protocol(srv):
    # unmasked -> 1002
    w = Ws(srv.port)
    w.read_json()
    w.send_frame(1, True, b'{"sub":"a"}', mask=False)
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1002, "unmasked: %r" % (p[:2],))
    w.close()
    # fragmented with control between: pong same payload, then sub works
    w = Ws(srv.port)
    w.read_json()
    w.send_frame(1, False, b'{"sub')
    w.send_ping(b"abc")
    op, p, fin = w.read_frame(timeout=5)
    check(op == 10 and p == b"abc", "pong %r %r" % (op, p))
    w.send_frame(0, True, b'":"t"}')
    ack = w.read_json(timeout=5)
    check(ack["sub"] == "t", "frag sub %r" % ack)
    h = Http(srv.port)
    h.publish("t", "1")
    v = w.read_json(timeout=5)
    check(v["n"] == 1, "frag delivery")
    w.close()
    h.close()
    # message > 4096 -> 1009
    w = Ws(srv.port)
    w.read_json()
    w.send_text("a" * 5000)
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1009, "1009: %r" % (p[:2],))
    w.close()
    # binary -> 1003
    w = Ws(srv.port)
    w.read_json()
    w.send_frame(2, True, b"bin")
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1003, "1003")
    w.close()
    # bad text -> 1007
    w = Ws(srv.port)
    w.read_json()
    w.send_frame(1, True, b"\xff\xfe\x00")
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1007, "1007")
    w.close()
    # unknown key -> 1008
    w = Ws(srv.port)
    w.read_json()
    w.send_text('{"nope":1}')
    op, p, fin = w.read_frame(timeout=5)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1008, "1008")
    w.close()
    # 201 topics -> 1008
    w = Ws(srv.port)
    w.read_json()
    for i in range(200):
        w.sub("t%03d" % i)
    w.sub("t200")
    op, p, fin = w.read_frame(timeout=10)
    check(op == 8 and struct.unpack("!H", p[:2])[0] == 1008, "topic limit %r" % (p[:2],))
    w.close()


TESTS = {
    "basic_http": t_basic_http,
    "text_unchanged": t_text_unchanged,
    "everyone": t_everyone,
    "gap_free_subscribe": t_gap_free_subscribe,
    "resubscribe": t_resubscribe,
    "nothing_after_unsub": t_nothing_after_unsub,
    "numbers_no_gaps": t_numbers_no_gaps,
    "answered_handed_over": t_answered_handed_over,
    "stalled_delay": t_stalled_delay,
    "slow_by_bytes": t_slow_by_bytes,
    "slow_by_count": t_slow_by_count,
    "told_1013": t_1013,
    "bursts": t_bursts,
    "bursts_kernel_full": t_bursts_kernel_full,
    "keeps_up": t_keeps_up,
    "memory_small": t_memory_small,
    "dead_clients": t_dead_clients,
    "dead_memory": t_dead_memory,
    "history": t_history,
    "silent_closed": t_silent_closed,
    "stops_cleanly": t_stops_cleanly,
    "close_answered": t_close_answered,
    "slow_requests": t_slow_requests,
    "fast_enough": t_fast_enough,
    "keepalive_idle": t_keepalive_idle,
    "ws_bad_upgrade": t_ws_bad_upgrade,
    "ws_protocol": t_ws_protocol,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--only")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    names = list(TESTS)
    if a.only:
        names = [n.strip() for n in a.only.split(",")]
    if a.list:
        print(" ".join(names))
        return
    for name in names:
        fn = TESTS[name]
        srv = Server(a.binary)
        t0 = time.monotonic()
        try:
            fn(srv)
            print("PASS %-22s %5.1fs" % (name, time.monotonic() - t0))
        except Exception as e:
            print("FAIL %-22s %5.1fs: %s" % (name, time.monotonic() - t0, e))
            FAILS.append(name)
        finally:
            srv.stop()
    print("%d/%d passed" % (len(names) - len(FAILS), len(names)))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()

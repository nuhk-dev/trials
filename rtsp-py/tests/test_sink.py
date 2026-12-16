import asyncio
import json

from app import FrameMsg, Sink
from helpers import parse_c, parse_f, parse_sink_messages


def frame_msg(
    pts: int, key: bool, nals: tuple[bytes, ...], sps: bytes, pps: bytes, w: int, h: int, epoch: int
) -> FrameMsg:
    return FrameMsg(pts=pts, key=key, nals=nals, sps=sps, pps=pps, width=w, height=h, epoch=epoch)


def make_sink(port: int, epoch: int, w: int, h: int, sps: bytes, pps: bytes) -> Sink:
    return Sink("127.0.0.1", port, "camx", epoch, w, h, sps, pps)


async def start_sink(captured: bytearray) -> tuple[asyncio.Server, int]:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            captured.extend(data)
        writer.close()

    srv = await asyncio.start_server(handler, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_sink_framing_h_c_f() -> None:
    async def main() -> bytes:
        captured = bytearray()
        srv, port = await start_sink(captured)
        sink = make_sink(port, 123, 32, 32, b"\x67ab", b"\x68cd")
        sink.enqueue(frame_msg(5, True, (b"\x65\x11",), b"\x67ab", b"\x68cd", 32, 32, 123))
        sink.enqueue(frame_msg(6, False, (b"\x41\x01",), b"\x67ab", b"\x68cd", 32, 32, 123))
        await sink.close(2.0)
        await asyncio.sleep(0.2)
        srv.close()
        return bytes(captured)

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"F"]
    assert json.loads(msgs[0][1]) == {"camera": "camx", "epoch": 123, "width": 32, "height": 32}
    assert parse_c(msgs[1][1]) == (b"\x67ab", b"\x68cd")
    assert parse_f(msgs[2][1]) == (1, 5, [b"\x65\x11"])
    flags, pts, nals = parse_f(msgs[3][1])
    assert flags & 1 == 0 and pts == 6 and nals == [b"\x41\x01"]


def test_sink_config_change_resends_c() -> None:
    async def main() -> bytes:
        captured = bytearray()
        srv, port = await start_sink(captured)
        sink = make_sink(port, 1, 32, 32, b"\x67A", b"\x68A")
        sink.enqueue(frame_msg(0, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        sink.enqueue(frame_msg(1, True, (b"\x65",), b"\x67B", b"\x68A", 32, 32, 1))
        await sink.close(2.0)
        await asyncio.sleep(0.2)
        srv.close()
        return bytes(captured)

    msgs = parse_sink_messages(asyncio.run(main()))
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"C", b"F"]
    assert parse_c(msgs[3][1]) == (b"\x67B", b"\x68A")


def test_sink_reopen_sends_h_c_keyframe() -> None:
    async def main() -> bytes:
        captured = bytearray()
        srv, port = await start_sink(captured)
        sink = make_sink(port, 1, 32, 32, b"\x67A", b"\x68A")
        sink.enqueue(frame_msg(0, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        await asyncio.sleep(0.3)  # let the first frame be sent on connection 1
        sink.request_reopen()
        sink.enqueue(frame_msg(1, False, (b"\x41",), b"\x67A", b"\x68A", 32, 32, 1))
        sink.enqueue(frame_msg(2, True, (b"\x65",), b"\x67A", b"\x68A", 64, 64, 1))
        await sink.close(2.0)
        await asyncio.sleep(0.2)
        srv.close()
        return bytes(captured)

    msgs = parse_sink_messages(asyncio.run(main()))
    # conn1: H1 C1 F1 | reopen: H2, non-key dropped, then C2 F2
    assert [t for t, _ in msgs] == [b"H", b"C", b"F", b"H", b"C", b"F"]
    assert json.loads(msgs[0][1])["width"] == 32
    assert parse_f(msgs[2][1])[1] == 0
    assert parse_f(msgs[5][1])[1] == 2


def test_sink_recorder_gone_mid_session_reconnects() -> None:
    async def main() -> tuple[bytearray, bytearray]:
        cap1, cap2 = bytearray(), bytearray()
        first = {"seen": False}

        async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if not first["seen"]:
                first["seen"] = True
                data = await reader.read(65536)
                cap1.extend(data)
                writer.close()  # drop the connection right after the first bytes
                return
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                cap2.extend(data)
            writer.close()

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        sink = make_sink(port, 1, 32, 32, b"\x67A", b"\x68A")
        sink.enqueue(frame_msg(0, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        await asyncio.sleep(0.3)  # conn1: H C F sent, server drops the connection
        sink.enqueue(frame_msg(1, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        sink.enqueue(frame_msg(2, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        await asyncio.sleep(1.8)  # reconnect after 1 s
        sink.enqueue(frame_msg(3, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        await asyncio.sleep(0.5)  # delivered on conn2
        await sink.close(1.5)
        await asyncio.sleep(0.2)
        srv.close()
        return cap1, cap2

    cap1, cap2 = asyncio.run(main())
    assert cap1, "recorder should have seen some bytes"
    msgs2 = parse_sink_messages(bytes(cap2))
    # new connection starts again with H, C and a keyframe
    assert [t for t, _ in msgs2] == [b"H", b"C", b"F"]
    assert parse_f(msgs2[2][1])[0] & 1 == 1
    assert parse_f(msgs2[2][1])[1] == 3  # frames written into the dead socket are lost


def test_sink_close_when_recorder_absent_is_fast() -> None:
    async def main() -> float:
        srv, port = await start_sink(bytearray())
        srv.close()
        await asyncio.sleep(0.05)
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        sink = make_sink(port, 1, 32, 32, b"\x67A", b"\x68A")
        sink.enqueue(frame_msg(0, True, (b"\x65",), b"\x67A", b"\x68A", 32, 32, 1))
        await sink.close(1.0)
        return loop.time() - t0

    assert asyncio.run(main()) < 1.5


def test_sink_pending_bytes_accounting() -> None:
    async def main() -> tuple[int, int]:
        captured = bytearray()
        srv, port = await start_sink(captured)
        sink = make_sink(port, 1, 32, 32, b"\x67A", b"\x68A")
        sink.enqueue(frame_msg(0, True, (b"\x65" * 100,), b"\x67A", b"\x68A", 32, 32, 1))
        before = sink.pending_bytes()
        sink.purge_frames()
        after = sink.pending_bytes()
        await sink.close(2.0)
        srv.close()
        return before, after

    before, after = asyncio.run(main())
    assert before > 100
    assert after == 0

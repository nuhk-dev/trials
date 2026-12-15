"""Startup: a camera whose port starts listening after the program began must
be connected and playing within 5 s of start.  The 1 s -> doubling backoff is
for reconnecting sessions that once existed, not for the first contact."""

import asyncio
import time

from app import Camera, camera_loop
from test_load import camera_handler


def test_camera_listening_late_gets_play_within_5s() -> None:
    async def main() -> float | None:
        probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = probe.sockets[0].getsockname()[1]
        probe.close()
        await asyncio.sleep(0.1)

        st: dict = {}
        cam = Camera(
            name="late",
            url=f"rtsp://127.0.0.1:{port}/live",
            host="127.0.0.1",
            port=port,
            username="",
            password="",
        )
        task = asyncio.create_task(camera_loop(cam, ("127.0.0.1", 9), {}))
        t0 = time.monotonic()
        await asyncio.sleep(3.0)  # the camera port only starts answering now
        cam_srv = await asyncio.start_server(
            lambda r, w: camera_handler(r, w, st), "127.0.0.1", port
        )
        delta: float | None = None
        while delta is None and time.monotonic() - t0 < 10.0:
            await asyncio.sleep(0.05)
            if "t_play" in st:
                delta = st["t_accept"] + st["t_play"] - t0
        task.cancel()
        cam_srv.close()
        return delta

    play = asyncio.run(main())
    assert play is not None, "camera never got PLAY"
    assert play < 5.0, f"PLAY arrived {play:.2f}s after start (initial-connect backoff?)"

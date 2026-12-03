# How it stays correct

- One goroutine per camera; each session has its own TCP connection, reader goroutine, depacketizer and recorder sink, so no state is shared between cameras.
- The reader turns the byte stream into events (interleaved packet, response, request); any byte that cannot start a `$` frame or an RTSP message ends the session.
- All session state is touched only by the session goroutine. Responses are matched by CSeq through a pending map; a 401 is retried once unauthenticated->authenticated and once more for `stale=true`.
- Depacketizer: PT/SSRC filter, then a 16-bit sequence check. A gap marks the frame in progress and the frame of the next packet broken; a broken frame sets `waitKey`, which drops frames until an intact keyframe. FU-A that never ends, unknown NAL types and malformed STAP-A also break the frame.
- SPS/PPS are pulled out of frames into the current configuration (seeded from `sprop-parameter-sets`); each frame carries the configuration current when it completed.
- Nothing is passed before the first SR; timestamps are unwrapped forward from the SR's RTP timestamp, so PTS = unwrapped ts - SR ts; negative PTS is dropped.
- The sink is a byte-bounded FIFO (8 MiB) drained by one writer goroutine; `push` never blocks, so the camera is always read at its own pace. Over budget, frames drop until a keyframe that fits.
- The writer only (re)connects on a keyframe, sends `H`, then `C` whenever SPS/PPS differ from the last sent on that connection, then `F`. A frame size change closes and reopens the connection.
- On write/connect failure: retry every second, new connection restarts with H, C, keyframe.
- Session end: camera connection closed, sink drains what it can and is force-closed 0.9 s later.
- Reconnect backoff 1, 2, 4 ... 30 s, reset to 1 s after a session that passed on a frame. Keepalive GET_PARAMETER every 70% of timeout/3.

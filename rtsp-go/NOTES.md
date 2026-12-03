# How it stays correct

- One goroutine per camera (`runCamera`) loops sessions with 1 s backoff doubling to 30 s, reset after a session that passed a frame; cameras share nothing.
- Per session one reader goroutine owns the socket's read side: it demultiplexes `$` packets, responses (matched to waiting requests by CSeq) and camera requests (answered `501` with their CSeq). Anything unparseable ends the session.
- Requests are serialised under one write mutex that also assigns CSeq and builds `Authorization` (Digest MD5 with qop=auth when offered, else Basic), so credentials and nonce counts never race. A 401 is answered once without credentials, once more when `stale=true`.
- A watchdog ends the session after 5 s without RTP; GET_PARAMETER is sent every 4/15 of the session timeout (before a third).
- `depack` (reader goroutine only) checks version, CSRC, extension, padding, PT and first SSRC; it tracks the 16-bit sequence, treating a gap as losing the open frame and the next one, then drops until a keyframe that was not lost.
- Frames end at the marker bit or a new timestamp; FU-A/STAP-A errors and unknown NAL types mark the frame lost. SPS/PPS are pulled out as configuration (seeded from `sprop-parameter-sets`).
- Nothing leaves before the first SR; PTS uses one 32-bit unwrapper for both SR and frame timestamps; negative PTS is dropped.
- The camera never waits on the recorder: `sink.Push` never blocks; its queue is byte-counted (8 MB) and on overflow drops until a keyframe that fits.
- A writer goroutine owns the recorder connection: H on connect, C whenever SPS/PPS differ from the last sent, F per frame; it only (re)connects on a keyframe, at most once a second after failures, and reconnects at once on a size change.
- At session end the writer drains its queue; a 0.9 s timer cancels a context that closes the connection, so it is always closed within 1 s.
- Memory: per-packet buffers are referenced, not copied, until written; queues cap at 8 MB per camera and `debug.SetMemoryLimit(110 MB)` keeps the heap bounded.

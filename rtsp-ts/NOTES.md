# How it stays correct

- One `Session` object per camera connection; each camera runs its own loop, so a failure only ends that camera's session (backoff 1 s doubling to 30 s, reset after a session that passed a frame).
- The RTSP reader is one byte-stream parser: `$` packets and text messages in any order; anything else (or an oversized header/body) ends the session. Responses resolve the pending request with the same `CSeq`; camera requests get `501`.
- `request()` answers a first `401` (Digest MD5 preferred, `qop=auth` when offered, else Basic), retries once on `stale=true`, and fails on any other non-2xx. Credentials go on every later request.
- Control URLs use a hand-written RFC 3986 resolver (no WHATWG normalisation); `*` means the base.
- Keepalive `GET_PARAMETER` every 0.75 x timeout/3 from PLAY; a watchdog ends the session after 5 s without RTP (10 s for the handshake).
- Depacketiser: a frame is built per timestamp; any sequence gap, unknown NAL type, malformed STAP-A or unfinished FU-A marks the frame lost. A lost frame sets `lostChain`, which drops frames until a keyframe that is itself intact.
- SPS/PPS are removed from frames and kept as the current configuration (seeded from `sprop-parameter-sets`); width/height come from a full SPS parse with cropping.
- Nothing is emitted before the first RTCP SR; timestamps are unwrapped on one running 64-bit timeline (signed 32-bit deltas) so PTS = frame - SR stays right across wraps; negative PTS is dropped.
- The recorder `Sink` writes straight to the socket; `writableLength` is the backlog. Over 8 MB it drops frames until a keyframe fits. A new connection (first, after failure, or on size change) always starts H, C, keyframe; C is re-sent when SPS/PPS bytes differ from the last sent.
- Recorder failures retry every second; session end calls `end()` and destroys the socket after 1 s at most.
- The camera socket is never paused, so a slow recorder cannot slow the camera side.

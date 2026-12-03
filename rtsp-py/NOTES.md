# How it stays correct

- One asyncio task loop per camera; each session owns its RTSP connection, depacketizer and recorder `Sink`, so one camera's trouble never touches another.
- One reader parses the camera stream by its first byte: `$` is an interleaved packet, an uppercase letter starts an RTSP message; anything else ends the session. Responses resolve futures keyed by `CSeq`; camera requests get `501`.
- The hot path (RTP -> frame -> recorder queue) is synchronous inside the reader, so there is no reordering and a frame is queued as soon as its last packet arrives.
- `Assembler`: a sequence gap loses the frame in progress and the frame of the packet after the gap; bad NAL types, broken STAP-A or FU-A lose their frame. Duplicate sequence numbers are ignored.
- A lost frame sets `chain_broken`; only an intact keyframe clears it. SPS/PPS are taken out of intact frames and replace the configuration; a frame left empty is not a frame.
- Timestamps are unwrapped on one timeline; PTS = frame - first SR. Frames finished before the first SR are held (max 8 MB) and released when it arrives; negative PTS is dropped and forces a wait for a keyframe.
- `Sink.submit` decides H / C / F per connection: H+C on a new connection, C when the config differs, a keyframe first, a size change queues a reconnect marker. More than 8 MB waiting (queue + socket buffer) drops frames until a keyframe fits.
- The sink sender connects lazily, writes with `drain()`, and on any failure clears the queue, resets to "H, C, keyframe" and retries after 1 s.
- Session end: the sink flushes then closes; a 0.9 s deadline aborts it otherwise. Reconnect waits 1 s, doubling to 30 s, back to 1 s after a session that passed a frame.
- Keepalive GET_PARAMETER runs at 75% of timeout/3 from PLAY; a stale 401 is retried once, any other non-2xx ends the session; no RTP for 5 s ends it.
- Standard library only; memory is bounded by the 8 MB per-camera queue and pre-SR buffer.

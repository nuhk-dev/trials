# How it stays correct
- One task + TCP connection per camera; failures, backoff and the recorder link never cross cameras.
- Framing/parse errors end the session; camera requests get 501; responses matched by CSeq.
- 401 answered once (Digest over Basic, MD5, qop=auth when offered); stale=true retries once; credentials after that.
- SDP: first m=video with H264/90000; controls per RFC 3986 vs Content-Base/-Location/described URL, `*`=base.
- A gap or unsupported payload type loses its frame (on a gap also the frame in progress
  and the one whose packet follows); later frames held until a complete keyframe.
- A frame empty after stripping SPS/PPS is not a frame; later SPS/PPS replace the config.
- SPS size per H.264 7.4.3 incl. scaling lists and CropUnitY=(2−frame_mbs_only)·SubHeightC
  (interlaced chroma crops count 4-row field units).
- PTS = RTP timestamp minus the first SR's (32-bit unwrapped); nothing ships before the SR; epoch = SR NTP ms.
- Negative PTS dropped; output starts at a keyframe.
- Sink: >8 MB queued drops to a fitting keyframe; reconnect every second, starting H/C/keyframe.
- A frame-size change reopens the connection once; the carried keyframe starts it, frames arriving mid-reopen are buffered for it.
- Session end flushes ≤1 s then closes; keepalive GET_PARAMETER at one third of the session timeout.

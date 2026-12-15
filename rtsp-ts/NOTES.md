# How it stays correct
- One CameraWorker per camera: own socket, sink and timers, so one camera's
  failure only ends its session; reconnect 1 s, doubling to 30 s, reset to 1 s
  after any session that passed a frame.
- rtspFraming demultiplexes interleaved frames, responses and camera requests
  on one socket; responses matched by CSeq; camera requests get 501; anything
  unparseable ends the session; RTP-idle clock ticks on RTP packets.
- sdp-transform (MIT) parses SDP; control/aggregate resolved per RFC 3986; SPS
  size from 7.3.2.1.1 with crop; MD5 in JS (RFC 1321 vectors; the runtime's
  md5 matched no standard vector); RFC 2617 digest per request with uri =
  request URI, rising nc, stale = one resend, Basic fallback; keepalive at
  timeout/3. First SR anchors PTS (unwrapped diff, negative dropped) and epoch.
- depacketizer: units per RTP timestamp, closed at marker/ts change; SPS/PPS extracted;
  a gap kills in-progress and next frame, dropping until a not-lost keyframe.
  sink: H/C/F keyframe-first; C resent on config change; over 8 MB queued drops
  queued F, resumes at keyframe; reopens on size change; closes 1 s after end.

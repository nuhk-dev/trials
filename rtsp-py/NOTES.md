# How it stays correct
- Per-camera asyncio task, failures stay per-camera. Connect retries every 1 s until the port has
  answered once (all cameras connected within 5 s); doubling to 30 s is only for reconnecting
  sessions that once existed, reset to 1 s after a frame-passing one; 5 s RTP watchdog, non-2xx.
- Bulk framing: big reads sliced at '$' units and \r\n\r\n+Content-Length, never per-byte; responses
  matched by CSeq; camera requests get 501. 401 answered at most once per request: Digest over Basic,
  qop=auth only when offered, stale=true resends once; credentials then go on every later request.
- Controls per RFC 3986 (5.2.2-5.2.4 by hand) against Content-Base/Content-Location/URL; `*`=base;
  aggregate = session a=control else URL; GET_PARAMETER keepalive every < timeout/3 (else 60 s).
- Frame = NALs of one RTP ts, complete at marker/new ts. A gap loses the in-progress and next frame;
  any lost frame (even one left with no NAL, e.g. a lone FU-B) drops later frames down to an unlost
  keyframe. SPS/PPS strip into config (sprop seeds, later replaces); config-only = not a frame; SPS
  parsed bit-wise (crop) for w/h. PTS = ts - first SR ts, 32-bit wrap-safe; <0 dropped; epoch = NTP ms.
- Sink: one recorder conn per session, queue-decoupled; H, C, F; C on config change; a new/reopened
  conn sends H, then drops frames until the first keyframe; size change reopens; >8 MB queued drops
  to a keyframe; recorder retried 1 s; session end flushes and closes the sink within 1 s.

# How it stays correct

- Each camera is an independent state machine with its own sockets and timers, so one
  camera's failure never touches another's frames. Reconnect backoff is 1 s doubling to
  30 s, reset to 1 s after a session that passed a frame.
- One connection carries text RTSP and `$`-framed interleaved RTP/RTCP; the stream parser
  splits both across chunk boundaries and any unreadable stream ends the session.
- Requests carry an increasing CSeq; responses are matched by CSeq. A 401 is answered once
  per request (Digest preferred when offered, MD5, qop=auth when offered, stale nonce
  retried once), then credentials ride on every request on that connection.
- Control URL is the media `a=control` and the aggregate the session `a=control`, resolved
  against Content-Base / Content-Location / the described URL (`*` means the base); SETUP
  asks for `interleaved=0-1` and then uses the channels the camera names back.
- A session ends on close, unreadable data, a non-2xx, or 5 s without RTP; GET_PARAMETER
  keeps it alive before timeout/3; camera requests get a 501 with their CSeq.
- Frames are NALs of one timestamp (single NAL / STAP-A / FU-A), completed at marker or ts
  change. A gap loses the frame in progress and the frame of the packet after it; loss
  cascades until a keyframe that is not lost. SPS/PPS leave frames as configuration.
- Nothing is passed before the first RTCP SR; PTS is unwrapped ts minus unwrapped SR ts,
  negative PTS dropped; epoch is the SR NTP time floored to ms. Width/height come from the
  SPS with emulation bytes and scaling lists handled, so H matches the real stream size.
- The recorder connection restarts with H/C/keyframe on open, size change, or overflow;
  past 8 MB waiting, frames drop until a keyframe that fits; on session end it flushes and
  closes within 1 s. Only Node built-ins are used at runtime (net, crypto, url, http).

# How it stays correct

- One asyncio task per camera: session failures, backoff (1s doubling to 30s, reset
  to 1s after a session that delivered) and the recorder link never cross cameras.
- One TCP connection per camera; a pump task frames `$|channel|len` packets and RTSP
  text messages in order, responses are matched to requests by CSeq, camera requests
  get 501, and any framing/parse error ends the session.
- Auth: 401 is answered once (Digest preferred over Basic, MD5, qop=auth when offered),
  a `stale=true` challenge refreshes the nonce and retries the same request once;
  the credential is then sent on every request of that connection.
- SDP: first `m=video` whose rtpmap is H264/90000; control resolved per RFC 3986 against
  Content-Base/Content-Location/described URL; `*` means the base.
- Frames: RTP v2 only (CSRCs/extension/padding parsed), wrong PT/SSRC ignored; single NAL,
  STAP-A, FU-A; a gap loses the incomplete in-progress frame and the next frame, and later
  frames are held until a keyframe; SPS/PPS become the config, empty-after-strip is not a frame.
- PTS = timestamp minus first-RTCP-SR RTP timestamp (32-bit unwrapped), negative dropped;
  nothing ships before the SR, whose NTP time gives the epoch.
- Sink: ordered queue per session; >8 MB waiting (queue + transport buffer) drops until a
  keyframe fits; reconnects every second starting with H/C/keyframe; SPS size change reopens
  it; session end flushes ≤1 s then closes. Keepalive GET_PARAMETER at timeout/3.

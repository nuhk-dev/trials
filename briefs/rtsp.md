# RTSP client

Write a small service that pulls H.264 video from IP cameras over RTSP and passes every frame on to a recorder, losing as little as possible and never passing on a broken frame.

## Run
`$CAMERAS` is the path of a JSON file: a list of `{"camera", "url", "username", "password"}`. `camera` is `[a-z0-9-]{1,40}`, each one once. `url` is `rtsp://host:port/path`. `username` and `password` may be empty; credentials are sent only when a camera asks for them. The recorder listens on TCP at `$SINK` (`host:port`). The program runs until it is killed and keeps nothing on disk. It connects to every camera within 5 seconds of starting.

## Cameras
RTSP 1.0 (RFC 2326), one TCP connection per camera, with RTP and RTCP interleaved on it (`$`, 1-byte channel, 2-byte big-endian length, the packet).
- Each request carries `CSeq`, one more than the last on that connection. A response is matched to its request by `CSeq`. Once playing, responses, requests from the camera and interleaved packets arrive in any order.
- DESCRIBE the camera's URL. Use the first media in the SDP that is `video` with `a=rtpmap:<pt> H264/90000`. Its control URL is its `a=control`: an absolute URL; `*`, meaning the base; or a URL relative to the base, resolved by RFC 3986. The base is the `Content-Base` header, else `Content-Location`, else the URL that was described. The aggregate URL, for PLAY and later requests, is the session-level `a=control` resolved the same way, or the described URL if there is none.
- SETUP the control URL with `Transport: RTP/AVP/TCP;unicast;interleaved=0-1`. The camera's reply says which channels it will use; use those. Then PLAY.
- Authentication: a `401` offers Basic, Digest or both (RFC 2617: MD5, with `qop=auth` when it is offered, otherwise without). Use Digest when it is offered. Send credentials on every later request on that connection. A `401` with `stale=true` means: send that request again once, with the new nonce.
- Keepalive: send GET_PARAMETER, with the session, to the aggregate URL before a third of the session's timeout has passed since PLAY or the last one. The timeout is `timeout=` on the `Session` header, else 60 seconds.
- A request from the camera gets a response with its `CSeq` (`501` is fine).
- The session is over when the connection closes, anything unreadable arrives, a response is not `2xx` (other than a `401` that can be answered), or no RTP packet arrives for 5 seconds. Then close the connection and connect again: after 1 second the first time, then doubling up to 30 seconds while attempts keep failing. After a session that passed on a frame, it is 1 second again.
- Each camera is on its own: one camera's trouble never touches another's frames.

## Video (RFC 3550, RFC 6184)
- RTP packets are version 2; CSRCs, a header extension and padding may be present. Ignore packets of another payload type, and packets of another SSRC than the session's first.
- Payloads are single NAL units (types 1–23), STAP-A (24) or FU-A (28). Any other type loses the frame it is in.
- A frame (access unit) is the NAL units of one RTP timestamp, in order. It is complete at a packet with the marker bit, or when a packet with another timestamp arrives.
- Sequence numbers are 16-bit and wrap. A gap loses the frame in progress (if it was not complete) and the frame of the packet after the gap. A lost frame takes every frame after it with it, up to a keyframe that is not lost.
- SPS (type 7) and PPS (type 8) NAL units are taken out of frames. They, and `sprop-parameter-sets` in the SDP's `a=fmtp`, are the configuration; a later one replaces an earlier one. A frame with nothing else left in it is not a frame. A keyframe is a frame with a NAL unit of type 5.
- RTP timestamps are 32-bit, 90 kHz, and wrap. Nothing is passed on before the camera's first RTCP sender report (RTCP packets may be compound). A frame's PTS is its timestamp minus that report's RTP timestamp, both unwrapped. The session's `epoch` is that report's NTP time as Unix milliseconds, rounded down. A frame with a negative PTS is dropped.

## Recorder
One TCP connection to `$SINK` per camera session, carrying messages: 1 byte type, a 4-byte big-endian body length, then the body.
- `H`, first: JSON `{"camera", "epoch", "width", "height"}`. `width` and `height` are the frame size in pixels from the SPS, after cropping.
- `C`: a 2-byte big-endian length then the SPS, a 2-byte length then the PPS. Sent before the first frame on a connection, and before any later frame whose configuration differs from the last one sent on that connection.
- `F`: 1 byte of flags (bit 0 set: keyframe; other bits 0), the PTS as an 8-byte big-endian unsigned integer, then the frame's NAL units, each preceded by its 4-byte big-endian length.

## Rules
1. Every frame that is complete and not lost is passed on, exactly as received and in order, within 0.5 seconds of its last packet arriving, except as below. The first frame on a connection is a keyframe.
2. If the frame size changes, close the connection and open a new one, starting again with `H`.
3. The recorder may be slow, stop reading, or be gone. The camera is still read at its own pace. If more than 8 MB is waiting to be sent, frames are dropped until a keyframe that fits. If the connection fails or cannot be opened, try again every second; a new connection starts again with `H`, `C` and a keyframe.
4. When a session ends, its recorder connection is closed within 1 second, after its frames are sent.
5. 8 cameras at once, each 25 frames a second at 4 Mbit/s: no frame is lost. Memory stays under 150 MB.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

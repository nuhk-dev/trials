# Segments

Write a small service that records H.264 video from cameras into fragmented MP4 segment files, and loses as little as possible when it is killed or the power is cut.

## Run
The program listens for TCP connections on `127.0.0.1:$PORT`. It writes only inside `$VIDEO_DIR`, which is on its own disk. It can be killed without warning, and **the power can be cut** (anything not forced to the disk is gone). It must then accept connections within 10 seconds. It has no clock of its own to use: every time comes from the stream.

## Input
Each connection is one camera. It is a sequence of messages: 1 byte type, a 4-byte big-endian body length (at most 4 MiB), then the body.
- `H`, hello, the first message and only once: JSON `{"camera", "epoch", "width", "height"}`. `camera` is `[a-z0-9-]{1,40}`. `epoch` is an integer, 0 or more: the Unix time in milliseconds of PTS 0. `width` and `height` are integers from 16 to 8192.
- `C`, configuration: a 2-byte big-endian length then the SPS NAL unit, a 2-byte length then the PPS NAL unit, nothing else. It applies to the frames after it. The same bytes again change nothing.
- `F`, frame: 1 byte of flags (bit 0 set: keyframe; other bits 0), the PTS as an 8-byte big-endian unsigned integer at 90 kHz, then one access unit as NAL units each preceded by a 4-byte big-endian length (at least one NAL unit, none empty).

Anything else (an unknown type, a body too long or malformed, a frame before a configuration, a second hello) ends that connection; what was recorded from it is kept as if it had closed. A new connection for a camera that is already connected ends the old connection the same way. One connection's trouble never affects another's.

## Output
A segment is the file `$VIDEO_DIR/<camera>/<start>-<length>.mp4`. `start` is `epoch + floor(first PTS / 90)`, 13 digits. `length` is `floor((end − first PTS) / 90)` in milliseconds, where `end` is the last frame's PTS plus its duration. A frame's duration is the next frame's PTS minus its own. A frame with no next frame in the same timeline (its connection ended, the PTS jumped, or the configuration changed) has the duration of the frame before it, or 3600 if it is the only frame.

Each segment plays on its own and is exactly: `ftyp`; `moov` with one video track (track ID 1, `mdhd` timescale 90000, handler `vide`, an `avc1` sample entry of the hello's width and height with an `avcC` holding exactly the configuration's SPS and PPS, 4-byte NAL lengths, `mvex`/`trex` for track 1); then one or more fragments, each `moof` (`mfhd` sequence numbers rising from 1 in each file; one `traf` for track 1 with `tfhd`, `tfdt` and `trun`) followed by its `mdat`. Samples are the access units exactly as received, in order. `tfdt` is the fragment's first PTS minus the segment's first PTS. Keyframes are sync samples and no other frame is (ISO/IEC 14496-12 sample flags). No composition offsets. Nothing else at the top level of the file or inside a fragment.

A file being written may be anywhere in `$VIDEO_DIR/<camera>/` under a name starting with `.`. Only a complete, valid segment ever has a segment's name. Nothing else is ever left in `$VIDEO_DIR`.

## Rules
1. A segment starts with a keyframe. Frames before the first keyframe, and after a change of configuration until the next keyframe, are not recorded.
2. A segment ends just before the first keyframe whose PTS is at least 2 seconds after its first PTS, or before the first frame of any kind whose PTS is at least 60 seconds after it.
3. A PTS that is not greater than the one before, or more than 5 seconds greater, ends the segment before that frame. A change of configuration ends it before the next frame. When a connection ends, its segment ends with what arrived, and has its name within 1 second.
4. **Killed**: every frame received more than 1 second before the kill, except a frame whose next frame had not arrived, is in a segment within 10 seconds of the restart.
5. **Power cut**: every frame received more than 2 seconds before the cut, with the same exception, is in a segment within 10 seconds of the restart. No segment is ever lost, damaged or changed once it has its name.
6. **Disk full**: frames that cannot be written are lost, but nothing else is; recording starts again by itself within 2 seconds of space returning, without dropping the connection.
7. 16 cameras at once, each 25 frames a second at 8 Mbit/s: no frame is lost. Memory stays under 150 MB.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

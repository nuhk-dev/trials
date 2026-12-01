# Retention

Write a small service that deletes old video so a disk never fills, and never deletes video it must keep. Other programs write the video; this one only deletes.

## Run
The program listens on `127.0.0.1:$PORT`. Video is in `$VIDEO_DIR`, on its own disk. It keeps its own records in `$STATE_DIR`, on another small disk, and writes nowhere else. `$CLOCK_FILE` holds the current time in Unix milliseconds; read it every time, never the system clock, for anything below that depends on the time of day. It can be killed without warning, and **the power can be cut** (anything not forced to the disk is gone). It must then accept connections within 10 seconds.

## Video
A segment is a regular file `$VIDEO_DIR/<camera>/<start>-<length>.mp4`. Camera: `[a-z0-9-]{1,40}`, a real directory. Start: 13 digits, Unix milliseconds. Length: 1 to 60000, milliseconds, no leading zero. It covers `start` up to, not including, `start + length`. Anything else (other names, temporary files, links, directories, anything deeper) is not a segment: never delete it, never follow a link. Segments may appear and disappear at any time, and cameras too.

## API
Requests and answers are JSON. Malformed is `400`, an unknown path `404`, a wrong method `405`.

- `PUT /policy {reserve, cameras}`: `200 {}`. `reserve`: bytes, integer, 0 or more. `cameras`: an object from camera name, or `"*"` for any not named, to `{min, max}`: seconds, integers, `0 <= min <= max`. `"*"` is required.
- `PUT /hold {id, camera, from, to}`: `200 {}`. `id`: `[a-z0-9-]{1,40}`. `from < to`, Unix milliseconds, integers, 0 or more. The same again is `200`; the same id with anything different is `409`.
- `DELETE /hold/{id}`: `200 {}`, or `404`.
- `GET /holds`: `200 {holds: [{id, camera, from, to}]}`, sorted by id.
- `GET /status`: `200 {state, free, segments, bytes, held}`. `free`: what an ordinary user can still write to the video disk, in bytes. `segments` and `bytes` (sum of file sizes): all segments. `held`: segments under a hold. At most 3 seconds old. `state`: `"stopped"` if rule 6 applies, else `"short"` if `free` is under the reserve, else `"ok"`.

## Rules
1. **A segment that overlaps a hold is never deleted**, by anything. Once a hold is answered `200`, every segment it covers that then exists stays until the hold is removed. Answered changes to holds and the policy survive a power cut.
2. **Space.** Whenever `free` is under `reserve`, delete until it is not, and stop there. Oldest start first over all cameras together. First only segments that ended more than their camera's `min` ago; if those run out, the rest, also oldest first. Being short starts to be put right within half a second. With video arriving at 20 MB/s and a 60 MB reserve the disk must never fill.
3. **Age.** A segment that ended more than its camera's `max` ago is deleted within 3 seconds.
4. **The clock can be wrong.** For rules 2 and 3 the time is never taken as later than 10 minutes after the end of the newest segment of any camera. If the clock cannot be read as a whole number, nothing is deleted for age and every segment counts as inside its `min`.
5. A file that cannot be deleted never stops the others being deleted.
6. **When unsure, delete nothing.** Before any policy is set, or if its records cannot be read or are damaged (even one changed byte, a missing end, or an emptied file), nothing is deleted, the service still starts, and `state` is `"stopped"`. In the damaged case changes are answered `503`, and the damaged records are left as they are.
7. If the state disk is full a change that cannot be stored is `507` and changes nothing; deleting carries on. It works again when space returns, without a restart.
8. Memory stays under 160 MB with 60,000 segments.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

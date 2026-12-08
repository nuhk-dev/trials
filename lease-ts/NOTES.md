# Lease service — how it stays correct

State is one in-memory `Map<camera, {holder, token, expiry}>`; each camera's `token` is a monotonic counter that is never reset.

Every mutating request about to answer `200` first rewrites the whole state to `$DATA_DIR/state.json` (write temp → `fsync` → atomic `rename` → `fsync` the directory) and only then responds, so a `kill -9` can never lose an acknowledged write.

Node is single-threaded in JS, so each handler's check-and-set runs as one synchronous block with no `await` inside it — among concurrent acquires exactly one sees the camera free and wins.

Expiry is an absolute wall-clock millisecond timestamp (`Date.now() + ttl_ms`), recomputed on every read, so a lease dies by the clock even while the process is down, and a restart neither lengthens nor shortens one.

`renew`/`release` act only when the supplied `holder`+`token` match the current unexpired lease; `/write` answers `200` only for the newest token ever issued.

Body is capped at 64 KiB (`413`), unknown path `404`, wrong method `405`, bad fields `400`; Node's async loop serves each socket independently so slow or silent clients never block others.

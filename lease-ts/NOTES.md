# How the lease service stays correct

- State lives in memory (holder, token, expiry per camera) plus a "newest token ever issued" per camera.
- Durability: every state change appends one JSON line to `leases.jsonl`, then `fs.write` + `fdatasync`; a 200 is sent only after the sync returns, so nothing answered 200 is lost to `kill -9`.
- Startup replays the log in order; a partial trailing line (killed mid-write) is ignored, so restart is safe.
- Expiry is stored as absolute epoch ms, so the clock ends leases while the program is down; restarting never lengthens or shortens one.
- Tokens come from the per-camera "ever issued" counter that is replayed from the log, so they only ever rise for the life of the folder.
- Acquire checks and sets the lease synchronously (no `await` between check and set), so exactly one of any number of simultaneous requests wins.
- `fdatasync` runs async and per-op appends go through one queue: 10 acquires/s on a slow disk works, and the event loop stays free to answer slow or silent clients.
- Body over 64 KiB is 413 (connection closed); unknown path 404, wrong method 405, every field rule is a 400.
- No third-party code: Node's own standard library (`node:http`, `node:fs`) is the fitting permissively licensed implementation.

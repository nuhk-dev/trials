# Lease service — how it stays correct

- State per camera: `holder`, `token`, `expires_at` (absolute wall-clock ms) and `max_token` (highest token ever issued). A released camera keeps its entry with the lease cleared but `max_token` retained.
- One re-entrant lock guards every mutation, so an acquire's check-and-set is atomic: among any number of simultaneous requests exactly one wins, and `token` only ever rises for the folder's life.
- Every `200` is preceded by an `fsync`'d append to `lease.log` (write-ahead log). Acknowledgement never outruns durability, so nothing answered `200` is lost across `kill -9`.
- On restart the log is replayed in order to rebuild state; only the surviving folder is read, and `PORT`/`DATA_DIR` are taken from the environment.
- Expiry uses absolute wall-clock time, so a lease ends by the clock even while the program is down; a restart neither lengthens nor shortens one.
- `/write` answers `200` only when `token` equals the persisted high-water `max_token`, regardless of whether the camera is currently held.
- Inputs are validated strictly (camera/holder non-empty ≤200 chars, `ttl_ms` 1..86400000, `token` ≥1); bad input is `400`, unknown path `404`, wrong method `405`, body over 64 KiB `413`.
- `ThreadingHTTPServer` gives each connection its own thread, so slow or silent clients never block other requests.

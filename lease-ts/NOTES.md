# How the lease service stays correct

- One Node process, single-threaded: each decision runs synchronously on the in-memory map, so
  of any number of simultaneous acquires exactly one sees the camera free and wins.
- Every operation answered 200 is first appended to an append-only journal in $DATA_DIR and
  fsynced; no 200 is sent before its record is durable, so kill -9 loses nothing acknowledged.
- A journal line stores the full post-change state of the affected camera. Startup replays the
  folder in order and drops a torn trailing line, so an unfsynced partial write is harmless.
- Expiry is an absolute wall-clock instant, never recomputed: downtime neither lengthens nor
  shortens a lease, and a released or expired camera is simply free.
- Per-camera token counters live only in the journal and are assigned as max+1, so tokens
  never repeat or fall behind for the life of the folder; /write fences on the newest ever issued.
- Concurrent fsyncs are coalesced into one batched sync, keeping well over 10 acquires/s on a
  slow disk. Slow or silent clients hold only their own socket; bodies stream async with a
  64 KiB cap (413 above it) and the event loop never waits on them.

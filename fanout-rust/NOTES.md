# How it stays correct
- One hub mutex serializes publish, sub/unsub, close and stats, so numbering,
  subscription and fan-out are one atomic decision per event; publishes begun
  after an earlier 200 are numbered and seen in that order.
- Sub registers and reads `last` under that lock, so exactly `last+1..`
  follows; re-sub only re-reads `last` (nothing is purged or renumbered), so
  nothing duplicates or is lost. Unsub drops only that topic's queued frames.
- Each client has a FIFO outbox and its own writer thread; a control queue
  (ping/pong/close) jumps the data, so pings reach draining clients. Publish
  only pushes (never blocks on I/O), so slow clients cannot delay anyone.
- Backlog counts decrement on every write, so they measure true queue depth.
  Slow = over 1000 msgs / 1 MiB data AND no write progress for 300 ms: closed
  1013, backlog cleared; a client that keeps up is never closed for it.
- Lock order is always hub -> outbox -> ctl. Watchdogs ping every 2.5 s, close
  silent clients (10 s + 3 s) and stalled ones, and force-shut the socket
  ~1.5 s after a close began; every exit path deregisters and frees the socket.
- SIGTERM pushes 1001 through the control queue, flushes 300 ms, exits 0.

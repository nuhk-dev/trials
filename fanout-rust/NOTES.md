# How it stays correct
- One hub mutex serializes publish, sub/unsub, close and stats, so numbering,
  subscription and fan-out are one atomic decision per event; publishes begun
  after an earlier 200 are numbered and seen in that order.
- Sub registers and reads `last` under that lock, so exactly `last+1..`
  follows; re-sub/unsub purge queued frames of that topic (same lock), so
  nothing duplicates or is lost.
- Each client has a bounded FIFO outbox (1000 msgs / 1 MiB data) and its own
  writer thread; publish only pushes (never blocks on I/O), so slow or dead
  clients cannot delay publishers or others.
- Overflow closes with 1013: backlog cleared, close pushed first; a watchdog
  force-shuts the socket ~1.5 s later if the write is stuck.
- Lock order is always hub -> outbox. Watchdogs ping every 2.5 s, close silent
  clients (10 s + 3 s), and every exit path deregisters, freeing all state.
- SIGTERM pushes 1001 frames, flushes 300 ms, then exits 0. No crates, so the
  build is offline-reproducible.

# Notes

- One asyncio lock serialises topic numbering, subscription changes, and enqueueing,
  so a `sub`/`unsub` boundary and concurrent publishes cannot reorder or duplicate.
- `sub` snapshots the current highest number under that lock, then enqueues its ack;
  later publishes are numbered and enqueued after it, giving exactly L+1, L+2, ...
- Every WebSocket has a bounded outgoing queue and writer task. Publishers only
  append, so a stalled reader cannot block a publisher or another client.
- More than 1000 queued messages or 1 MiB of data marks a client slow; the close
  path tries 1013 and aborts the transport if it cannot drain promptly.
- Parsing checks masking, RSV, opcodes, fragmentation, control limits, UTF-8, and
  the 4096-byte message cap before dispatch.
- One heartbeat loop pings every 2 s and closes clients idle for 10 s.
- State is memory-only; subscriptions and queues are dropped when a client ends.

# Fan-out: correctness notes

- One asyncio event loop; all topic/subscriber state changes happen in
  synchronous blocks, so publish numbering and subscribe capture cannot
  interleave (no await between reading `last` and enqueueing).
- One ordered queue per client: `sub` appends its ack after capturing `last`,
  so exactly messages > L follow; `unsub` removes the subscriber before
  appending its ack, so none follow it.
- Immutable frames are serialized once per publish and shared.
- Slow clients: per-client queued message/data counters (>1000 or >1 MiB)
  unsubscribe and close them with 1013 (abort if the close cannot write).
- A writer task per client drains its own queue, so a blocked client never
  blocks publishers or other clients.
- Heartbeat pings every 2 s; any frame refreshes the 10 s idle timer.
- RFC 6455 framing is validated by hand; SIGTERM closes all with 1001.

# How this stays correct

- One global mutex guards topic numbers, subscribers, and per-client queue counters.
- Publish assigns n and appends the message to every subscriber's bounded queue under
  that same lock, so numbering and hand-off are atomic; answers go out after the lock.
- Sub reads the topic's current max L, registers, and queues its ack under the same
  lock, so exactly messages above L follow the ack: a racing publish lands before the
  ack (and is <= L) or after it (and is L+1), never in between.
- Each client has a 1000-slot queue and running data-byte total; exceeding either
  marks it slow once (dropped++) and wakes its writer, which sends close 1013 and
  ends. Publishers only ever try_send: they never block on a slow client.
- Slow client writes carry a 2s timeout; a stalled TCP write drops the socket.
- Per-connection tasks: reader (parses JSON, touches last-seen), writer (drains the
  queue, pings every 2.5s source), pinger (1s tick: ping, idle >10s -> close).
- Frame rules (masking, reserved bits, opcodes, fragmentation, UTF-8, 4096-byte cap)
  are tungstenite's; errors map to close 1002/1007/1009, written as raw close frames
  because the websocket layer is dead after a protocol error. Policy closes (1003,
  1008) go through the normal sink.
- SIGTERM: a watch fires every writer to flush close 1001, then exit 0 with a 2.2s cap.

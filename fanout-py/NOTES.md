# How it stays correct

- One asyncio event loop, so every publish/subscribe/unsubscribe critical section is synchronous and therefore atomic: a sub reads `last` and joins the topic's subscriber set in one step, so no message can slip between `L` and `L+1`.
- Publish increments the topic counter and enqueues the same encoded frame to a snapshot of subscribers before replying `200`; numbering has no gaps and per-client order is the enqueue order.
- Each client has one FIFO outbox drained by its own writer task. Enqueue never awaits, so a slow client cannot delay a publisher or another client.
- Pending frames are counted until `drain()` returns; over 1 MiB or 1000 messages the client is removed and closed with 1013, aborted if it cannot be told.
- Messages are serialized once and shared by reference across outboxes, so fan-out memory is bounded by the per-client cap.
- Sub/unsub acks go through the same outbox, placing them exactly at `L` relative to data; unsub removes the subscriber before enqueuing its ack.
- Raw RFC 6455 framing: masking, RSV, opcodes, fragmentation with interleaved control frames, 4096-byte limit checked before payloads, 1002/1003/1007/1009/1008 as specified.
- Pings every 2 s; any received frame refreshes a 10 s idle deadline checked every 0.5 s.
- HTTP headers and body are read under a 10 s timeout; SIGTERM closes every socket with 1001 and exits 0, with a 2.5 s hard backstop.

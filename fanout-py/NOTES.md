# How it stays correct

- One asyncio event loop, so publish/subscribe/unsubscribe critical sections are synchronous and atomic: a subscriber reads `last` and joins the set in one step, so nothing slips between L and L+1.
- Publish increments the topic counter and enqueues the same encoded frame to a snapshot of subscribers before replying `200`; numbering has no gaps and per-client order is enqueue order.
- Each client has one FIFO outbox drained by its own writer task; enqueue never awaits, so a slow client cannot delay a publisher or another client.
- "Waiting" means not yet read by the client, not merely handed to the kernel. Pings carry an id and sit in the same ordered stream; a pong proves the peer consumed everything enqueued before that ping, so only pongs retire the pending-message count.
- A ping goes out at least every 1 s and every 100 data messages, so a responsive client's count stays near zero while a silent one reaches 1001.
- Over 1 MiB of undrained frame bytes or 1000 uncredited messages, the client is unregistered and closed 1013; if it cannot be told, the transport is aborted.
- Messages are serialized once and shared across outboxes, so fan-out memory is bounded by the per-client cap.
- Sub/unsub acks use the same outbox, placing them exactly at L; unsub removes the subscriber before enqueueing its ack.
- Raw RFC 6455 framing: masking, RSV, opcodes, fragmentation with interleaved control frames, 4096-byte limit checked before payloads, 1002/1003/1007/1009/1008 as specified.
- Pings every <=3 s; any received frame refreshes the 10 s idle deadline, checked every 0.5 s.
- HTTP head/body under a 10 s timeout; SIGTERM closes every socket 1001 and exits 0, with a 2.5 s hard backstop.

# How it stays correct

- One mutex guards the topic map (per-topic counter `last` + subscriber set). Publish takes it, bumps `last`, and appends one shared pre-framed message to every subscriber's queue before answering 200: numbering has no gaps and publishes are ordered.
- `sub`/`unsub` take the same lock, change the subscriber set and append their reply to the same per-client queue. So the reply carries L and exactly the messages above L follow it; after an unsub reply nothing more is queued.
- Appending never blocks: per-client queue is a VecDeque under a small mutex plus a Notify. Each connection has one task that owns the socket and both reads and writes (tokio select!), so a stuck socket only stalls its own task.
- Over 1000 queued messages or 1 MiB of queued `data`: the queue is freed, the client marked closed (no further appends, so no gaps can be hidden), `dropped` incremented, and its task sends close 1013 after any half-written frame. If that cannot be written within 1.5 s the socket is reset (SO_LINGER 0).
- Listener SO_SNDBUF is 64 KiB (inherited by accepted sockets) so non-reading clients back up into our queue quickly.
- Server close: send close frame, shut down the write side, keep reading/discarding until EOF or 1.5 s, so the peer reliably sees the close code (no RST from unread data).
- Frame parser checks RSV, mask, opcode, control length/fragmentation and message size from the header alone (1009 before the payload arrives); UTF-8 is checked on the full message.
- Pings every 2 s; any received byte refreshes liveness; 10 s of silence closes with 1001.
- HTTP requests (and the upgrade) must complete within 10 s; WebSocket and HTTP parsing are hand-written; SHA-1/base64 are local.
- SIGTERM: stop accepting, every connection closes with 1001, exit(0) once all are gone or after 2.2 s.

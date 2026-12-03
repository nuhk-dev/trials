# How it stays correct

- Single-threaded: a publish takes the topic's next number and queues the frame to every current subscriber in one synchronous step, then answers 200. No gaps, no reordering.
- `sub` reads `last` and joins the topic in the same synchronous step, and the answer goes through the same per-client FIFO as messages. So everything up to `last` is queued before the answer and everything after `last` is queued after it. Repeat subs and unsubs work the same way.
- Every outbound frame (hello, answers, messages, pings, pongs) goes through one per-client queue. A flush once per event-loop turn moves the queue into the socket (corked), and only while the socket does not need draining. A slow socket only affects its own queue.
- "Waiting" means queued by us and not yet accepted by the socket (the kernel buffer does not count, so a burst on top of a full kernel survives). Over 1000 messages or 1 MiB of payload waiting (after one more flush attempt), the client is dropped: queue discarded, 1013 close written, socket half-closed, destroyed 1 s later.
- Frames are shared Buffers (built once per publish), so memory does not scale with the number of subscribers.
- The WebSocket protocol is written by hand. It checks the header (RSV, opcode, mask, control rules, fragmentation state, and the 4096-byte limit) before waiting for the payload. UTF-8 is decoded incrementally in fatal mode.
- Keepalive: a ping goes out at least every 2 s. A client silent for more than 10 s is closed, and the socket is destroyed 1 s later.
- HTTP: a per-connection 10 s timer (cleared when the first response finishes or on upgrade), plus Node's request and headers timeouts.
- On close, a client is removed from every topic, its queues are released, and its timers are cleared. A topic with no listeners keeps only its number (or is deleted if it never had a message).
- SIGTERM: every WebSocket gets close 1001. The process exits 0 once all sockets are gone, or after 1.5 s at most.

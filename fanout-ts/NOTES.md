# How fan-out stays correct

- One thread: a publish (number the message, hand it to every current subscriber) and a sub (read `last`, queue the reply, register) each run as one synchronous step, so they never interleave.
- Every message the server sends goes through one ordered queue for each client. The `sub` reply is queued before any message above L, so the client gets every message after L once, in order. `unsub` removes the client before its reply is queued.
- A published message is encoded to a WebSocket frame once, and every subscriber gets the same Buffer. Memory grows with the number of distinct messages, not with subscribers.
- The 200 is written only after the hand-off, so a later publish always gets a later number.
- Per client: queued bytes and count plus bytes written but not yet flushed. Over 1 MiB or over 1000 messages: the queue is dropped, `dropped` is incremented, close 1013 is written behind at most ~16 KB of socket buffer, and the socket is destroyed after 1 s if it has not ended.
- The server writes to the socket only while it does not need a drain. A slow reader never blocks a publisher or another client. Its queue is capped, then it is cut off.
- A timer every second sends a ping every 2 s and closes clients that have sent nothing for 10 s. Closing ones are destroyed 1 s later.
- The frame parser rejects reserved bits, unknown opcodes, unmasked frames, bad fragmentation, and control frames that are too long or fragmented (1002). It checks message size from the header (1009, before the payload arrives), rejects binary (1003) and checks UTF-8 when a message completes (1007).
- HTTP: Node's `headersTimeout`/`requestTimeout`/socket timeout of 9 s, checked every 0.5 s, so an unfinished request or upgrade is closed in under 10 s.
- When a socket closes or is closed, the client leaves every topic set and the client set, its queues and read buffers are dropped, and a socket that cannot be told is destroyed at once. A topic keeps only its counter; its subscriber set is deleted when empty. A full GC is asked for within 2 s after clients go away.
- SIGTERM: close 1001 to every client, close the listener, exit 0 after 0.8 s.

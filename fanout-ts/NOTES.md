# How it stays correct

- One thread, no awaits on the hot path: a publish numbers its message and queues it to every current subscriber in one synchronous step; a `sub` adds the client and queues `{sub, last}` in one step. Nothing can interleave, so "exactly the messages above L" and publish ordering hold by construction.
- Each client has one FIFO for all text frames (hello, sub/unsub replies, messages), so replies and messages leave in the order they were decided. After `unsub` the client is out of the topic's set before the reply is queued.
- Each message frame is encoded once and the same Buffer is shared by all subscribers (memory is not multiplied by fan-out).
- Per client, at most one ~64 KB batch is handed to the socket at a time; the rest waits in our queue. Waiting = queue + in-flight batch. Over 1000 messages or 1 MiB of data: the queue is dropped, a 1013 close is written, and the socket is destroyed 1 s later if it has not closed. A publisher never waits on any socket.
- Any close (protocol error, slow, idle, SIGTERM, peer close) detaches the client from all topics at once and starts a 1 s kill timer; the socket `close` event frees the rest. A peer that just drops the TCP connection is destroyed at once.
- Per topic only a counter lives forever (numbering must never restart); subscriber Sets exist only while non-empty, so a dead client leaves nothing behind. Pongs stop at 1 MiB unread.
- WebSocket framing is hand-written: RSV, mask, opcode, control-frame and fragmentation checks give 1002; binary 1003; size is checked from the header (1009) before the payload arrives; UTF-8 via `buffer.isUtf8` (1007); JSON/keys/topic/200-topic limit give 1008.
- Pings every 2 s; any received byte counts as activity; 10 s of silence closes the client.
- HTTP: headers/request timeouts (9-9.5 s, checked every 250 ms) and a 9.5 s idle socket timeout close stalled connections.
- SIGTERM: stop listening, send 1001 to every WebSocket, exit 0 when all are gone or after 2 s.

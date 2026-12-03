# How it stays correct

- Each topic has a mutex. Publish increments the counter, builds the frame once, and appends it to every subscriber's queue while holding that lock, then answers 200.
- Sub/unsub change the subscriber set and queue their reply while holding the same topic lock. So `last` splits the topic exactly: everything at or below L was queued before the reply and everything above L after it. After an unsub reply, nothing more from that topic is queued.
- Each client has one FIFO queue (mutex + slice) and one writer goroutine. Enqueueing never blocks, so a publisher never waits for a client. Frames are shared between clients and never copied per client.
- The backlog is counted per client: more than 1000 messages or 1 MiB of data drops the queue, marks the client as closing, and sets a 1 s write deadline. The writer then sends close 1013, or the deadline breaks a stuck write. A 1.5 s timer tears the connection down regardless.
- Every close works the same way: the queue is cleared, the writer sends the close frame, half-closes TCP and sets a 1 s read deadline, and the reader drains to EOF. Teardown is guarded by `sync.Once`. It closes the socket, takes the client out of the registry and its topics (the reader goroutine owns the topic set), and frees the queue.
- A sweeper runs every 500 ms. It pings any client that hasn't been pinged for 2 s and closes (1001) any client with no bytes read for 10 s.
- The WebSocket parser is hand-written. It checks RSV, mask, opcode, control-frame size and fragmentation (1002), size before reading the payload (1009), binary (1003), and UTF-8 on the complete message (1007). Commands are JSON with exactly one key; anything else gets 1008.
- HTTP uses net/http with 10 s read, header and idle timeouts. Deadlines are cleared after the hijack.
- SIGTERM: the listener closes, every client gets close 1001, and the process waits at most 2.5 s for the registry to empty, then exits 0.

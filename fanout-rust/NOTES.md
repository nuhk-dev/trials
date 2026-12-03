# How it stays correct

- One hub mutex guards topic counters, subscriber sets and per-client topic sets. A publish numbers its message and pushes it into every subscriber's queue under that lock, so numbers have no gaps and order is the same for everyone.
- `sub`/`unsub` replies are queued into the same per-client FIFO under the same lock, so a `sub` reply with L sits exactly between messages <= L and > L; after an `unsub` reply nothing of that topic is queued.
- Pushing into a queue never blocks: it is a short mutex plus a `Notify`. Each client has its own writer task, so a slow or dead socket only stalls its own writer, never a publisher or another client.
- A published frame is encoded once and shared (`Arc<[u8]>`) by all queues. A queue counts messages and bytes until they are flushed to the socket. Over 1000 messages or 1 MiB, the queue is emptied, a 1013 close is queued, and a timer breaks the connection after 1.5 s if the close cannot be written.
- Every close path (protocol error, client close, idle, SIGTERM, slow) sets `closing` once and starts a kill timer, so a connection always ends in bounded time. Cleanup removes the client from every topic and frees its queue.
- The writer pings every 2 s. Any frame received refreshes `last seen`, and after 10 s of silence the client is closed (1001), at the latest 1 s later.
- Frames are parsed by hand. Header checks (RSV, mask, opcode, fragmentation, control length, binary, size > 4096) run before the payload is read, so the close goes out at once. The rest of the bad frame is then skipped, and the server waits for the peer's close.
- HTTP is parsed by hand with a 10 s deadline per request (head and body) and keep-alive. Chunked bodies and `Expect: 100-continue` are handled. Responses that close the connection half-close and drain it first, so the peer is not reset.
- On SIGTERM every socket gets a 1001 close. The process waits up to 2 s for them to finish, then exits 0.

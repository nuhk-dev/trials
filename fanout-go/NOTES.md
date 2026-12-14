# How it stays correct
- The hub mutex serializes publish numbering with sub/unsub: a publish assigns n and hands it to every subscriber atomically, so a racing sub never misses it, and sequential publishes keep numbering and delivery order.
- sub registers, reads the topic's highest seq, and enqueues {"sub",last} under the same lock: exactly the messages above last follow it, in order, once. Resub answers the same way, nothing twice, nothing missing.
- unsub removes the client, strips queued messages of that topic from its queue, then enqueues the answer: nothing of that topic follows it.
- Each client has a queue drained by its own writer goroutine; publishers only append under a mutex, so slow, silent or vanished clients never delay a publisher or each other.
- Slow-client limits count only what waits in the program's queue: more than 1000 messages or more than 1 MiB of data not yet handed to the socket. Bytes the kernel has accepted belong to a client that keeps reading, so a client that keeps up is never dropped.
- Passing a cap marks the client slow: counted in /stats "dropped"; the queue is kept, so a client that reads again gets a gap-free prefix, then close 1013, then the connection ends; a wedged writer is force-closed within 2 s.
- gorilla/websocket enforces 1002 framing, 1007 UTF-8 and 1009 over 4096 bytes (closing without reading the rest); binary answers 1003; bad JSON, unknown keys and the 201st topic answer 1008.
- The writer pings every 2 s; a client silent for 10 s is closed (1001). SIGTERM closes every socket with 1001 (1 s write deadline) and exits 0 within ~1.3 s.
- gorilla/websocket (BSD-3) implements RFC 6455 framing, masking, fragmentation, control frames and the close handshake; everything above is the fan-out logic.

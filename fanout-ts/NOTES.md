# Fan-out notes

- One Node event loop: each publish and each sub/unsub is handled to completion before the next, so the reported L and the stream above it cannot interleave.
- A topic stores only its next sequence number and its subscriber set; no message history is kept.
- Every client owns one FIFO of serialized text frames; hello, sub/unsub answers, and topic messages all enter it, preserving per-connection order.
- At most one frame is in flight per client. Publish only appends to FIFOs and returns, so a stalled client cannot delay a publisher or another client.
- A FIFO over 1000 messages or 1 MiB of data detaches the client, drops its FIFO, and closes it with 1013; a 1 s fallback terminates a socket that cannot take the close.
- `ws` (MIT) provides RFC 6455 framing: masking, fragmentation with interleaved control frames, UTF-8 checks, close/ping/pong, and the 1002/1007/1009 protocol close codes; `maxPayload` is 4096.
- `/ws` handshakes are validated ourselves (GET, HTTP/1.1+, Upgrade/Connection tokens, version 13, 16-byte key); any other request to `/ws` is 400 and its socket closes.
- Binary messages close with 1003; bad JSON, bad topics, unknown keys, and a 201st topic close with 1008.
- The server pings every 2 s and closes clients that have sent nothing for 10 s, with a 1 s terminate fallback.
- HTTP headers and bodies have a 9.5 s deadline; upgraded sockets clear HTTP timeouts. SIGTERM sends close 1001 and exits 0 after 1.5 s.
- Close/error removes the client from every topic set and clears its FIFO and timers.

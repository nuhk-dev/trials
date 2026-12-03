# How fan-out stays correct

- One asyncio event loop, standard library only; HTTP and RFC 6455 framing are hand-written in `app.py`.
- Publish is fully synchronous: bump the topic counter, encode the frame once, append it to every subscriber's queue. There is no `await` in that path, so numbering has no gaps and a `200` means every subscriber already holds the message.
- `sub` and `unsub` are also synchronous. `last` is read and the subscriber set changed in one step. The reply goes into the same per-client FIFO as messages, so exactly the messages above L follow it, and none follow an `unsub` reply.
- Each client has its own writer task that drains its queue into the socket and awaits backpressure. Publishers never wait on a socket, so a slow client cannot delay anyone else.
- Messages still waiting (not yet passed to the transport, which is capped near 64 KiB) are counted. Over 1000 messages or 1 MiB: the queue is dropped, a 1013 close is written straight to the transport, and an abort timer (1.5 s) breaks the connection if the peer can't take it.
- A server-initiated close always detaches the client from every topic first, so a closed client never receives a partial stream.
- A heartbeat runs every 0.5 s. It pings at the front of the queue every 2 s and closes a client with 1001 after 10 s with no bytes received; the abort follows 2 s later.
- The frame parser checks RSV, mask, opcodes, control-frame size and FIN, and fragmentation state before reading a payload. 1009 and 1003 are raised from the header alone.
- Closes send a close frame and half-close, then drain input until EOF or 2 s, so the peer gets the close frame rather than a reset.
- Each HTTP request (including the upgrade) has 10 s to arrive in full. Bodies are capped at 1 MiB, and `Expect: 100-continue` and chunked bodies are supported.
- SIGTERM: stop accepting, abort idle HTTP connections, send 1001 to every WebSocket, wait at most 2 s, then return from `asyncio.run` (exit status 0).

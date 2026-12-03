# How fan-out stays correct

- Standard library only; WebSocket (RFC 6455) framing is hand-written in `main.go`.
- Each topic has one mutex guarding its counter and subscriber set. Publish numbers the message and appends it to every subscriber's queue under that lock, so numbers have no gaps and the order is the same everywhere.
- Subscribe and unsubscribe take the same lock to join or leave, read L, and queue their reply. Every message with n <= L is queued before the reply and every n > L after it, so nothing is lost or sent twice.
- Each client has one ordered outbound queue (replies plus messages) behind a mutex. Appending never blocks, so a publisher never waits on a socket. One writer goroutine per client empties the queue in batches and is the only goroutine that writes to the socket.
- Slow clients: the queue counts its messages and their `data` bytes. Past 1000 messages or 1 MiB, the queue is dropped and a 1013 close is queued. The write deadline becomes 1 s, the read deadline 2 s, and a 2.5 s timer forcibly closes the socket. `dropped` is incremented once.
- Each message is encoded into a frame once and that frame is shared by all its subscribers. A small kernel send buffer (64 KiB) keeps queued data visible to the limits and keeps memory bounded.
- Liveness: the writer sends a ping every 2 s. Each socket read pushes the read deadline 11 s ahead, so a silent client is closed with 1001.
- The reader checks frames in order: RSV, opcode, control rules, mask, fragmentation, binary (1003), then size (1009, checked from the header before the payload is read). Text is checked as UTF-8 (1007), then as a command (1008).
- After any close begins, the reader discards input until the peer's close frame arrives or the deadline passes. Then it waits for the writer, closes the TCP connection and unsubscribes from every topic, so a dead client frees everything it used.
- HTTP uses ReadHeaderTimeout, ReadTimeout and IdleTimeout of 10 s. SIGTERM sends 1001 to every client, waits at most 2.6 s, then exits 0.

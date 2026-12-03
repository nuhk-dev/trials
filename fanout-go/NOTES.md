# How fan-out stays correct

- Standard library only; WebSocket (RFC 6455) framing is hand-written in `client.go`.
- Each topic has one mutex guarding its counter and subscriber set. A publish numbers the message and appends it to every subscriber's queue while holding it, then answers `200`.
- `sub`/`unsub` change the set and queue their reply under the same mutex, so the reply sits exactly between messages `<= L` and `> L` in the client's FIFO queue: no gap, no duplicate, even with racing publishers.
- Per client: one reader goroutine (commands, in order) and one writer goroutine (drains the queue with writev). Enqueueing never blocks, so a slow client can't stall a publisher or other clients.
- Queued counts include frames still being written. Over 1000 messages or 1 MiB of data means the queue is dropped, `dropped` goes up and a 1013 close starts. A write deadline of 0.8 s breaks the socket if the close can't be written.
- Kernel send buffer set to 64 KiB, so unread data builds up in our queue where the limits can see it.
- Every read pushes a 10 s deadline forward. The writer pings every 2.5 s.
- Protocol errors close with 1002/1003/1007/1009/1008. A frame header that is too large is rejected before its payload is read. After our close frame we half-close and drain input for a moment, so the peer gets the close rather than a reset.
- A dead client is removed from every topic by its reader on exit and dropped from the registry.
- HTTP timeouts of 10 s cover slow requests and slow upgrades. SIGTERM closes every socket with 1001 and exits within about 2 s.

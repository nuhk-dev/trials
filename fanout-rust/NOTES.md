# How it stays correct
- One mutex guards all topics. A publish takes the next number and queues the frame for every subscriber while holding it, so numbers have no gaps. It answers 200 only after that, so every listener had the message before the answer.
- `sub` reads `last`, adds the client and queues the `{"sub","last"}` reply all under that same lock. Every message up to `last` is already ahead of the reply in the client's FIFO queue, and every later one comes after it. `unsub` removes the client and queues its reply under the lock, so nothing from that topic follows the reply.
- Each client has a FIFO queue and its own writer task. Publishers only append to the queue, never wait on a socket, so a slow client cannot hold up anyone else.
- The counters cover frames that are queued or still being written. Past 1000 frames or 1 MiB of data, the queue is cleared and close 1013 is set. The writer stops in mid-write, finishes the current frame and sends the close, all within 1.5 s; if it can't, the socket is dropped. A client is never left open with a message missing.
- Topic frames are serialised once and shared by `Arc` across all queues. The server send buffer is kept small, so the backlog shows in our counters rather than hiding in the kernel.
- The frame parser checks RSV, opcode, mask, control frame length and fragmentation, and checks the size from the header (1009 before the payload arrives). Text is checked as UTF-8 piece by piece.
- The writer ticks every 500 ms. It pings every 2 s and closes the client after 10 s with no bytes from it.
- HTTP requests and upgrades must finish within 10 s. On disconnect the client leaves every topic and both tasks end.
- On close, it waits briefly for the peer's close frame or EOF so a TCP reset does not lose our close frame. On SIGTERM every socket gets close 1001 and the process exits within about 2.4 s.

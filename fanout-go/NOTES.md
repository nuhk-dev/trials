# Fan-out notes

- One hub mutex serializes publish numbering, enqueue, subscribe and unsubscribe. The sub ack is enqueued in the same critical section, so a client starts exactly at L+1 with no gap or duplicate.
- Each client has one FIFO queue and one writer goroutine. Publishers only append pointers to immutable, pre-encoded frames and never wait on a socket.
- Pending data is capped at 1000 messages or 1 MiB. Crossing either cap removes the client from its topics and requests close 1013; writes have a 400 ms deadline, so publishers are not delayed.
- Published frames are shared by all subscribers, keeping memory proportional to the pending window rather than the client count.
- The writer pings every 1.5 s. The reader has a 10 s deadline reset by every client frame, including pongs.
- The parser enforces masking, RSV bits, opcodes, fragmentation, control-frame limits, UTF-8, and the 4096-byte message cap.
- On the WebSocket, unknown or duplicate JSON fields, bad topics, and a 201st subscription close with 1008.
- SIGTERM stops accepting, requests close 1001 on every connection, waits briefly, then exits 0.

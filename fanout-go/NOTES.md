# How it stays correct

- One hub mutex serializes publish numbering with sub/unsub. A publish assigns
  n and enqueues to every subscriber atomically, so a subscriber never misses
  a message racing with it: it is registered before the publish (and gets it)
  or its "last" already covers it. Sequential publishes keep numbering and
  delivery order because both happen under this lock.
- sub registers the client, reads the topic's max seq, and enqueues the
  {"sub",last} answer under the same lock: exactly the messages above last
  follow the answer, in order, once. Resub answers the same way; queued
  messages are all <= last, future ones arrive after.
- unsub removes the client, strips its queued messages of that topic, then
  enqueues the answer — after the answer nothing of that topic follows.
- Each client has a bounded queue (1000 messages / 1 MiB of data) drained by
  its own writer goroutine; publishers only append under a mutex, so slow,
  silent or vanished clients never delay a publisher or each other.
- Passing the cap marks the client slow (1013, counted in /stats "dropped"),
  drops the queue, and the writer flushes a close frame with a 1 s deadline;
  a dead socket write fails and the connection is torn down.
- gorilla/websocket enforces 1002 (framing), 1007 (UTF-8) and 1009 (4096-byte
  limit, closing without reading the rest); binary is answered 1003, bad
  JSON/unknown keys and a 201st topic are 1008.
- The writer pings every 2 s; a client silent for 10 s is closed. SIGTERM
  closes every socket with 1001 (1 s write deadline) and exits 0 in ~1.3 s.

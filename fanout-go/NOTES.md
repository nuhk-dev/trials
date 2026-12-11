# How this stays correct
- One hub mutex guards counters, subscriber sets and queues: publish = "assign n,
  append to each subscriber" is atomic, so numbers never gap and a 200-reply means
  every subscriber then holds the message. Sub/unsub under the same lock put the
  ack exactly between message sets: after last=L exactly L+1.. follow, once.
- Per-client queues hold pre-built frames; only the writer touches the socket, so
  a stalled client never blocks anyone; queue order = publish order.
- Overflow (>1000 msgs or >1 MiB queued) flags at append, counts `dropped`, arms a
  1.2 s write deadline: a blocked writer aborts, tries close(1013), breaks the link.
- The reader enforces masking, RSV, opcodes, control limits, fragmentation, UTF-8
  and size (1009 from the declared length). Pings every 2 s; 10 s read-idle close;
  teardown frees state; SIGTERM sends 1001 in <3 s.
- HTTP requests get a 10 s read window over headers *and* body (ReadTimeout plus a
  deadline in the handler): silent, half-header and half-body connections die on
  schedule; IdleTimeout, not ReadTimeout, governs keep-alive waits between requests.

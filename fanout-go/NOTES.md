# How this stays correct
- One hub mutex guards topic counters, subscriber sets and client queues, so publish =
  "assign n, append to each subscriber" is atomic: numbers never gap, and a 200-reply
  means every subscriber at that moment already holds the message.
- Sub/unsub run under the same lock, so the ack sits exactly between the old and new
  message set: after "last=L" exactly L+1.. follow, once, even while publishers race.
- Per-client queues hold pre-built frames; only the writer goroutine touches the socket,
  so a stalled client never blocks a publisher or another client.
- Overflow (>1000 queued msgs or >1 MiB queued data) flags the client at append time,
  counts `dropped`, and arms a 1.2 s write deadline: a blocked writer aborts, tries
  close(1013), then breaks the link — bounded to ~2 s.
- Per-client order is queue order = publish order; pings/pongs prepend, never reorder.
- The reader enforces masking, RSV, opcodes, control limits, fragmentation, UTF-8 and
  size (1009 from the declared length, before reading the body).
- Pings every 2 s, 10 s read idle; teardown frees state; SIGTERM sends 1001 in <3 s.

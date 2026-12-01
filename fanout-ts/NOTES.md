# Fan-out notes
- The event loop makes publish atomic: bump the topic counter, queue to the
  current subscribers, then write 200. Subscribe reads the same counter, joins
  the set, then replies, so a racing publish is either in `last` or delivered
  as the next numbered message, never both and never lost.
- No history is kept; `last` is the live per-topic counter.
- Per client: queue plus 64 KiB socket high-water mark. Messages count as
  waiting until their write callback fires. >1000 waiting or >1 MiB of data
  closes 1013; a 1 s timer destroys the socket if the close cannot be sent.
  Slow clients leave topic sets immediately and their queues are dropped.
- Frames are encoded once per publish and shared, so slow clients do not
  duplicate payload memory. The parser enforces masking, RSV, opcodes,
  fragmentation, control limits, UTF-8 and the 4096-byte cap. Pings every 2 s;
  10 s without inbound bytes closes 1001. SIGTERM sends 1001 and exits 0.

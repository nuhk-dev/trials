# Fan-out notes
- Publish is atomic: bump the topic counter, queue to current subscribers,
  then write 200. Subscribe reads the counter, joins the set, then replies,
  so a racing publish is in `last` or the next numbered message, never both.
- No history; `last` is the live counter. Publishing with no subscribers
  allocates no frame.
- Per client: queue plus 64 KiB socket high-water mark; messages count as
  waiting until their write callback fires. >1000 waiting or >1 MiB closes
  1013, with a 1 s destroy timer. Slow clients leave topic sets at once and
  their queues are dropped.
- Frames are encoded once per publish and shared. The parser enforces masking,
  RSV, opcodes, fragmentation, control limits, UTF-8 and the 4096-byte cap.
- Every close path runs idempotent cleanup: remove from `clients` and topic
  sets, drop queue/timers/buffers, detach socket listeners. Rejected upgrades
  are destroyed on a timer. Pings 2 s; 10 s idle closes 1001; SIGTERM 1001, exit 0.

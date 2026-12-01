# Notes

- Global mutex serialises publish/sub/unsub; each publish numbers and
  enqueues under it, so every client sees each topic's messages once in order.
- Subscribe queues its `last` answer under the same lock; racing publishes
  land after it. Re-sub duplicates nothing; unsub removes before answering.
- Reader and writer share a bounded queue; enqueue never touches a socket,
  so a slow client cannot stall publishers or other clients.
- Limits (1 MiB data, 1000 messages, 8 MiB frames) are checked on enqueue;
  overflowing clients are detached and sent 1013 (or the socket is shut).
- Frames are built once per publish and shared by reference.
- Writer: bounded writes, pings every 2s. Reader: 4096-byte cap,
  fragmentation, UTF-8, 10s silence. SIGTERM: 1001, exit 0.

# How this stays correct

- `ws` (MIT) does the RFC 6455 wire: unmasked/reserved-bit/unknown-opcode/short-control/
  broken-fragmentation → 1002; bad UTF-8 → 1007; `maxPayload: 4096` → 1009 from the frame
  header; pings and close are echoed. Here: 1003 (binary), 1008 (bad JSON/key/topic, >200).
- Handshake validated per RFC 6455 5.2.1 (Connection token, Upgrade token, key, version 13)
  → 400; POST /ws → 405. A peer close is answered, then the socket is FINed and destroyed
  500 ms later, so a peer that lingers after the close still leaves /stats within 2 s.
- Numbering and hand-off are one synchronous block (n = seq+1, enqueue every subscriber,
  answer): no gaps, an answered publish reached every subscriber of that moment, publish
  order = start order. `sub` snapshots seq then subscribes: each client sees every message
  from L+1 once, in order.
- Per client: queue + send callbacks counting messages and data bytes; over 1000 messages
  / 1 MiB → 1013 in 100 ms, torn down 900 ms later if it never reads; pumping stops at
  64 KiB buffered; closes run in timers, never in the publish path. Ping every 3 s; silent
  10 s → closed next tick. Sockets stalled mid-HTTP die 10 s after their last byte. SIGTERM.

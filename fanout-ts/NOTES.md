# How this stays correct

- `ws` (MIT) does the RFC 6455 wire: unmasked frames, reserved bits, unknown opcodes,
  control-frame length/fragmentation and broken fragmentation all close 1002; bad UTF-8
  closes 1007; `maxPayload: 4096` closes 1009 from the frame header, before the body arrives;
  pings are answered with the same payload; a close is echoed then the socket ends.
  Binary is checked here (1003); so are 1008 (bad JSON/key/topic, >200 topics).
- Numbering and hand-off are one synchronous block: `n = seq+1`, then the message is queued
  for every current subscriber, then the publish is answered. So numbers never gap, an
  answered publish was already handed to every subscriber of that moment, and publish order
  equals start order (Node is single-threaded).
- `{"sub":t}` reads `seq` first and subscribes right after, in the same block. No history is
  kept: the messages above `L` are exactly the ones published later, so each is sent once,
  in order, from `L+1`; re-subscribing adds nothing and sends nothing twice.
- Per client: a queue plus `ws.send` callbacks. Pending counts messages and `data` bytes;
  over 1000 messages or 1 MiB it closes 1013 in 100 ms (well inside 2 s), and a peer that
  never reads is torn down (`closeTimeout` + a 900 ms force `terminate`). Pumping stops at
  64 KiB buffered, so a stalled socket cannot grow the heap unbounded.
- Publish cost is one `JSON.stringify` plus one enqueue per subscriber; closing a slow client
  happens in a timer, never in the publish path, so 100 unread clients delay nobody.
- Ping all clients every 3 s; anyone silent (no pong) for 10 s closes on the next tick.
- SIGTERM: stop listening, close every socket 1001, exit 0 within 1.2 s.
- `requestTimeout` 10 s kills half-finished HTTP requests and upgrades; every client's state
  (queue, subscriptions, timers) is freed on close.

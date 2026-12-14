# How this stays correct

- The upgrade handshake is answered here per RFC 6455 §4.2.2: GET, an `Upgrade`
  header containing the `websocket` token, a `Connection` header containing the
  `upgrade` token (so "keep-alive, Upgrade" from browsers/standard clients passes),
  a non-empty `Sec-WebSocket-Key`, version 13; `Sec-WebSocket-Accept` is
  base64(SHA1(key + GUID)). Everything else is 400 (non-GET 405, other paths 404).
- `ws` (MIT) Receiver/Sender do the wire: unmasked frames, reserved bits, unknown
  opcodes, control-frame length/fragmentation, broken fragmentation -> 1002; bad
  UTF-8 -> 1007; `maxPayload: 4096` -> 1009 from the frame header, before the body
  arrives; pings answered with the same payload; a close is echoed, then the socket
  ends (900 ms force-destroy if the peer never finishes). 1003 (binary) and 1008
  (bad JSON/key/topic, >200 topics) are checked here.
- Numbering and hand-off are one synchronous block: `n = seq+1`, then queue to every
  current subscriber, then answer the publish. Numbers never gap; an answered
  publish was already handed to every subscriber of that moment (single-threaded).
- `{"sub":t}` reads `seq` first, subscribes right after, same block: messages above
  `L` are exactly those published later, sent once, in order, from `L+1`;
  re-subscribing sends nothing twice.
- Per client: a queue; the socket write callback is when bytes stop "waiting".
  Over 1000 messages or 1 MiB of `data` pending -> close 1013 within ~100 ms
  (inside 2 s). Pumping stops at 64 KiB buffered, so a stalled socket cannot
  grow the heap. Closing a slow client happens in timers, never in the publish path.
- Ping every client every 3 s; anyone silent (no pong) for 10 s closes on the next
  tick. `server.timeout` 10 s drops sockets that send no bytes; `requestTimeout`
  drops half-finished requests; every client's state is freed on close.
- SIGTERM: stop listening, close every socket 1001, exit 0 within 1.2 s.

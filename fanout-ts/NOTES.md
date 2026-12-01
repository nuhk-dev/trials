# Fan-out notes

- The event loop is the lock: a `sub` reads `topic.n`, answers `last`, and joins the
  subscriber Set in one synchronous turn, so numbering, snapshot and later
  messages cannot interleave; every subscriber gets `n` in order, once.
- `publish` increments `n`, serialises one buffer, then enqueues it to each
  subscriber with non-blocking `ws.send`; the 200 is written after that.
- Each send tracks its data bytes/messages until ws flushes it. Crossing 1 MiB
  or 1000 queued marks the client slow: close 1013, terminate after 1 s.
- ws enforces RFC 6455: 1002 bad frames, 1007 bad UTF-8, 1009 over 4096
  bytes (maxPayload stops before reading the rest), auto-pong and close echo.
- A 1 s sweep pings well inside 3 s and closes clients silent for over 10 s.
- Per-socket 10 s deadlines close unfinished HTTP requests or upgrades.
- SIGTERM: stop accepting, close all with 1001, exit 0 after 1 s.

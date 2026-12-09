# How it stays correct
- Single-threaded: numbering a publish and handing it to the subscriber set is
  one synchronous block, so `200` means "already handed to every subscriber";
  per-client order equals numbering order, and subscribes race publishes safely.
- No history stored: `sub` answers with the current max L and later messages are
  enqueued the instant they are numbered, so exactly L+1.. arrives once, in
  order, or the client is closed.
- One FIFO pump per client; a message is one write of a shared [header, payload]
  buffer, so a stalled socket cannot delay publishers or other clients.
- Queue > 1 MiB of data or > 1000 messages: close with 1013 (flushed if the
  client can still be told, hard destroy by 1.9 s otherwise); count `dropped`;
  free the queue, so memory stays bounded against non-readers.
- Ping every 3 s; a 1 s sweeper closes clients silent > 10 s.
- Parser enforces masks/RSV/opcodes/control rules (1002), UTF-8 (1007),
  > 4096 closed at the header without reading the body (1009), binary (1003).

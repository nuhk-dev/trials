# How fanout-py stays correct
- WebSocket framing (RFC 6455) is delegated to sans-io `ServerProtocol` from
  BSD-3 `websockets`: masking, RSV, opcodes, fragmentation, UTF-8, ping/pong
  echo, close echo, size limits — close codes 1002/1003/1007/1009 come from it.
- HTTP is parsed by the app on the same socket, with a 10 s deadline on the
  request head and body, so stalled requests/connections die (rule 9).
- One global lock serializes publish numbering, subscribe and unsubscribe.
  Publishing enqueues into each subscriber's bounded per-client queue under
  that lock: a 200 means "handed to every subscriber at that moment"; topic
  numbers are gapless and ordered (rule 2). Subscribe reads `last` at the same
  instant, so exactly messages above L follow, once, in order, mid-publish too
  (rule 1); resubscribe can't duplicate: the ack queues behind all prior sends.
- Each client has its own sender task draining a FIFO, so a client blocked in
  drain() stalls nobody (rule 4). Depth 1000 msgs / 1 MiB data is checked at
  enqueue: shed with 1013 now, abort the transport 1.5 s later (rule 3). Once
  a close is in flight the sender freezes and the reader loop keeps reading,
  so messages queued after an idle-keepalive close (1011) still pile up and
  shed by the count limit — kernel buffers never hide them (rule 3+5).
- A keeper pings every 2 s and closes clients silent >10 s (rule 5). Sends run
  in synchronous sections, keeping frame order. SIGTERM: close 1001 all
  clients, flush, force-exit 0 within 3 s.

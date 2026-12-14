# How fanout-py stays correct
- WS framing is sans-io `ServerProtocol` (BSD-3 `websockets`): masking/RSV/opcodes/fragmentation/UTF-8/size limits -> 1002/1003/1007/1009.
- App parses HTTP/1.1 (keep-alive), 10 s per-request deadline (rule 9); 404
  unknown path, 405 wrong method (incl. non-GET /ws), 400 bad upgrade/body.
- sub/unsub topics validated `[a-z0-9.-]{1,60}`; else 1008.
- One global lock serializes publish numbering and (un)subscribe; publish
  enqueues to every subscriber under it: 200 = "handed to all subscribers at
  that moment", gapless ordered per-topic numbers (rule 2); subscribe reads
  `last` in the same instant, so exactly msgs above L follow, once, in order,
  mid-publish too (rule 1).
- Per-client sender drains its FIFO; a client in drain() stalls nobody (4).
  Depth counted at enqueue over msgs queued *behind the socket* (outbox +
  user buffer, 64 KB high-water), kernel send queue is not "waiting"; over
  1000 msgs / 1 MiB data: shed 1013, abort transport after 2 s (rule 3).
- Keeper pings /2 s, closes silent >10 s (rule 5). SIGTERM: 1001 all, exit 0.

# Fan-out — correctness notes

- A single global publish sequence (per-topic `n`, incremented synchronously) gives every subscriber a total order with no gaps.
- On `sub`, the server records `L` = current topic max and sets the client's cursor to `L`; it only enqueues messages with `n > cursor`, so it starts exactly at `L+1`.
- Delivery is checked against a per-`(client,topic)` cursor, so re-subscribe sends nothing twice and never omits, even racing a publish.
- Because JS runs one handler at a time, reading `L` and registering the subscription is atomic — no message can slip between them.
- `unsub` removes the topic before its ack; the flusher drops any still-queued message whose topic is no longer subscribed, so nothing is sent after the answer.
- Each client has its own queue + writer; a full/blocked queue only ever holds that one client, never a publisher or a peer.
- Slow detection (>\`1 MiB\` data or >1000 msgs pending) closes with 1013 within 2s; 500x1KB bursts stay under both thresholds and survive.
- A 1s timer pings every client (~every 2s) and closes any idle 10s with no inbound (no data, not even a pong) within 3s.
- WebSocket validation rejects unmasked/reserved/bad-fragmentation/control-too-big (1002), non-UTF8 (1007), >4096 (1009), binary (1003); malformed JSON/shape/oversub (1008).
- Memory: each client's queue is bounded by the slow threshold before it is dropped, keeping 300 clients well under 250 MB.

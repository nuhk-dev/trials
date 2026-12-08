# Fan-out design notes

Single asyncio task per connection reads HTTP, upgrades to WebSocket, then loops:
drain the per-client output queue, send a ping if due, read one frame with a
short timeout. One task per client means reads and writes never interleave
partially and every frame for a client leaves in order.

Delivery is exactly-once in order because each client keeps a single FIFO queue
and a per-subscription "last handed out" number; on subscribe the response is
the current counter and only later numbers are queued. Publishers run the
counter bump + fan-out as one synchronous block (no await), so numbering and
hand-off are atomic against racing subscribes.

Slow clients never hurt others: the publisher only appends to in-memory queues
(no send happens inline), so a peer that is not reading blocks only its own
drain task. A queue over 1000 messages or 1 MiB sets `dropped`; that client is
closed with 1013 within the next tick. A 500-message/1 KB burst stays under both
limits and survives.

Health: the server pings at least every 2.5 s; a client with no inbound frame
for 10 s is closed with 1001. All per-client state is dropped on disconnect, so a
dead client frees its memory.

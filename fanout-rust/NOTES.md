# Notes

All subscription state and topic sequence numbers live behind one mutex. A publish
increments the topic number and enqueues the serialized message to every subscriber
before the HTTP 200 is written. Sub/unsub acknowledgements are enqueued under the same
lock, so each client's outbound queue has one total order with no gaps or duplicates.

Each client has its own bounded queue (1000 messages / 1 MiB of data) and a writer that
never blocks a publisher. Writers use non-blocking socket writes and wait only on their
own socket. Overflow marks the client slow, counts it once, discards its queue, and asks
the writer to send 1013 (or break if a frame is already partially sent).

Payloads are shared with `Arc<str>` between subscribers and no topic history is kept, so
memory stays bounded. Pings go every 2 seconds; a 10 second read timeout closes idle
clients. A dead reader aborts its writer and frees the client and all topic references.

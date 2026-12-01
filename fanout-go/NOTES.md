# Notes

- One hub mutex serializes publish numbering, subscribe/unsubscribe, and queue appends.
- Subscribe snapshots `last`, registers the client, and queues the ack in that same critical section, so no message can slip between L and the subscription.
- Each client has one writer goroutine and one FIFO queue; publishers only append, never wait on a socket.
- Publish builds one JSON frame per message and shares it across subscribers, so slow readers do not multiply memory.
- A queue over 1000 messages or over 1 MiB of data is detached immediately and closed with 1013; its writer uses short write deadlines, so a blocked socket is broken if the close cannot be sent.
- Unsub acks and subscribe acks go through the same FIFO as messages, giving exact ordering.
- Client frames are parsed in one reader goroutine: masking, RSV, opcodes, fragmentation, control sizes, UTF-8, and the 4096-byte cap are enforced there.
- Oversized data frames are rejected from the length header without reading the payload.
- The writer pings every 2 s; a watchdog closes clients silent for 10 s, and every write has a deadline so no client can pin a goroutine.
- Detach removes the client from all topics and the stats count exactly once; queues are cleared on close.
- SIGTERM marks every client with close 1001, closes the listener, waits briefly, then exits 0.

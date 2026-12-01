# How it stays correct

- One mutex serializes publish, subscribe and unsubscribe. Publish numbers the message, builds the JSON once and enqueues it to every current subscriber before returning, so a 200 means all subscribers at that instant were handed it, in order and without gaps.
- Each client has one FIFO channel and one writer task, so messages are written in publish order and a publisher never waits on a socket.
- `sub` adds the subscriber and queues its `{last}` ack under the same lock, so a racing publish is either numbered at or below `last`, or queued after the ack. Resubscribe re-reads `last` and sends nothing twice.
- Atomic per-client counters close a client with 1013 once more than 1000 messages or more than 1 MiB of data wait, without delaying publishers or other clients.
- The frame reader maps protocol faults to 1002/1003/1007/1009; an independent watchdog pings every 3 s and closes silent clients at 10 s even when a writer is blocked.

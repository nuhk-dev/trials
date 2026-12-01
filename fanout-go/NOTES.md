# Fan-out

- One hub mutex serialises publish numbering, subscription changes and enqueueing.
- A sub ack is queued under that mutex with L; a racing publish is either already
  counted in L (and was not queued to this client) or gets n = L+1 and follows it.
- Each client has a private queue and exactly one writer goroutine. Publishers
  only append, never write, so a stalled peer cannot block them.
- Over 1000 queued messages or 1 MiB of data marks the client slow: it is detached
  from the hub, its queue is dropped, and the writer sends 1013 with a short
  deadline before tearing the socket down.
- A publish frame is encoded once and shared by all subscriber queues.
- Per-write deadlines, 2 s pings and a 10 s last-read timer reap dead/silent peers
  and free their subscriptions and memory.
- SIGTERM marks every client, wakes the writers to send 1001, waits up to 2 s,
  then exits 0.

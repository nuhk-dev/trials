# How fan-out stays correct
1. Single loop: publish() numbers and enqueues to all subscribers with no
   await between, so numbering, hand-off and the 200 are atomic (rules 1, 2).
2. Sub registers the topic and reads high-water L atomically, then queues the
   ack; only future messages exceed L, the queue is FIFO, so L+1.. follow once.
3. Publishers only append to per-client deques, never await a slow socket, so
   one stalled reader cannot delay anyone (rule 4).
4. Queue holds messages not yet handed to the transport; above 1000 msgs or
   1 MiB of data the client gets close 1013 (aborted if unflushable) and is
   counted dropped. drain() high-water 64 KiB bounds memory (rules 3, 7).
5. Pinger every 2.5 s; silence (no pong) for 10 s closes the client (rule 5).
6. Frame parser: unmasked/RSV/bad opcode/fragmented control → 1002, binary →
   1003, bad UTF-8 → 1007, protocol/JSON errors → 1008, >4096 (checked at the
   header, payload unread) → 1009, control ping echoed, close echoed (rule 6).
7. HTTP head reads time out at 10 s; SIGTERM sends 1001 and exits 0 within 2 s.

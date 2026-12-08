# Retention service — correctness notes

State (policy + holds) is one checksummed snapshot rewritten atomically
(temp file, `fsync`, `rename`, directory `fsync`). A rename never tears, so the
record is always complete; any flip, truncation or empty file breaks the hash
and is treated as damaged.

Before any policy, or when records are damaged, nothing is deleted and `state`
is `"stopped"`; damaged changes return `503`, full-disk changes `507`.

A segment overlapping a hold is never deleted. Holds are durable and checked at
delete time, so a segment created after a hold is still protected.

Space: while `free < reserve`, delete oldest start first — ended more than the
camera `min` ago, then the rest. Age: ended more than `max` ago. The clock is
capped at newest-segment-end + 10 min; if it is not a whole number, no age
deletion happens and every segment counts as inside its `min`.

Deletion of one failing file never stops the others; the sweep runs every ~0.2 s.

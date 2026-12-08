# Retention — correctness notes

- Records (policy + holds) live in one checksummed file in `$STATE_DIR`, written via temp+fsync+rename+dir-fsync, so a 200 is durable across a power cut.
- A read that is empty, truncated, fails JSON parse, or mismatches its CRC is treated as damaged: nothing is deleted, `state` is `"stopped"`, changes return 503.
- Before any policy is set, nothing is deleted and `state` is `"stopped"`.
- Holds are matched by overlap per camera; any segment overlapping a held interval is never deleted by space or age rules.
- The clock is read from `$CLOCK_FILE` each time; if it is not a whole number, age deletes nothing and every segment counts as inside its `min`.
- For age/space the effective time is capped at 10 minutes past the newest segment end, so a wrong (fast) clock cannot mass-delete.
- Space: when `free < reserve`, delete oldest-start first, only segments ended more than their camera `min` ago, then the rest, until `free >= reserve`.
- Age: delete segments ended more than their camera `max` ago.
- Deletions run on a ~200 ms loop with a busy-guard; a single failure never stops the loop or the other files.
- A write that fails because the state disk is full returns 507 and changes nothing; deleting still proceeds and recovers when space returns.
- Memory holds ~60k small segment objects; no heavy dependencies keep RSS well under 160 MB.

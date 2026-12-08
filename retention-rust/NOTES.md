# Retention — how it stays correct

1. Durability: every policy/hold change is rewritten to `state.log` via temp file + `fsync` + atomic `rename` + dir `fsync`, so answered changes survive a power cut.
2. Crash recovery replays `state.log`; any CRC/truncation/empty mismatch marks records damaged and the service starts `"stopped"` (rule 6).
3. When damaged, mutations return `503` and the on-disk records are left untouched; when no policy is set yet, nothing is deleted either.
4. Holds are loaded from durable records before any deletion, so a segment overlapping a hold is never removed by rule 2 or 3 (rule 1).
5. Space (rule 2) deletes oldest-start-first, ending-`min`-ago first then the rest, until `free >= reserve`; age (rule 3) drops segments ended past `max`.
6. Clock (rule 4) is read fresh from `$CLOCK_FILE`, capped at newest-segment-end + 10 min; if it is not a whole number, no age deletion and every segment counts inside its `min`.
7. Individual `remove_file` failures are ignored so one bad file never blocks others (rule 5); full state disk yields `507` and nothing changes, recovering when space returns (rule 7).
8. Only small policy/hold structures are held in memory; segments are scanned on demand, keeping RSS well under 160 MB at 60k segments (rule 8).

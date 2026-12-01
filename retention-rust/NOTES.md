# Retention (Rust)
Pure std, no crates; builds offline with `cargo build --release`.
Records: one snapshot `$STATE_DIR/state.bin` = magic, length, payload, CRC32, end marker.
Damaged (changed byte, missing end, empty): delete nothing, changes 503, file untouched.
Missing: no policy yet (stopped, changes allowed).
Save: write `state.tmp`, fsync file, fsync dir, rename over `state.bin`, fsync file, fsync dir, then answer 200.
A crash leaves the old or new snapshot; if a complete `state.tmp` outlives a lost rename, startup promotes it.
Write failure (e.g. ENOSPC): 507, memory and disk unchanged; deletion continues; retries work when space returns.
If the state dir had to be created, its parent is fsynced so it survives a power cut.
Scan ~5x/s: only real camera dirs and regular files named exactly `<13 digits>-<1..60000>.mp4`; symlinks skipped, never followed.
Free = statvfs(f_bavail*f_frsize) of `$VIDEO_DIR`.
Holds (camera + half-open range) protect every overlapping segment.
Space: free < reserve -> delete oldest-start first across cameras, min-eligible before the rest, stop at reserve.
Age: >max. Time = min(clock, newest_end+10min); unreadable clock => no age/min preference; failed unlinks never stop the rest.

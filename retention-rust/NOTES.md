# Retention (Rust)
Pure std, no crates; builds offline with `cargo build --release`.
Records: one snapshot `$STATE_DIR/state.bin` = magic, length, payload, CRC32,
end marker. Truncated/empty/changed byte => damaged: delete nothing, changes
503, file left untouched. Missing file => no policy yet (stopped, changes ok).
Every change: write `state.tmp`, fsync, rename over `state.bin`, fsync dir,
then answer 200. Write failure (e.g. ENOSPC) => 507, memory/disk unchanged;
deletion continues and retries succeed once space returns.
Scan ~5x/s: only real camera dirs and regular files named exactly
`<13 digits>-<1..60000>.mp4`; symlinks are skipped and never followed.
Free = statvfs(f_bavail*f_frsize) of `$VIDEO_DIR`.
Holds (camera + half-open time range) protect every overlapping segment.
Space: if free < reserve, delete oldest-start first across cameras, min-eligible
before the rest, stopping once free >= reserve.
Age: >max. Time = min(clock, newest_end+10min); unreadable clock => no age/min preference; failed unlinks never stop the rest.

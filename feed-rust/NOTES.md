# Change feed — correctness
- feed.log is append-only CRC-framed records; index.dat is an append-only hash
  index (key→record, id→latest). Both live only in $DATA_DIR.
- A batch appends data, appends index, fsyncs index, appends a commit marker,
  fsyncs the log; only then is n published and answered 200.
- Startup trusts the last complete CRC-valid commit marker and truncates the
  tail, so numbering is gap-free and acknowledged changes survive power loss.
- The index is validated at startup and rebuilt from the log if short/corrupt;
  keys match the stored record exactly, so same key+request returns the original
  n, anything different is 409, and a 404 remove stores nothing.
- One writer group-commits; readers pread and hold no lock during I/O; waiters
  block on a condvar, so slow or numerous clients block no one.
- ENOSPC/EDQUOT/EFBIG rolls back by truncation and answers 507; writes resume
  when space returns, without a restart. Memory stays bounded: 8 MB hash heads,
  one scan buffer, ≤64 in-flight records; changes stream from disk.

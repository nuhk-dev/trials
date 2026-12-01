# Retention notes

- Policy+holds live in one checksummed file in `$STATE_DIR`; every change is written to a
  temp file, fsynced, renamed, and the directory fsynced before 200, so it survives power loss.
- Missing file = no policy yet; empty/truncated/unreadable/checksum-bad file = damaged:
  state stopped, no deletion, changes 503, file untouched.
- A 250 ms loop scans one level: camera dirs matching `[a-z0-9-]{1,40}` and regular files
  `<13 digits>-<1..5 digits>.mp4` (length 1..60000); symlinks and deeper paths are never followed.
- Hold check and unlink run under the mutex that commits holds, so a 200'd hold cannot be raced.
- Effective now = min(clock, newest end + 10 min); an unreadable clock disables age deletion
  and makes every segment count as inside its min.
- Space deletion: min-expired first, then the rest, each oldest start first; stop at free >= reserve;
  failed unlinks are skipped. Status is refreshed every 250 ms.
- Full state disk: 507, memory rolled back; the next change retries, deletion continues.

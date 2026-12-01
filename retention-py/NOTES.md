# Retention: how it stays correct

- Each tick rescans $VIDEO_DIR; only immediate regular files in real camera dirs
  with exact segment names count. lstat + inode check guards every unlink.
- Holds are re-checked under the lock that guards unlink; a version change aborts
  the batch, so an answered hold is never violated.
- Age pass removes segments older than max; space pass removes older-than-min
  oldest-first, then the rest, stopping when free >= reserve.
- Time comes only from $CLOCK_FILE, capped 10 min past the newest segment end;
  an unreadable clock disables age/min deletion.
- State is magic+SHA-256+length+body+end, temp+fsync+rename+dir-fsync before
  answering; a failed fsync is never 200. Damage means stopped, 503, file intact.
- ENOSPC/EDQUOT is 507 with memory unchanged; deleting continues and retries.
- Status uses a snapshot refreshed every 2 s; free is read live.

# Retention (TypeScript / Node 24)
Segments are only regular files `VIDEO_DIR/<cam>/<13-digit-start>-<len>.mp4` inside
real camera directories; symlinks, temp names, directories and deeper entries are never
touched.
Policy and holds live in one checksummed state file. A change is written to a temp file,
fsynced, atomically renamed and the directory fsynced before 200 is sent, so answered
changes survive power loss. Any changed byte, truncation or empty file makes startup
`stopped`: nothing is deleted and changes get 503.
A 100 ms sweep deletes for space (oldest start; min-eligible first, then the rest) and
for age (max), stopping when `free >= reserve`. Holds are re-checked immediately before
every unlink; failed unlinks never block others. Deletion yields in short chunks so a
hold request is answered before further unlinks.
Effective time is `min(clock, newest end + 10 min)`; an unreadable clock disables age
deletion and treats every segment as inside its min. Scans run every 300 ms and on
demand for status; the index is a compact map of segments.

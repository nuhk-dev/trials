# How it stays correct
- One thread per connection; each frame is written the moment it arrives as its own fragment (moof + mdat, one sample) appended with `pwrite` to a hidden file `<camera>/.<start>-<n>.part`, which is always ftyp + moov + complete fragments.
- A frame's duration is unknown until the next frame: it is written with the previous frame's duration (3600 if alone), then the 4-byte trun duration is patched in place when the next frame of the same timeline arrives. So a file cut at any point is already right.
- A syncer thread `fdatasync`s every dirty hidden file every 200 ms, so a frame is on the disk well within 2 s of arriving (power cut); a kill loses nothing written to the page cache.
- Ending a segment: truncate to the last complete fragment, `fsync`, rename to `<start>-<length>.mp4` (never over an existing segment), `fsync` the directory. Hence only complete, durable segments ever carry a segment name.
- Startup: hidden files are listed, the listener is bound at once, then a background thread scans each file fragment by fragment (exact header layout, sequence numbers, tfdt, NAL length chain) and keeps the longest valid prefix that starts with a keyframe, renames it, or deletes the file if nothing valid remains.
- Rules: timeline breaks (PTS not increasing, step > 5 s, new SPS/PPS) end the segment; keyframe >= 2 s or any frame >= 60 s after the first ends it; a segment only starts on a keyframe.
- Bad input ends only that connection; its segment is finished as if closed. A second connection for a camera shuts the first socket down.
- Disk full: a failed write cuts the file back to its last fragment and drops that frame; the segment stays open, so the very next frame that fits is recorded. Failed renames are retried by the syncer.
- Memory: a 256 KiB read buffer and one message body (<= 4 MiB) per connection; nothing else is buffered.

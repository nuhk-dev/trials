How it stays correct
- One asyncio task per camera; a bad message ends only that connection.
- Fragments are appended whole: ftyp+moov, then moof+mdat pairs, each one write+fsync (~0.5 s), so disk bytes are always a prefix cut at a fragment edge: a kill leaves pages of a valid file, a power cut a safe prefix.
- avc1 uses the VisualSampleEntry spelling real muxers write and real parsers walk: 78 B of fixed fields (data_size(4) then a 16-bit frame_count), avcC at avc1+86. ISO's 76 B spelling puts every child 2 B early, so every box after it reads as garbage. Tests read segments with pymp4 (Apache-2.0), which parses that layout, so the layout is checked against a real parser, not only ours.
- The last buffered sample stays pending: its duration is the gap to the next frame once it arrives; only the frame whose next had not arrived may be lost.
- Times come only from epoch + PTS; the monotonic clock drives flush cadence.
- Boundaries: keyframe start; keyframe >= 2 s; frame >= 60 s (frames after it wait for a keyframe); PTS not greater, or gap > 5 s, ends the segment; config change ends it. Tail duration = next gap if within 5 s, else the previous sample's duration (3600 ticks for an only frame).
- PTS is recoverable from the file (tfdt + trun durations) and the dot name embeds epoch/first PTS, so recovery cuts at the last complete fragment, fsyncs, and hard-links to the segment name (never overwrites), fsyncing the directory.
- Disk full: the failing fragment is dropped (its frames are lost), flushes retry every 0.2 s, the connection stays; a segment gets its name only once complete and fsynced.

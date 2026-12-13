# How it stays correct
- One append-only log ($DATA_DIR/feed.log); every accepted write is fsynced **before** the 200 reply,
  so a change answered 200 survives a power cut; unacknowledged bytes are lost with the tail.
- Records are [u32 len][u32 crc32][json]; startup replays complete records and truncates a
  torn/corrupt tail, next number = last complete + 1: numbers start at 1, rise by 1, never gap.
- Idempotency: key -> (128-bit hash of {op,id,data}, n), rebuilt from the log at startup, so keys
  last forever: same key + same content returns the first n and adds nothing; same key + anything
  different is 409. A remove of an id that does not exist now is 404 and records no key.
- Disk full: on any write/fsync error the file is truncated back to the last known-good length
  (nothing is added), the reply is 507; reads, restart and later writes (when space returns)
  all keep working.
- Memory: RAM holds only a (offset,len) index, hashed live-ids and hashed keys — never change
  data, which is read from disk on demand, so RSS stays small for a 190 MB feed.
- Long-poll: readers register on a Notify and hold no lock while waiting; writers wake all
  waiters, so 150+ silent readers never delay others. Writers serialize on one store lock
  (one fsync per write, well over 100 puts/s).
- /since answers only numbers above n (410 if n > last), so a reader is never shown n or below.

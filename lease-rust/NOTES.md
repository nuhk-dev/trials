# Lease service notes

- One engine thread owns all state and the append-only log, so simultaneous acquires are serialized and exactly one wins.
- Every state change appends one JSON line to `$DATA_DIR/lease.log` and calls `sync_data` before any reply; queued requests share one fsync.
- Startup replays the log in order, rebuilding each camera's highest token and live lease, so tokens never fall for the life of the folder.
- Expiry is an absolute wall-clock millisecond deadline, so downtime neither lengthens nor shortens a lease; the clock decides on every request.
- A torn trailing append (kill -9 mid-write) has no newline and is ignored; complete lines are applied in order.
- A newly created log file and its directory are fsynced so the name is durable.
- Each connection has its own thread with read/write timeouts, so slow or silent clients never block the engine or other clients.
- Only std is used: HTTP/1.1 (including chunked bodies) and JSON are implemented here.

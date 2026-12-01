# Notes

- `journal.jsonl` in `$DATA_DIR` is the source of truth; memory is rebuilt by replay.
- A successful mutation is applied in memory, appended, fsynced, and only then answered `200`.
- A writer thread group-commits concurrent records into one write+fsync, so a slow disk does not serialise every request.
- On startup a torn or invalid journal tail is truncated, so `kill -9` cannot corrupt recovery.
- One condition lock serialises every decision, so exactly one concurrent acquire wins.
- Tokens are per camera `last_token + 1`, persisted with each successful acquire, so they only rise across restarts.
- Expiry is an absolute wall-clock deadline, so downtime counts and restarting changes nothing.
- `/lease` and `/write` wait for pending records to become durable before answering, so no `200` reveals unacknowledged state.
- Thread-per-connection keeps silent or slow clients from blocking other clients.
- All fields are validated; bodies over 64 KiB get `413` and the connection is closed.

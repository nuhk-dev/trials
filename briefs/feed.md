# Change feed

Write a small HTTP service that keeps one ordered list of changes and lets readers ask for everything since a number.

## Run
The program listens on `127.0.0.1:$PORT` and keeps everything in the folder `$DATA_DIR`. It can be killed without warning, **the power can be cut** (anything not forced to the disk is gone), and **the disk can fill up**. It is then started again on the same folder, perhaps on another port, and must accept connections within 10 seconds. The folder already exists. Nothing else on the machine may be written.

## API
Requests and answers are JSON.

- `POST /put {id, data, key}`: `200 {n}`. `id` and `key` are non-empty strings of at most 200 characters. `data` is any string of at most 32768 characters (empty is allowed); longer is `413`.
- `POST /remove {id, key}`: `200 {n}`, or `404` if that id does not exist now. A `404` does not use up the key.
- `GET /since?n=&limit=&wait_ms=`: `200 {changes, last}`. `changes` are those numbered above `n`, in order, at most `limit` (1 to 1000, default 100). Each is `{n, id, op, data}` with `op` `"put"` or `"remove"` (no `data` for a remove). `last` is the highest number in the whole feed, 0 when empty. If there are none and `wait_ms` (0 to 30000, default 0) is given, wait until there is one or the time is up, then answer `200`. An `n` above the highest number is `410` at once. `n` is required.

Anything malformed is `400`, an unknown path `404`, a wrong method `405`.

## Rules
1. Numbers start at 1 and rise by exactly 1. There are never gaps, not even after failures.
2. A change answered `200` is never lost or altered. A change any reader has seen is never lost or altered either.
3. A reader that has seen `n` is never later shown a new change numbered `n` or below.
4. `key` makes retries safe, for ever, across restarts: the same key with the same request returns the first answer's `n` and adds nothing. The same key with anything different is `409`.
5. When the disk is full, answer `507` and add nothing. Reading still works, and so does restarting. Writing works again when space returns, without a restart.
6. Memory stays small however long the feed is: under 170 MB with 190 MB of data stored.
7. Slow, silent or numerous clients never hold up others. 150 readers can wait at once. At least 100 puts a second with 16 writers.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

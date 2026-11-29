# Lease service

Write a small HTTP service that decides who holds each camera. Standard behaviour, no interface.

## Run
The program listens on `127.0.0.1:$PORT` and keeps everything it needs in the folder `$DATA_DIR`. It is killed without warning (`kill -9`) and started again on the same folder, perhaps on another port. Only the folder survives. Nothing it has answered `200` to may be lost. It must accept connections within 10 seconds.

## API
Requests and answers are JSON. `camera` and `holder` are any non-empty strings of at most 200 characters. `ttl_ms` is a whole number from 1 to 86400000. `token` is a whole number of at least 1. Anything else is `400`. Unknown path `404`, wrong method `405`, a body over 64 KiB `413` (closing the connection is allowed).

- `POST /acquire {camera, holder, ttl_ms}`: if nobody holds the camera, `200 {token}`. Otherwise `409 {holder}`, even when the same holder asks. A camera's tokens only ever rise, for the life of the folder. Of any number of simultaneous requests, exactly one wins.
- `POST /renew {camera, holder, token, ttl_ms}`: `200` if that is the current, unexpired lease; it now ends `ttl_ms` from now. Otherwise `409`.
- `POST /release {camera, holder, token}`: `200` if that is the current, unexpired lease; the camera is then free. Otherwise `409`.
- `GET /lease?camera=`: `200 {holder, token}` if held and unexpired, otherwise `404`.
- `POST /write {camera, token, seq}`: asks whether a writer may still write. `200` only if `token` is the newest token ever issued for that camera. Otherwise `409`. `seq` may be ignored.

A lease ends at its time by the clock, including while the program is down. Restarting never lengthens or shortens one.

It must answer other clients while some are slow or silent, and handle at least 10 acquires a second on a slow disk.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped, not checked; no `enum` or `namespace`).

Any permissively licensed library may be used. You cannot compile or run anything.

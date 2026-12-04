# Events

Write a small HTTP service that stores detection events in PostgreSQL and decides who may see and change them.

## Run
The program listens on `127.0.0.1:$PORT`. `$DATABASE_URL` is a PostgreSQL 16 connection URL (`postgres://user:password@host:port/db`) for an empty database the program may use as it likes; it creates what it needs. It is killed without warning and started again, perhaps several copies at once on different ports against the same database. It accepts connections within 10 seconds even if the database cannot be reached. It never holds more than 10 database connections.

The caller is named by the header `X-User` (set by a trusted proxy; `[a-z0-9-]{1,40}`). A request without a valid `X-User`, or from a user that does not exist, is `401`. Whenever the database is reachable and holds no users, the user named by `$ADMIN` is created as an admin.

## Users and grants
- A user is `admin`, `member` or `device`. Admins may do everything. Members and devices see and change only what their grants allow; a device can never be given `manage`.
- A grant gives a user `view` or `manage` (which includes `view`) on one camera, or on `*` for every camera, including cameras that do not exist yet.
- `PUT /users/{id} {role}`: admin only. `200 {}`. Changing a role takes effect from the next request. `DELETE /users/{id}`: admin only; `200 {}` or `404`; its grants go with it. Deleting the last admin, or giving them another role, is `409`, even when several requests try at once. Making a user who has a `manage` grant a `device` is `409`.
- `PUT /grants {user, camera, level}`: admin only. `200 {}`. One grant per user and camera; a new level replaces the old. A device with `manage` is `422`. `DELETE /grants {user, camera}`: `200 {}` or `404`.
- `GET /me`: `200 {user, role, grants: [{camera, level}]}`, grants sorted by camera.

A change to users or grants applies to every request that starts after it was answered, in every running copy.

## Events
An event is `{id, camera, at, kind, labels, note, version}`. `id` is a string the service makes. `camera`: `[a-z0-9-]{1,40}`. `at`: Unix milliseconds, an integer, 0 or more. `kind`: `person`, `vehicle`, `animal` or `motion`. `labels`: up to 16 distinct strings of 1 to 40 characters, any text, kept in the order given. `note`: a string of at most 2000 characters, `""` at first. `version`: an integer, 1 at first, one more after each change.

- `POST /events {camera, at, kind, labels}`: needs `manage` on the camera. `201` with the event. With a header `Idempotency-Key` (1 to 100 characters), the same key from the same user within 24 hours gets the same event back (`201` again) and stores nothing new, even when sent many times at once; the same key with a different body is `409`.
- `GET /events/{id}`: needs `view` on its camera; otherwise `404`, the same as an event that does not exist.
- `PATCH /events/{id} {note}` with header `If-Match: <version>`: needs `manage`. `200` with the event. A version that is not current is `412`; a missing `If-Match` is `428`.
- `DELETE /events/{id}`: needs `manage`. `200 {}` or `404`.
- `GET /events?camera=&kind=&from=&to=&limit=&after=`: the events the caller may view, newest `at` first; events with the same `at` in an order of your choosing that does not change. All parameters optional: `camera` and `kind` filter, `from` ≤ `at` < `to`, `limit` 1 to 500 (default 50). `200 {events, next}`: `next` is a string to pass as `after` for the following page, or `null` if there is no more; an `after` that is not such a string is `400`. Paging with `next` never repeats or skips an event that existed at the first page and still exists, whatever is added or deleted meanwhile.

## Errors
Requests and answers are JSON. A body or parameter that is not as described is `400`. Not allowed: `403` (except where `404` is said above). Unknown path `404`, wrong method `405`, a body over 64 KiB `413`. While the database cannot be reached, answers are `503` within 2 seconds, and it works again within 5 seconds of the database coming back, without a restart. An answer of `2xx` means the change is committed and survives the program or the database being killed.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

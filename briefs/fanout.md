# Fan-out

Write a small service that passes messages to everyone listening, over WebSocket, and never lets one slow listener hurt the others. Nothing is stored on disk.

## Run
The program listens on `127.0.0.1:$PORT` and accepts connections within 10 seconds. It may be stopped with SIGTERM: it then closes every WebSocket with code 1001 and exits with status 0 within 3 seconds.

## HTTP
JSON. Malformed is `400`, an unknown path `404`, a wrong method `405`.

- `POST /publish {topic, data}`: `200 {n}`. `topic`: `[a-z0-9.-]{1,60}`. `data`: a string of at most 16384 characters, empty allowed; longer is `413`. Each topic numbers its messages 1, 2, 3 and so on, with no gaps.
- `GET /stats`: `200 {clients, dropped}`: WebSockets open now, and how many have been closed for being slow.

## WebSocket, `GET /ws` (RFC 6455)
A request that is not a valid WebSocket upgrade is `400`. All messages are JSON text.

On opening, the server sends `{"hello": E}`: E is a string, the same for the whole life of the process and different after every start.

The client sends one of these, each answered in order:
- `{"sub": "topic"}`: answered `{"sub": "topic", "last": L}`. L is the topic's highest number then, 0 if none. **Exactly the messages above L follow.** If already subscribed, it is answered the same way, and nothing is sent twice or left out.
- `{"unsub": "topic"}`: answered `{"unsub": "topic"}`, also if not subscribed. After that answer no more of that topic's messages are sent.

A message is `{"topic", "n", "data"}`. At most 200 topics per client; one more closes it with 1008. Anything malformed, including an unknown key, closes it with 1008.

## Rules
1. A connection sees every message of its topics, in order, once, from L + 1, or it is closed. It is never left open with a message missing. This holds while publishers race with subscribing.
2. A publish answered `200` was handed to every subscriber at that moment. Two publishes, the second begun after the first was answered, are numbered and seen in that order.
3. **Slow clients.** When more than 1 MiB of messages (counting `data`) or more than 1000 messages wait for one client, it is closed within 2 seconds, with code 1013 if it can still be told, and by breaking the connection if not. A client that keeps up is never closed for this: bursts of up to 500 messages of 1 KB must survive.
4. A slow, silent, or vanished client never delays a publisher or another client: with 100 clients not reading, a message reaches the others within half a second.
5. The server pings every client at least every 3 seconds. A client that has sent nothing, not even a pong, for 10 seconds is closed within 3 more.
6. Protocol: unmasked client frames, reserved bits, unknown opcodes, broken fragmentation, control frames over 125 bytes or fragmented: close 1002. Text that is not UTF-8: 1007. A message over 4096 bytes: 1009, without waiting for the rest. Binary messages: 1003. Fragmented messages, with control frames between the pieces, are accepted. Pings are answered with the same payload. A close is answered with a close, then the connection ends.
7. Memory stays under 250 MB with 300 clients, 100 of them not reading, while 100 MB is published.
8. 500 publishes a second with 16 publishers and 50 clients listening.
9. A connection that does not finish its HTTP request, or its upgrade, within 10 seconds is closed. A dead client frees everything it used.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

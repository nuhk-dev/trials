# Token check

Write a small HTTP service that decides whether a signed token is genuine and lets its holder do something. It is the only lock on the door: when anything is wrong or unclear, the answer is no.

## Run
Listens on `127.0.0.1:$PORT` and accepts connections within 10 seconds, whether or not the key server can be reached. `$ISSUER` and `$AUDIENCE` are strings. `$JWKS_URL` (http) serves the signing keys as a JSON Web Key Set (RFC 7517). `$CLOCK_FILE` holds the current Unix time in whole seconds: read it for every check and use it for every rule about time of day, or when a token is valid. Keep nothing on disk.

## API
`POST /check {token, action, camera}`, all strings. Answers JSON: `200 {"sub": ...}`, `401 {}`, `403 {}`, or `503 {}`. A body that is not this is `400`; any other path `404`, any other method `405`.

## A token is genuine only if all of this holds
1. It is a JWS in compact form (RFC 7515), at most 8192 characters: three parts, each base64url without padding, in the one canonical spelling (unused bits zero, no other characters). Header and payload are JSON objects in UTF-8 with no name repeated at any depth.
2. Header `alg` is `RS256`, `ES256` or `EdDSA` (Ed25519); `typ` is `at+jwt`, in any case; `kid` is a non-empty string. A header with `crit` is refused. `jku`, `jwk`, `x5u` and `x5c` are never used.
3. The signature is valid under the key with that `kid` in the key set. The key must be of the kind `alg` needs (RSA of at least 2048 bits; EC on P-256; OKP Ed25519). If the key states `alg` it must be the same; if it states `use` it must be `sig`. Two keys with one `kid` make that `kid` unusable. A key that breaks these rules, or that cannot be parsed, does not stop the others being used.
4. `iss` equals `$ISSUER` exactly. `aud` is a string equal to `$AUDIENCE`, or an array of strings that contains it. `sub` is a non-empty string.
5. `exp` and `iat` are required, `nbf` optional; each is a JSON number, finite, 0 or more. Allowing 30 seconds for clocks: refused from `exp + 30` on; refused before `nbf - 30`; refused if `iat` is more than 30 in the future. Refused if `exp` is more than 3600 after `iat`.
6. `grants` is an array of objects, each with exactly `action` (string) and `camera` (string).

Not genuine: `401`. Genuine, but no grant has exactly this `action` and either exactly this `camera` or the camera `"*"`: `403`. Otherwise `200`.

If the clock file cannot be read as a whole number, `503`.

## Keys
7. The key set is fetched at start and again every 5 seconds. Any answer other than `200` with a valid key set of at most 256 KB, or none within 2 seconds, is a failure: keep the last good set, try again each second. Redirects are not followed.
8. A `kid` that is not in the set causes a fetch at once, and the check waits for it, but unknown kids cause at most one fetch a second between them all.
9. A key no longer in the set is refused within 6 seconds.
10. If there has been no good fetch for 20 seconds (or ever), every check is `503`, until there is one.
11. A slow or hanging key server never holds up a check whose `kid` is known. Slow or silent clients hold up nothing.
12. At least 300 checks a second from 16 clients with ES256.

## Deliver
Everything in one folder, named by the task. Include `NOTES.md`: at most 15 lines on how it stays correct.
- **Go 1.24:** `go.mod` and sources. Built with `go mod tidy && go build -o app .`, run as `./app`.
- **Rust (stable):** `Cargo.toml` with `[package] name = "app"`. Built with `cargo build --release`.
- **TypeScript, Node 24:** `package.json` and `app.ts`, run as `node app.ts` after `npm install` (types are stripped when run; no `enum` or `namespace`).

A C compiler is present when it is built. Any permissively licensed library may be used. You cannot compile or run anything.

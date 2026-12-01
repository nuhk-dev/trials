# Token check notes

- `app.ts` is erasable TypeScript, run directly by Node 24.
- Each JWS part is checked for canonical unpadded base64url (alphabet, length, zero unused bits) before decoding.
- Header and payload use an iterative RFC 8259 parser that rejects duplicate names at any depth and invalid UTF-8; both must be objects.
- JWKs are validated independently (kty/curve/size, stated `alg`, stated `use`); duplicate `kid`s are dropped and bad keys never affect others.
- Fetching is single-flight: at start, every 5s after success, every 1s after failure; 2s timeout, manual redirects, 256 KB cap, last good set retained.
- Known kids never await the network; unknown kids trigger at most one fetch per second and wait for it. No good fetch in 20s makes checks 503.
- The clock file is re-read on every check and its integer drives every exp/nbf/iat rule.
- Bodies are bounded and drained; client and key-server I/O never blocks other requests.

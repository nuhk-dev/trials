# How it stays correct
- Verification is one pure function: token + key set + clock => 401/403/200; deterministic, fully unit-tested.
- "Wrong or unclear => no": bad base64url spelling (padding/unused bits/alphabet), repeated JSON
  names at any depth (custom serde visitor), `crit` headers, bad claims, unparsable keys.
- Crypto is pure Rust (rsa/p256/ed25519-dalek): RS256 RSA >= 2048, ES256 P-256 fixed-width
  sigs, EdDSA Ed25519. Keys only from the fetched JWKS under the token kid — header `jwk`/`jku`/
  `x5u`/`x5c` are ignored, never used as a key and never fetched; stated key `alg`
  must equal the header alg, `use` must be `sig`; a shared kid poisons it; bad keys drop alone.
- The key set publishes as one immutable snapshot on a watch channel: 200-only, <= 256 KB,
  2 s budget, no redirects; 5 s cycle after success, 1 s after failure; unknown kid triggers
  one fetch/second at most, waited on but bounded (2.5 s), so a hanging key server never
  holds a known-kid check; no good fetch for 20 s => 503.
- The clock file is re-read per check (whole seconds, else 503) and drives every time rule;
  per-connection tokio tasks and an immutable snapshot keep slow clients/keys off any path.

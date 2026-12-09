# How it stays correct

- Verification is one pure function: token + key set + clock => 401/403/200. Nothing else
  decides, so the door's logic is deterministic and fully unit-tested.
- "When wrong or unclear, answer no": every malformed input (bad base64, duplicate JSON
  names at any depth via a custom serde visitor, forbidden header members, bad claims,
  unparsable key) is a reject, never a guess.
- crypto is `ring` only (RS256/ES256-fixed/Ed25519); keys come only from the fetched JWKS
  under the token's `kid`; RSA requires >= 2048 bits; a stated key `alg`/`use` must match.
- Two entries sharing a `kid` poison that `kid`; a broken key is dropped without affecting
  its siblings, so one bad key can neither lock nor unlock the door.
- Key set lives in one `watch` slot: fetches publish whole snapshots atomically, readers
  never see a torn set. 200-only, <= 256 KB, 2 s budget, no redirects (client never
  follows them); success re-arms the 5 s cycle, failure retries each 1 s.
- Unknown `kid`: one fetch at most per second shared, check waits on the watch channel for
  the next completion, bounded to 2.5 s so a hanging key server cannot hold it open.
- No good fetch for 20 s => 503 everywhere; the clock file is re-read per check and a
  non-integer clock is also 503. Removals take effect within the 5 s cycle (< 6 s).
- Per-connection tokio tasks + a shared immutable snapshot keep checks for known kids off
  any fetch path; 16 keep-alive clients do 300+ ES256 checks/s.

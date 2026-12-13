//! Change-feed service.
//!
//! One append-only log file holds every accepted change. Each record is
//! `[u32 len][u32 crc32][json payload]`. Numbers are assigned as `last + 1`
//! and a record is fsynced before the 200 reply, so an acknowledged change
//! survives a power cut. At startup a torn/corrupt tail is truncated, so
//! numbers never skip. In memory we keep only a (offset, len) index, hashed
//! live-ids and hashed idempotency keys; change data is read from disk on
//! demand, keeping RSS small for a large feed.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::hash::Hasher as _;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tower_http::limit::RequestBodyLimitLayer;
use twox_hash::XxHash64;

pub const MAX_ID_KEY_CHARS: usize = 200;
pub const MAX_DATA_CHARS: usize = 32768;
pub const MAX_LIMIT: u64 = 1000;
pub const DEFAULT_LIMIT: u64 = 100;
pub const MAX_WAIT_MS: u64 = 30_000;

/// A record as stored in the log.
#[derive(Serialize, Deserialize)]
pub struct Rec {
    pub n: u64,
    pub op: String, // "put" | "remove"
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    pub key: String,
}

/// A change as returned to readers.
#[derive(Serialize)]
pub struct Change {
    pub n: u64,
    pub id: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

#[derive(Clone, Copy)]
struct KeyRec {
    h1: u64,
    h2: u64,
    n: u64,
}

pub struct Store {
    file: File,
    good_len: u64,
    last: u64,
    index: Vec<(u64, u32)>, // n (1-based) -> (offset, frame len)
    keys: HashMap<u64, KeyRec>,
    live: HashSet<u64>,
    fail_next: bool, // test hook: force the next write to fail (disk full)
}

pub struct App {
    pub store: Mutex<Store>,
    notify: Arc<tokio::sync::Notify>,
}

impl App {
    pub fn new(store: Store) -> App {
        App {
            store: Mutex::new(store),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

impl Store {
    pub fn last(&self) -> u64 {
        self.last
    }

    /// Test hook: make the next mutation answer 507 without touching disk.
    pub fn fail_next(&mut self) {
        self.fail_next = true;
    }

    fn apply(&mut self, r: &Rec, offset: u64, frame_len: u32) {
        self.index.push((offset, frame_len));
        self.last = r.n;
        let (h1, h2) = content_hash(&r.op, &r.id, &r.data);
        self.keys.insert(hash_key(&r.key), KeyRec { h1, h2, n: r.n });
        let idh = hash_id(&r.id);
        if r.op == "put" {
            self.live.insert(idh);
        } else {
            self.live.remove(&idh);
        }
    }
}

// ---------------------------------------------------------------- hashing

fn hash_with(seed: u64, s: &str) -> u64 {
    let mut h = XxHash64::with_seed(seed);
    h.write(s.as_bytes());
    h.write_u8(0xff);
    h.finish()
}

pub fn hash_key(key: &str) -> u64 {
    hash_with(0x9E37_79B9_7F4A_7C15, key)
}

fn hash_id(id: &str) -> u64 {
    hash_with(0xC2B2_AE3D_27D4_EB4F, id)
}

/// 128-bit (two-seed) hash of the request contents a key is bound to.
fn content_hash(op: &str, id: &str, data: &Option<String>) -> (u64, u64) {
    let mut buf: Vec<u8> = Vec::with_capacity(id.len() + data.as_ref().map_or(0, |d| d.len()) + 16);
    buf.extend_from_slice(op.as_bytes());
    buf.push(0);
    buf.extend_from_slice(&(id.len() as u64).to_le_bytes());
    buf.extend_from_slice(id.as_bytes());
    match data {
        Some(d) => {
            buf.push(1);
            buf.extend_from_slice(&(d.len() as u64).to_le_bytes());
            buf.extend_from_slice(d.as_bytes());
        }
        None => buf.push(2),
    }
    (
        hash_bytes(0x517C_C1B7_2722_0A95, &buf),
        hash_bytes(0x2722_0A95_517C_C1B7, &buf),
    )
}

fn hash_bytes(seed: u64, b: &[u8]) -> u64 {
    let mut h = XxHash64::with_seed(seed);
    h.write(b);
    h.finish()
}

// ---------------------------------------------------------------- framing

fn frame(rec: &Rec) -> Vec<u8> {
    let payload = serde_json::to_vec(rec).expect("rec serializes");
    let crc = crc32fast::hash(&payload);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn read_at_full(f: &File, buf: &mut [u8], pos: u64) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read_at(&mut buf[total..], pos + total as u64) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

const MAX_FRAME: usize = 4 << 20; // sanity cap for a stored record

/// Open (and if needed create) the log, replaying complete records and
/// truncating a torn/corrupt tail.
pub fn recover(path: &Path) -> std::io::Result<Store> {
    let file = OpenOptions::new().read(true).write(true).create(true).open(path)?;
    let mut store = Store {
        file,
        good_len: 0,
        last: 0,
        index: Vec::new(),
        keys: HashMap::new(),
        live: HashSet::new(),
        fail_next: false,
    };
    let mut pos: u64 = 0;
    loop {
        let mut hdr = [0u8; 8];
        let got = read_at_full(&store.file, &mut hdr, pos).unwrap_or(0);
        if got < 8 {
            break;
        }
        let len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_FRAME {
            break;
        }
        let mut payload = vec![0u8; len];
        let got = read_at_full(&store.file, &mut payload, pos + 8).unwrap_or(0);
        if got < len {
            break;
        }
        let want = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if crc32fast::hash(&payload) != want {
            break;
        }
        let rec: Rec = match serde_json::from_slice(&payload) {
            Ok(r) => r,
            Err(_) => break,
        };
        store.apply(&rec, pos, (8 + len) as u32);
        pos += 8 + len as u64;
    }
    let size = store.file.metadata().map(|m| m.len()).unwrap_or(0);
    if pos < size {
        let _ = store.file.set_len(pos);
    }
    store.good_len = pos;
    Ok(store)
}

// ---------------------------------------------------------------- writes

/// Append + fsync one record. On any write failure the file is truncated
/// back to the last known-good length (nothing is added) and 507 is
/// returned.
async fn commit(store: &mut Store, rec: &Rec) -> Result<(), u16> {
    if store.fail_next {
        store.fail_next = false;
        return Err(507);
    }
    let frame = frame(rec);
    let flen = frame.len() as u64;
    let good = store.good_len;
    let mut f = match store.file.try_clone() {
        Ok(f) => f,
        Err(_) => {
            let _ = store.file.set_len(good);
            return Err(507);
        }
    };
    let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        f.seek(SeekFrom::End(0))?;
        f.write_all(&frame)?;
        f.sync_all()?;
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => {
            store.good_len = good + flen;
            store.apply(rec, good, flen as u32);
            Ok(())
        }
        _ => {
            let _ = store.file.set_len(good);
            Err(507)
        }
    }
}

// ---------------------------------------------------------------- helpers

fn status_json(code: u16) -> Response {
    (
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(json!({})),
    )
        .into_response()
}

fn ok_json(v: Value) -> Response {
    (StatusCode::OK, Json(v)).into_response()
}

fn json_body(body: &Bytes) -> Option<Value> {
    serde_json::from_slice(body).ok()
}

/// Validate id/key strings: non-empty, at most 200 chars.
fn valid_short(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_ID_KEY_CHARS
}

fn gather(store: &Store, n: u64, limit: usize) -> Vec<Change> {
    let from = n + 1;
    let to = store.last.min(n + limit as u64);
    let mut out = Vec::new();
    for nn in from..=to {
        let (off, flen) = match store.index.get((nn - 1) as usize) {
            Some(v) => *v,
            None => break,
        };
        let mut buf = vec![0u8; flen as usize - 8];
        if read_at_full(&store.file, &mut buf, off + 8).unwrap_or(0) < buf.len() {
            break;
        }
        if let Ok(r) = serde_json::from_slice::<Rec>(&buf) {
            out.push(Change {
                n: r.n,
                id: r.id,
                op: r.op.clone(),
                data: r.data.filter(|_| r.op == "put"),
            });
        }
    }
    out
}

// ---------------------------------------------------------------- handlers

async fn handle_put(State(app): State<Arc<App>>, body: Bytes) -> Response {
    let v = match json_body(&body) {
        Some(v) => v,
        None => return status_json(400),
    };
    let (id, key, data) = match (v.get("id"), v.get("key"), v.get("data")) {
        (Some(Value::String(id)), Some(Value::String(key)), Some(Value::String(data))) => {
            (id.clone(), key.clone(), data.clone())
        }
        _ => return status_json(400),
    };
    if !valid_short(&id) || !valid_short(&key) {
        return status_json(400);
    }
    if data.chars().count() > MAX_DATA_CHARS {
        return status_json(413);
    }
    let mut store = app.store.lock().await;
    let kh = hash_key(&key);
    let (h1, h2) = content_hash("put", &id, &Some(data.clone()));
    if let Some(kr) = store.keys.get(&kh) {
        if kr.h1 == h1 && kr.h2 == h2 {
            return ok_json(json!({"n": kr.n})); // retry: first answer, add nothing
        }
        return status_json(409);
    }
    let n = store.last + 1;
    let rec = Rec {
        n,
        op: "put".to_string(),
        id,
        data: Some(data),
        key,
    };
    match commit(&mut store, &rec).await {
        Ok(()) => {
            app.notify.notify_waiters();
            ok_json(json!({"n": n}))
        }
        Err(code) => status_json(code),
    }
}

async fn handle_remove(State(app): State<Arc<App>>, body: Bytes) -> Response {
    let v = match json_body(&body) {
        Some(v) => v,
        None => return status_json(400),
    };
    let (id, key) = match (v.get("id"), v.get("key")) {
        (Some(Value::String(id)), Some(Value::String(key))) => (id.clone(), key.clone()),
        _ => return status_json(400),
    };
    if !valid_short(&id) || !valid_short(&key) {
        return status_json(400);
    }
    let mut store = app.store.lock().await;
    let kh = hash_key(&key);
    let (h1, h2) = content_hash("remove", &id, &None);
    if let Some(kr) = store.keys.get(&kh) {
        if kr.h1 == h1 && kr.h2 == h2 {
            return ok_json(json!({"n": kr.n}));
        }
        return status_json(409);
    }
    if !store.live.contains(&hash_id(&id)) {
        return status_json(404); // does not use up the key
    }
    let n = store.last + 1;
    let rec = Rec {
        n,
        op: "remove".to_string(),
        id,
        data: None,
        key,
    };
    match commit(&mut store, &rec).await {
        Ok(()) => {
            app.notify.notify_waiters();
            ok_json(json!({"n": n}))
        }
        Err(code) => status_json(code),
    }
}

#[derive(Deserialize)]
pub struct SinceQ {
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    limit: Option<String>,
    #[serde(default)]
    wait_ms: Option<String>,
}

async fn handle_since(State(app): State<Arc<App>>, Query(q): Query<SinceQ>) -> Response {
    let n = match q.n.as_deref().and_then(|s| s.parse::<u64>().ok()) {
        Some(n) => n,
        None => return status_json(400), // n is required and must be a number
    };
    let limit = match q.limit.as_deref() {
        None => DEFAULT_LIMIT,
        Some(s) => match s.parse::<u64>() {
            Ok(v) if (1..=MAX_LIMIT).contains(&v) => v,
            _ => return status_json(400),
        },
    } as usize;
    let wait_ms = match q.wait_ms.as_deref() {
        None => 0,
        Some(s) => match s.parse::<u64>() {
            Ok(v) if v <= MAX_WAIT_MS => v,
            _ => return status_json(400),
        },
    };
    let dur = Duration::from_millis(wait_ms);
    let started = Instant::now();
    loop {
        let (last, changes) = {
            let store = app.store.lock().await;
            if n > store.last {
                return status_json(410); // n above the highest number: at once
            }
            (store.last, gather(&store, n, limit))
        };
        if !changes.is_empty() {
            return ok_json(json!({"changes": changes, "last": last}));
        }
        if started.elapsed() >= dur {
            return ok_json(json!({"changes": [], "last": last}));
        }
        // Register before re-checking so a wake-up cannot be missed.
        let notified = app.notify.notified();
        tokio::pin!(notified);
        {
            let store = app.store.lock().await;
            if store.last > n {
                continue;
            }
        }
        let rem = dur - started.elapsed().min(dur);
        let _ = tokio::time::timeout(rem, &mut notified).await;
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/put", post(handle_put))
        .route("/remove", post(handle_remove))
        .route("/since", get(handle_since))
        .with_state(app)
        .layer(RequestBodyLimitLayer::new(1 << 20))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        static CNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "feedunit-{}-{}-{}",
            tag,
            std::process::id(),
            CNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn rec(n: u64, op: &str, id: &str, data: Option<&str>, key: &str) -> Rec {
        Rec {
            n,
            op: op.to_string(),
            id: id.to_string(),
            data: data.map(|s| s.to_string()),
            key: key.to_string(),
        }
    }

    #[test]
    fn torn_tail_is_truncated_on_recover() {
        let d = tmp("torn");
        let p = d.join("feed.log");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .open(&p)
                .unwrap();
            f.write_all(&frame(&rec(1, "put", "a", Some("x"), "k1")))
                .unwrap();
            f.write_all(&frame(&rec(2, "put", "b", Some("y"), "k2")))
                .unwrap();
            // torn third record: header + partial payload
            f.write_all(b"\x10\x00\x00\x00\0\0\0\0short").unwrap();
        }
        let store = recover(&p).unwrap();
        assert_eq!(store.last, 2);
        assert_eq!(store.index.len(), 2);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), store.good_len);
        assert!(store.live.contains(&hash_id("a")));
        assert!(store.keys.contains_key(&hash_key("k2")));
    }

    #[test]
    fn corrupt_crc_stops_replay() {
        let d = tmp("crc");
        let p = d.join("feed.log");
        let mut f1 = frame(&rec(1, "put", "a", Some("x"), "k1"));
        f1[9] ^= 0xff; // corrupt payload
        std::fs::write(&p, &f1).unwrap();
        let store = recover(&p).unwrap();
        assert_eq!(store.last, 0);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
    }

    #[test]
    fn remove_live_state_replays() {
        let d = tmp("replay");
        let p = d.join("feed.log");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .open(&p)
                .unwrap();
            f.write_all(&frame(&rec(1, "put", "a", Some("x"), "k1")))
                .unwrap();
            f.write_all(&frame(&rec(2, "remove", "a", None, "k2")))
                .unwrap();
        }
        let store = recover(&p).unwrap();
        assert_eq!(store.last, 2);
        assert!(!store.live.contains(&hash_id("a")));
        assert!(store.keys.contains_key(&hash_key("k2")));
    }
}

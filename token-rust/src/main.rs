//! HTTP glue + JWKS key-set fetching.
//!
//! Key-set lifecycle (brief rules 7–11):
//! - fetched at start, then every 5 s after a success, every 1 s after a failure
//! - only `200` with a valid set of at most 256 KB counts; 2 s budget; no redirects
//! - unknown kid triggers one immediate fetch (shared budget: one per second at
//!   most) and the check waits for its completion, bounded so a hanging key
//!   server can never hold a check open
//! - no good set for 20 s (or ever) => every check is 503

use app::{body, check, keys::parse_jwks};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::atomic::Ordering::{AcqRel, Acquire, Release};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

const MAX_JWKS: usize = 256 * 1024;
const STALE_AFTER: Duration = Duration::from_secs(20);
const KID_WAIT: Duration = Duration::from_millis(2500);
const KICK_SPACING: u64 = 1000; // ms between kid-triggered fetches, shared
const BODY_CAP: usize = 64 * 1024;

type HttpClient = Client<HttpConnector, Empty<Bytes>>;

struct Snapshot {
    keys: Arc<app::keys::KeySet>,
    fetched: Instant,
}

#[derive(Clone)]
struct Gen {
    seq: u64,
    snap: Option<Arc<Snapshot>>,
}

struct Fetcher {
    client: HttpClient,
    url: String,
    tx: watch::Sender<Gen>,
    inflight: AtomicBool,
    last_kick_ms: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn fetch_jwks(client: &HttpClient, url: &str) -> Result<app::keys::KeySet, ()> {
    let uri: hyper::Uri = url.parse().map_err(|_| ())?;
    let mut req = Request::new(Empty::new());
    *req.uri_mut() = uri;
    // the legacy client never follows redirects
    let resp = client.request(req).await.map_err(|_| ())?;
    if resp.status() != StatusCode::OK {
        return Err(());
    }
    if let Some(cl) = resp.headers().get(CONTENT_LENGTH) {
        match cl.to_str().ok().and_then(|s| s.parse::<u64>().ok()) {
            Some(n) if (n as usize) <= MAX_JWKS => {}
            _ => return Err(()),
        }
    }
    let mut b = resp.into_body();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(f) = b.frame().await.map_err(|_| ())? {
        let d = f.into_data().map_err(|_| ())?;
        if buf.len() + d.len() > MAX_JWKS {
            return Err(());
        }
        buf.extend_from_slice(&d);
    }
    parse_jwks(&buf).ok_or(())
}

impl Fetcher {
    /// One fetch attempt. The caller holds the `inflight` flag.
    async fn attempt(self: &Arc<Self>) -> bool {
        let res = tokio::time::timeout(Duration::from_secs(2), fetch_jwks(&self.client, &self.url)).await;
        let ok = matches!(res, Ok(Ok(_)));
        let cur = self.tx.borrow().clone();
        let snap = match res {
            Ok(Ok(ks)) => Some(Arc::new(Snapshot {
                keys: Arc::new(ks),
                fetched: Instant::now(),
            })),
            _ => cur.snap,
        };
        let _ = self.tx.send(Gen { seq: cur.seq + 1, snap });
        ok
    }

    /// Trigger a kid-driven fetch. Returns false when the one-per-second budget
    /// is spent and nothing is fetching (the check must not wait).
    fn kick(self: &Arc<Self>) -> bool {
        if self.inflight.load(Acquire) {
            return true; // an in-flight fetch will inform waiters
        }
        let now = now_ms();
        let prev = self.last_kick_ms.swap(now, AcqRel);
        if prev != 0 && now.saturating_sub(prev) < KICK_SPACING {
            return false;
        }
        if self.inflight.compare_exchange(false, true, AcqRel, Acquire).is_ok() {
            let f = self.clone();
            tokio::spawn(async move {
                f.attempt().await;
                f.inflight.store(false, Release);
            });
        }
        true
    }
}

struct State {
    fetcher: Arc<Fetcher>,
    tx: watch::Sender<Gen>,
    iss: String,
    aud: String,
    clock: String,
}

fn json(code: u16, body: &'static str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body.to_string())));
    *r.status_mut() = StatusCode::from_u16(code).unwrap();
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

async fn read_body(mut body: Incoming, cap: usize) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::new();
    loop {
        let f = match tokio::time::timeout(Duration::from_secs(30), body.frame()).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => return Ok(buf),
            _ => return Err(()),
        };
        match f.into_data() {
            Ok(d) => {
                if buf.len() + d.len() > cap {
                    return Err(());
                }
                buf.extend_from_slice(&d);
            }
            Err(_) => {} // trailers
        }
    }
}

async fn drain(mut body: Incoming) {
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(Ok(Some(_))) = body.frame().await {}
    })
    .await;
}

fn fresh_snap(st: &State) -> Option<Arc<Snapshot>> {
    let g = st.tx.borrow();
    let s = g.snap.clone()?;
    if s.fetched.elapsed() <= STALE_AFTER {
        Some(s)
    } else {
        None
    }
}

/// A kid that is not in the set triggers a fetch; the check waits for the
/// completion of that fetch (bounded), then looks again.
async fn wait_for_kid(st: &State) -> Option<Arc<Snapshot>> {
    let mut rx = st.tx.subscribe();
    let before = rx.borrow_and_update().seq;
    if !st.fetcher.kick() {
        return None;
    }
    let deadline = tokio::time::Instant::now() + KID_WAIT;
    loop {
        if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
            return None;
        }
        let g = rx.borrow_and_update().clone();
        if g.seq > before {
            let s = g.snap?;
            return if s.fetched.elapsed() <= STALE_AFTER { Some(s) } else { None };
        }
    }
}

async fn handle(st: Arc<State>, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let (parts, body) = req.into_parts();
    if parts.uri.path() != "/check" {
        drain(body).await;
        return Ok(json(404, "{}"));
    }
    if parts.method != Method::POST {
        drain(body).await;
        return Ok(json(405, "{}"));
    }
    let buf = match read_body(body, BODY_CAP).await {
        Ok(b) => b,
        Err(()) => return Ok(json(400, "{}")),
    };
    let (tok, action, camera) = match body::parse_body(&buf) {
        Some(v) => v,
        None => return Ok(json(400, "{}")),
    };
    // the clock file gates every check
    let now = match body::read_clock(&st.clock) {
        Some(n) => n,
        None => return Ok(json(503, "{}")),
    };
    // rule 10: without a recent good key set every check is 503
    let mut snap = match fresh_snap(&st) {
        Some(s) => s,
        None => return Ok(json(503, "{}")),
    };
    let p = match check::parse_header(&tok) {
        Some(p) => p,
        None => return Ok(json(401, "{}")),
    };
    if snap.keys.slots.get(&p.kid).is_none() {
        if let Some(s) = wait_for_kid(&st).await {
            snap = s;
        }
    }
    let claims = match check::verify(&tok, &p, &snap.keys, &st.iss, &st.aud, now) {
        Ok(c) => c,
        Err(()) => return Ok(json(401, "{}")),
    };
    if check::authorize(&claims, &action, &camera) {
        let out = format!("{{\"sub\":{}}}", serde_json::to_string(&claims.sub).unwrap());
        Ok(json200(out))
    } else {
        Ok(json(403, "{}"))
    }
}

fn json200(body: String) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = StatusCode::OK;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

async fn background(f: Arc<Fetcher>) {
    loop {
        if f.inflight
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_err()
        {
            // a kid-triggered fetch is running; don't overlap it
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }
        let ok = f.attempt().await;
        f.inflight.store(false, Release);
        tokio::time::sleep(if ok {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(1)
        })
        .await;
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[tokio::main]
async fn main() {
    let port: u16 = env_or("PORT", "8080").parse().unwrap_or(8080);
    let iss = env_or("ISSUER", "");
    let aud = env_or("AUDIENCE", "");
    let jwks_url = env_or("JWKS_URL", "");
    let clock = env_or("CLOCK_FILE", "");

    let (tx, _rx) = watch::channel(Gen { seq: 0, snap: None });
    let fetcher = Arc::new(Fetcher {
        client: Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>(),
        url: jwks_url,
        tx: tx.clone(),
        inflight: AtomicBool::new(false),
        last_kick_ms: AtomicU64::new(0),
    });
    tokio::spawn(background(fetcher.clone()));

    let st = Arc::new(State {
        fetcher,
        tx,
        iss,
        aud,
        clock,
    });

    // bind before anything else so we accept connections within 10 s no
    // matter what the key server is doing
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 127.0.0.1:$PORT");
    loop {
        let (sock, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let st = st.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let st = st.clone();
                async move { handle(st, req).await }
            });
            let conn = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(sock), svc);
            let _ = conn.await;
        });
    }
}

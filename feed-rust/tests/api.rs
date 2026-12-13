use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::Notify;

struct Srv {
    base: String,
    app: Arc<app::App>,
    stop: Arc<Notify>,
    handle: tokio::task::JoinHandle<()>,
}

impl Srv {
    async fn stop_server(self) {
        self.stop.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.handle).await;
    }

    fn url(&self, p: &str) -> String {
        format!("{}{}", self.base, p)
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    static CNT: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "feedapi-{}-{}-{}",
        tag,
        std::process::id(),
        CNT.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn start(dir: &Path) -> Srv {
    let store = app::recover(&dir.join("feed.log")).unwrap();
    let app = Arc::new(app::App::new(store));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let stop = Arc::new(Notify::new());
    let appc = app.clone();
    let stopc = stop.clone();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(l, app::router(appc))
            .with_graceful_shutdown(async move { stopc.notified().await })
            .await;
    });
    Srv {
        base: format!("http://127.0.0.1:{}", port),
        app,
        stop,
        handle,
    }
}

async fn put(c: &reqwest::Client, srv: &Srv, body: &Value) -> (u16, Value) {
    let r = c.post(srv.url("/put")).json(body).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn remove(c: &reqwest::Client, srv: &Srv, body: &Value) -> (u16, Value) {
    let r = c.post(srv.url("/remove")).json(body).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn since(c: &reqwest::Client, srv: &Srv, q: &str) -> (u16, Value) {
    let r = c.get(format!("{}{}", srv.url("/since"), q)).send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn put_then_since() {
    let srv = start(&tmpdir("basics")).await;
    let c = reqwest::Client::new();
    let (s, b) = put(&c, &srv, &json!({"id":"a","data":"hello","key":"k1"})).await;
    assert_eq!(s, 200);
    assert_eq!(b["n"], 1);
    let (s, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(s, 200);
    assert_eq!(b["last"], 1);
    assert_eq!(b["changes"].as_array().unwrap().len(), 1);
    let ch = &b["changes"][0];
    assert_eq!(ch["n"], 1);
    assert_eq!(ch["id"], "a");
    assert_eq!(ch["op"], "put");
    assert_eq!(ch["data"], "hello");
    srv.stop_server().await;
}

#[tokio::test]
async fn empty_feed() {
    let srv = start(&tmpdir("empty")).await;
    let c = reqwest::Client::new();
    let (s, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(s, 200);
    assert_eq!(b["last"], 0);
    assert_eq!(b["changes"].as_array().unwrap().len(), 0);
    srv.stop_server().await;
}

#[tokio::test]
async fn remove_flow() {
    let srv = start(&tmpdir("remove")).await;
    let c = reqwest::Client::new();
    assert_eq!(put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await.0, 200);
    // removing an id that does not exist now -> 404
    let (s, _) = remove(&c, &srv, &json!({"id":"zz","key":"k2"})).await;
    assert_eq!(s, 404);
    // a 404 does not use up key k2: a later put with key k2 works
    let (s, b) = put(&c, &srv, &json!({"id":"zz","data":"d","key":"k2"})).await;
    assert_eq!(s, 200);
    assert_eq!(b["n"], 2);
    // same key k2 with different content -> 409
    let (s, _) = remove(&c, &srv, &json!({"id":"zz","key":"k2"})).await;
    assert_eq!(s, 409);
    // remove with a fresh key succeeds
    let (s, b) = remove(&c, &srv, &json!({"id":"zz","key":"k3"})).await;
    assert_eq!(s, 200);
    assert_eq!(b["n"], 3);
    // removing again -> 404
    let (s, _) = remove(&c, &srv, &json!({"id":"zz","key":"k4"})).await;
    assert_eq!(s, 404);
    // remove change has no data
    let (_, b) = since(&c, &srv, "?n=2").await;
    let ch = &b["changes"][0];
    assert_eq!(ch["op"], "remove");
    assert!(ch.get("data").is_none());
    srv.stop_server().await;
}

#[tokio::test]
async fn validation_400() {
    let srv = start(&tmpdir("valid")).await;
    let c = reqwest::Client::new();
    // missing fields
    assert_eq!(put(&c, &srv, &json!({"id":"a","key":"k"})).await.0, 400);
    assert_eq!(put(&c, &srv, &json!({"data":"d","key":"k"})).await.0, 400);
    assert_eq!(put(&c, &srv, &json!({"id":"a","data":"d"})).await.0, 400);
    // empty / too long id and key
    assert_eq!(put(&c, &srv, &json!({"id":"","data":"d","key":"k"})).await.0, 400);
    assert_eq!(
        put(&c, &srv, &json!({"id":"i".repeat(201),"data":"d","key":"k"})).await.0,
        400
    );
    assert_eq!(
        put(&c, &srv, &json!({"id":"a","data":"d","key":"k".repeat(201)})).await.0,
        400
    );
    // wrong types
    assert_eq!(put(&c, &srv, &json!({"id":1,"data":"d","key":"k"})).await.0, 400);
    // malformed JSON
    let r = c.post(srv.url("/put")).body("not json").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    // 200-char id and key are allowed
    assert_eq!(
        put(&c, &srv, &json!({"id":"i".repeat(200),"data":"d","key":"k".repeat(200)})).await.0,
        200
    );
    srv.stop_server().await;
}

#[tokio::test]
async fn data_limit_413() {
    let srv = start(&tmpdir("413")).await;
    let c = reqwest::Client::new();
    assert_eq!(
        put(&c, &srv, &json!({"id":"a","data":"x".repeat(32769),"key":"k1"})).await.0,
        413
    );
    assert_eq!(
        put(&c, &srv, &json!({"id":"a","data":"x".repeat(32768),"key":"k2"})).await.0,
        200
    );
    // empty data allowed
    let (s, b) = put(&c, &srv, &json!({"id":"e","data":"","key":"k3"})).await;
    assert_eq!(s, 200);
    let n = b["n"].as_u64().unwrap();
    let (_, b2) = since(&c, &srv, &format!("?n={}", n - 1)).await;
    assert_eq!(b2["changes"][0]["data"], "");
    srv.stop_server().await;
}

#[tokio::test]
async fn routes_404_405() {
    let srv = start(&tmpdir("routes")).await;
    let c = reqwest::Client::new();
    // unknown path
    assert_eq!(c.get(srv.url("/nope")).send().await.unwrap().status().as_u16(), 404);
    // wrong methods
    assert_eq!(c.get(srv.url("/put")).send().await.unwrap().status().as_u16(), 405);
    assert_eq!(
        c.post(srv.url("/since")).json(&json!({})).send().await.unwrap().status().as_u16(),
        405
    );
    assert_eq!(
        c.delete(srv.url("/remove")).send().await.unwrap().status().as_u16(),
        405
    );
    srv.stop_server().await;
}

#[tokio::test]
async fn idempotency() {
    let srv = start(&tmpdir("idem")).await;
    let c = reqwest::Client::new();
    let (s, b) = put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await;
    assert_eq!(s, 200);
    let n1 = b["n"].as_u64().unwrap();
    // same key, same request: first answer, adds nothing
    for _ in 0..3 {
        let (s, b) = put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await;
        assert_eq!(s, 200);
        assert_eq!(b["n"], n1);
    }
    let (_, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(b["last"], n1);
    assert_eq!(b["changes"].as_array().unwrap().len(), 1);
    // same key, different data -> 409
    assert_eq!(
        put(&c, &srv, &json!({"id":"a","data":"other","key":"k1"})).await.0,
        409
    );
    // same key, different id -> 409
    assert_eq!(put(&c, &srv, &json!({"id":"b","data":"x","key":"k1"})).await.0, 409);
    srv.stop_server().await;
}

#[tokio::test]
async fn since_410_and_params() {
    let srv = start(&tmpdir("since")).await;
    let c = reqwest::Client::new();
    // n above last (0) -> 410 at once
    assert_eq!(since(&c, &srv, "?n=5").await.0, 410);
    assert_eq!(put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await.0, 200);
    assert_eq!(since(&c, &srv, "?n=2").await.0, 410);
    // n required
    assert_eq!(since(&c, &srv, "").await.0, 400);
    assert_eq!(since(&c, &srv, "?n=abc").await.0, 400);
    // limit bounds
    assert_eq!(since(&c, &srv, "?n=0&limit=0").await.0, 400);
    assert_eq!(since(&c, &srv, "?n=0&limit=1001").await.0, 400);
    assert_eq!(since(&c, &srv, "?n=0&limit=x").await.0, 400);
    // wait_ms bounds
    assert_eq!(since(&c, &srv, "?n=0&wait_ms=30001").await.0, 400);
    assert_eq!(since(&c, &srv, "?n=0&wait_ms=-1").await.0, 400);
    srv.stop_server().await;
}

#[tokio::test]
async fn limit_and_order() {
    let srv = start(&tmpdir("limit")).await;
    let c = reqwest::Client::new();
    for i in 0..150u64 {
        let (s, _) = put(&c, &srv, &json!({"id":format!("a{}",i),"data":"x","key":format!("k{}",i)})).await;
        assert_eq!(s, 200);
    }
    let (_, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(b["last"], 150);
    assert_eq!(b["changes"].as_array().unwrap().len(), 100); // default limit
    let (_, b) = since(&c, &srv, "?n=0&limit=1000").await;
    assert_eq!(b["changes"].as_array().unwrap().len(), 150);
    let ns: Vec<u64> = b["changes"].as_array().unwrap().iter().map(|c| c["n"].as_u64().unwrap()).collect();
    assert_eq!(ns, (1..=150u64).collect::<Vec<_>>()); // in order, no gaps
    // a reader past n never sees n or below
    let (_, b) = since(&c, &srv, "?n=149").await;
    assert_eq!(b["changes"].as_array().unwrap()[0]["n"], 150);
    srv.stop_server().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_poll_returns_when_change_arrives() {
    let srv = start(&tmpdir("longpoll")).await;
    let c = reqwest::Client::new();
    let base = srv.base.clone();
    let waiter = tokio::spawn(async move {
        let r = reqwest::Client::new()
            .get(format!("{}{}{}", base, "/since", "?n=0&wait_ms=5000"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.json::<Value>().await.unwrap()
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s, _) = put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await;
    assert_eq!(s, 200);
    let b = tokio::time::timeout(Duration::from_secs(3), waiter).await.unwrap().unwrap();
    assert_eq!(b["changes"].as_array().unwrap().len(), 1);
    assert_eq!(b["changes"][0]["n"], 1);
    srv.stop_server().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_poll_times_out_empty() {
    let srv = start(&tmpdir("timeout")).await;
    let c = reqwest::Client::new();
    let t = std::time::Instant::now();
    let (s, b) = since(&c, &srv, "?n=0&wait_ms=300").await;
    assert_eq!(s, 200);
    assert_eq!(b["changes"].as_array().unwrap().len(), 0);
    assert!(t.elapsed() >= Duration::from_millis(250));
    srv.stop_server().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_readers_and_writers() {
    let srv = start(&tmpdir("fan")).await;
    // 150 long-polling readers
    let mut readers = Vec::new();
    for _ in 0..150 {
        let base = srv.base.clone();
        readers.push(tokio::spawn(async move {
            let r = reqwest::Client::new()
                .get(format!("{}{}{}", base, "/since", "?n=0&wait_ms=4000"))
                .send()
                .await
                .unwrap();
            r.status().as_u16()
        }));
    }
    // 16 writers x 10 puts
    let mut writers = Vec::new();
    for w in 0..16u64 {
        let base = srv.base.clone();
        writers.push(tokio::spawn(async move {
            let c = reqwest::Client::new();
            let mut ns = Vec::new();
            for i in 0..10u64 {
                let r = c
                    .post(format!("{}{}", base, "/put"))
                    .json(&json!({"id":format!("w{}-{}",w,i),"data":"x","key":format!("wk{}-{}",w,i)}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status().as_u16(), 200);
                let b: Value = r.json().await.unwrap();
                ns.push(b["n"].as_u64().unwrap());
            }
            ns
        }));
    }
    for wr in writers {
        for n in wr.await.unwrap() {
            assert!(n >= 1 && n <= 160);
        }
    }
    // no gaps: the whole feed is 1..=160
    let c = reqwest::Client::new();
    let mut seen: Vec<u64> = Vec::new();
    let mut n = 0u64;
    loop {
        let (_, b) = since(&c, &srv, &format!("?n={}&limit=1000", n)).await;
        let chs = b["changes"].as_array().unwrap();
        for ch in chs {
            seen.push(ch["n"].as_u64().unwrap());
        }
        let last = b["last"].as_u64().unwrap();
        if chs.is_empty() || b["changes"].as_array().unwrap().len() == 0 {
            break;
        }
        n = chs.last().unwrap()["n"].as_u64().unwrap();
        if n >= last {
            break;
        }
    }
    assert_eq!(seen, (1..=160u64).collect::<Vec<_>>());
    for rd in readers {
        assert_eq!(rd.await.unwrap(), 200);
    }
    srv.stop_server().await;
}

#[tokio::test]
async fn disk_full_507_then_recovers() {
    let dir = tmpdir("507");
    let srv = start(&dir).await;
    let c = reqwest::Client::new();
    assert_eq!(put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await.0, 200);
    // simulate a full disk on the next write
    srv.app.store.lock().await.fail_next();
    let (s, _) = put(&c, &srv, &json!({"id":"b","data":"y","key":"k2"})).await;
    assert_eq!(s, 507);
    // nothing added
    assert_eq!(srv.app.store.lock().await.last(), 1);
    let (s, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(s, 200);
    assert_eq!(b["last"], 1);
    // writes work again
    let (s, _) = put(&c, &srv, &json!({"id":"b","data":"y","key":"k2"})).await;
    assert_eq!(s, 200);
    srv.stop_server().await;
    // restarting on the same folder sees exactly the two accepted changes
    let srv2 = start(&dir).await;
    let (_, b) = since(&c, &srv2, "?n=0").await;
    assert_eq!(b["last"], 2);
    srv2.stop_server().await;
}

#[tokio::test]
async fn restart_keeps_feed_and_keys() {
    let dir = tmpdir("restart");
    let c = reqwest::Client::new();
    let (n1, n2) = {
        let srv = start(&dir).await;
        let (_, b) = put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await;
        let n1 = b["n"].as_u64().unwrap();
        let (_, b) = put(&c, &srv, &json!({"id":"b","data":"y","key":"k2"})).await;
        let n2 = b["n"].as_u64().unwrap();
        srv.stop_server().await;
        (n1, n2)
    };
    let srv = start(&dir).await;
    // feed survived
    let (_, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(b["last"], n2);
    assert_eq!(b["changes"][0]["id"], "a");
    // keys survived: same request -> first n, adds nothing
    let (s, b) = put(&c, &srv, &json!({"id":"a","data":"x","key":"k1"})).await;
    assert_eq!(s, 200);
    assert_eq!(b["n"], n1);
    // same key, different content -> 409
    assert_eq!(put(&c, &srv, &json!({"id":"a","data":"z","key":"k1"})).await.0, 409);
    // next number continues after the highest
    let (s, b) = put(&c, &srv, &json!({"id":"c","data":"w","key":"k9"})).await;
    assert_eq!(s, 200);
    assert_eq!(b["n"], n2 + 1);
    // n above last -> 410
    assert_eq!(since(&c, &srv, &format!("?n={}", n2 + 2)).await.0, 410);
    srv.stop_server().await;
}

#[tokio::test]
async fn unicode_roundtrip() {
    let srv = start(&tmpdir("unicode")).await;
    let c = reqwest::Client::new();
    let data = "héllo 🌍 — ok ";
    assert_eq!(
        put(&c, &srv, &json!({"id":"ключ","data":data,"key":"ключ-key"})).await.0,
        200
    );
    let (_, b) = since(&c, &srv, "?n=0").await;
    assert_eq!(b["changes"][0]["id"], "ключ");
    assert_eq!(b["changes"][0]["data"], data);
    srv.stop_server().await;
}

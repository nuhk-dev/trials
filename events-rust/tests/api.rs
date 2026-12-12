//! End-to-end tests over the real HTTP interface and a real PostgreSQL.
//!
//! The binary is started as the scorer starts it (PORT + DATABASE_URL + ADMIN).
//! When no DATABASE_URL is present, or it does not allow creating a private
//! test database, the database tests skip (with a printed note); the
//! no-database test always runs.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------- little harness ----------

struct AppProc {
    child: Child,
    port: u16,
}
impl Drop for AppProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pick_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("pick port");
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn start(db_url: Option<&str>, admin: &str) -> AppProc {
    let port = pick_port();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_app"));
    cmd.env("PORT", port.to_string())
        .env("ADMIN", admin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match db_url {
        Some(u) => {
            cmd.env("DATABASE_URL", u);
        }
        None => {
            cmd.env_remove("DATABASE_URL");
        }
    }
    let mut child = cmd.spawn().expect("spawn app");
    let t0 = Instant::now();
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return AppProc { child, port };
        }
        if let Ok(Some(_)) = child.try_wait() {
            panic!("app exited before listening on port {port}");
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "app did not listen within 10 s");
        std::thread::sleep(Duration::from_millis(50));
    }
}

type Hdr = (&'static str, String);
fn uh(u: &str) -> Vec<Hdr> {
    vec![("X-User", u.to_string())]
}

/// minimal one-shot HTTP/1.1 client
fn req(port: u16, method: &str, path: &str, headers: &[Hdr], body: Option<&str>) -> (u16, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body = body.unwrap_or("");
    let mut msg = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        msg.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        msg.push_str("Content-Type: application/json\r\n");
    }
    msg.push_str("\r\n");
    msg.push_str(body);
    s.write_all(msg.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, rest) = match text.split_once("\r\n\r\n") {
        Some(x) => x,
        None => panic!("no response headers: {text:?}"),
    };
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let val = if rest.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(rest).unwrap_or_else(|_| Value::String(rest.to_string()))
    };
    (status, val)
}

fn two_concurrent<T: Send + 'static>(
    f1: impl FnOnce() -> T + Send + 'static,
    f2: impl FnOnce() -> T + Send + 'static,
) -> (T, T) {
    let h1 = std::thread::spawn(f1);
    let h2 = std::thread::spawn(f2);
    (h1.join().unwrap(), h2.join().unwrap())
}

// ---------- database helpers ----------

fn base_url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty())
}

fn nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{}{}", std::process::id(), nanos)
}

async fn pg_exec(url: &str, stmt: &str) -> bool {
    match tokio_postgres::connect(url, tokio_postgres::NoTls).await {
        Ok((c, conn)) => {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            c.execute(stmt, &[]).await.is_ok()
        }
        Err(_) => false,
    }
}

fn with_dbname(url: &str, new_db: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap();
    let (authority, pathpart) = rest.split_once('/').unwrap_or((rest, ""));
    let query = pathpart
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    format!("{scheme}://{authority}/{new_db}{query}")
}

async fn fresh_db(base: &str, nonce: &str) -> Option<String> {
    let name = format!("ev_{nonce}");
    pg_exec(base, &format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#)).await;
    if pg_exec(base, &format!(r#"CREATE DATABASE "{name}""#)).await {
        Some(with_dbname(base, &name))
    } else {
        None
    }
}

async fn drop_db(base: &str, nonce: &str) {
    let name = format!("ev_{nonce}");
    pg_exec(base, &format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#)).await;
}

// ---------- tests ----------

/// the service must listen and answer 503 quickly even with no database
#[tokio::test(flavor = "multi_thread")]
async fn no_database() {
    let a = start(None, "nobody-here");
    let p = a.port;

    // valid X-User, database unreachable -> 503, within 2 s
    let t0 = Instant::now();
    let (s, _) = req(p, "GET", "/me", &uh("nobody-here"), None);
    assert_eq!(s, 503);
    assert!(t0.elapsed() < Duration::from_millis(2000), "503 took {:?}", t0.elapsed());

    // invalid X-User answers 401 without touching the database
    assert_eq!(req(p, "GET", "/me", &[], None).0, 401);
    assert_eq!(req(p, "GET", "/me", &uh("BAD USER"), None).0, 401);

    // unknown path -> 404, wrong method -> 405, without the database
    assert_eq!(req(p, "GET", "/nope", &uh("nobody-here"), None).0, 404);
    assert_eq!(req(p, "DELETE", "/me", &uh("nobody-here"), None).0, 405);

    // a write while the database is down -> 503
    let (s, _) = req(
        p,
        "POST",
        "/events",
        &uh("nobody-here"),
        Some(r#"{"camera":"c","at":1,"kind":"motion","labels":[]}"#),
    );
    assert_eq!(s, 503);
}

#[tokio::test(flavor = "multi_thread")]
async fn full_flow() {
    let Some(base) = base_url() else {
        eprintln!("SKIP full_flow: no DATABASE_URL");
        return;
    };
    let nn = nonce();
    let Some(url) = fresh_db(&base, &nn).await else {
        eprintln!("SKIP full_flow: DATABASE_URL cannot CREATE DATABASE");
        return;
    };
    let admin = format!("adm-{nn}");
    let a = start(Some(&url), &admin);
    let p = a.port;
    let ad = admin.as_str();

    // ---- bootstrap: $ADMIN exists as admin on the fresh database
    let (s, v) = req(p, "GET", "/me", &uh(ad), None);
    assert_eq!(s, 200, "admin bootstrap: {v}");
    assert_eq!(v["role"], "admin");
    assert_eq!(v["user"], admin.as_str());
    assert_eq!(v["grants"], json!([]));

    // ---- 401s
    assert_eq!(req(p, "GET", "/me", &[], None).0, 401);
    assert_eq!(req(p, "GET", "/me", &uh("Nope-User"), None).0, 401);
    assert_eq!(req(p, "GET", "/me", &uh(&"x".repeat(41)), None).0, 401);
    assert_eq!(req(p, "GET", "/me", &uh("no-such-user"), None).0, 401);

    // ---- users
    let (s, v) = req(p, "PUT", "/users/mem1", &uh(ad), Some(r#"{"role":"member"}"#));
    assert_eq!(s, 200, "{v}");
    assert_eq!(req(p, "PUT", "/users/dev1", &uh(ad), Some(r#"{"role":"device"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/users/mem2", &uh(ad), Some(r#"{"role":"member"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/users/mem4", &uh(ad), Some(r#"{"role":"member"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/users/no-grants-here", &uh(ad), Some(r#"{"role":"member"}"#)).0, 200);
    // bad role / bad id / bad body
    assert_eq!(req(p, "PUT", "/users/mem1", &uh(ad), Some(r#"{"role":"owner"}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/users/Bad-Id", &uh(ad), Some(r#"{"role":"member"}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/users/mem1", &uh(ad), Some(r#"{"role":"member","x":1}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/users/mem1", &uh(ad), Some("{}")).0, 400);
    assert_eq!(req(p, "PUT", "/users/mem1", &uh(ad), Some("not json")).0, 400);
    // non-admin may not
    assert_eq!(req(p, "PUT", "/users/mem9", &uh("mem1"), Some(r#"{"role":"member"}"#)).0, 403);
    // GET /me of a plain member
    let (s, v) = req(p, "GET", "/me", &uh("mem1"), None);
    assert_eq!(s, 200);
    assert_eq!(v["role"], "member");
    assert_eq!(v["grants"], json!([]));

    // ---- grants
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"cama","level":"view"}"#)).0, 200);
    let (_, v) = req(p, "GET", "/me", &uh("mem1"), None);
    assert_eq!(v["grants"], json!([{"camera":"cama","level":"view"}]));
    // device with manage -> 422
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"dev1","camera":"cama","level":"manage"}"#)).0, 422);
    // one grant per user+camera: new level replaces the old
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"cama","level":"manage"}"#)).0, 200);
    let (_, v) = req(p, "GET", "/me", &uh("mem1"), None);
    assert_eq!(v["grants"], json!([{"camera":"cama","level":"manage"}]));
    // bad inputs
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"ghost","camera":"cama","level":"view"}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"BAD","level":"view"}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"cama","level":"admin"}"#)).0, 400);
    assert_eq!(req(p, "PUT", "/grants", &uh("mem1"), Some(r#"{"user":"mem1","camera":"cama","level":"view"}"#)).0, 403);
    // '*' grant
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem2","camera":"*","level":"view"}"#)).0, 200);
    let (_, v) = req(p, "GET", "/me", &uh("mem2"), None);
    assert_eq!(v["grants"], json!([{"camera":"*","level":"view"}]));

    // ---- events: create / read / patch / delete
    let body = |cam: &str, at: i64, kind: &str, labels: &[&str]| {
        json!({"camera": cam, "at": at, "kind": kind, "labels": labels}).to_string()
    };
    let (s, e) = req(p, "POST", "/events", &uh(ad), Some(&body("cama", 1000, "person", &["b", "a"])));
    assert_eq!(s, 201, "{e}");
    let id1 = e["id"].as_str().expect("id").to_string();
    assert_eq!(e["camera"], "cama");
    assert_eq!(e["at"], 1000);
    assert_eq!(e["kind"], "person");
    assert_eq!(e["labels"], json!(["b", "a"])); // order kept
    assert_eq!(e["note"], "");
    assert_eq!(e["version"], 1);
    // mem1 has manage on cama (manage implies view)
    assert_eq!(req(p, "GET", &format!("/events/{id1}"), &uh("mem1"), None).0, 200);
    // a user with no grant: GET 404, write 403
    let mem3 = "no-grants-here";
    assert_eq!(req(p, "GET", &format!("/events/{id1}"), &uh(mem3), None).0, 404);
    assert_eq!(req(p, "POST", "/events", &uh(mem3), Some(&body("cama", 1, "motion", &[]))).0, 403);
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &uh(mem3), Some(r#"{"note":"x"}"#)).0, 403);
    assert_eq!(req(p, "DELETE", &format!("/events/{id1}"), &uh(mem3), None).0, 403);
    // PATCH by hand
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &uh(ad), Some(r#"{"note":"x"}"#)).0, 428);
    let mut hdr = uh(ad);
    hdr.push(("If-Match", "7".into()));
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &hdr, Some(r#"{"note":"x"}"#)).0, 412);
    hdr[1] = ("If-Match", "1".into());
    let (s, v) = req(p, "PATCH", &format!("/events/{id1}"), &hdr, Some(r#"{"note":"hi"}"#));
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["version"], 2);
    assert_eq!(v["note"], "hi");
    hdr[1] = ("If-Match", "abc".into());
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &hdr, Some(r#"{"note":"x"}"#)).0, 400);
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &uh(ad), Some(r#"{"note":"x","x":1}"#)).0, 400);
    let long_note = format!(r#"{{"note":"{}"}}"#, "n".repeat(2001));
    assert_eq!(req(p, "PATCH", &format!("/events/{id1}"), &uh(ad), Some(&long_note)).0, 400);
    // star-viewer can read, not manage
    assert_eq!(req(p, "GET", &format!("/events/{id1}"), &uh("mem2"), None).0, 200);
    assert_eq!(req(p, "DELETE", &format!("/events/{id1}"), &uh("mem2"), None).0, 403);
    // delete by the owner of the camera
    assert_eq!(req(p, "DELETE", &format!("/events/{id1}"), &uh(ad), None).0, 200);
    assert_eq!(req(p, "GET", &format!("/events/{id1}"), &uh(ad), None).0, 404);
    assert_eq!(req(p, "DELETE", &format!("/events/{id1}"), &uh(ad), None).0, 404);

    // bad event bodies
    assert_eq!(req(p, "POST", "/events", &uh(ad), Some(r#"{"camera":"cama","at":-5,"kind":"motion","labels":[]}"#)).0, 400);
    assert_eq!(req(p, "POST", "/events", &uh(ad), Some(r#"{"camera":"cama","at":1,"kind":"bird","labels":[]}"#)).0, 400);
    assert_eq!(req(p, "POST", "/events", &uh(ad), Some(r#"{"camera":"CAM","at":1,"kind":"motion","labels":[]}"#)).0, 400);
    assert_eq!(req(p, "POST", "/events", &uh(ad), Some(r#"{"camera":"cama","at":1,"kind":"motion"}"#)).0, 400);
    let many = json!((0..17).map(|i| i.to_string()).collect::<Vec<_>>());
    assert_eq!(
        req(p, "POST", "/events", &uh(ad), Some(&json!({"camera":"cama","at":1,"kind":"motion","labels":many}).to_string())).0,
        400
    );
    assert_eq!(req(p, "POST", "/events", &uh(ad), Some(r#"{"camera":"cama","at":1,"kind":"motion","labels":["x","x"]}"#)).0, 400);

    // ---- delete user takes its grants with it
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem4","camera":"cama","level":"view"}"#)).0, 200);
    assert_eq!(req(p, "DELETE", "/users/mem4", &uh(ad), None).0, 200);
    assert_eq!(req(p, "GET", "/me", &uh("mem4"), None).0, 401);
    assert_eq!(req(p, "DELETE", "/grants", &uh(ad), Some(r#"{"user":"mem4","camera":"cama"}"#)).0, 404);
    assert_eq!(req(p, "DELETE", "/users/ghost-user", &uh(ad), None).0, 404);
    // deleting a grant
    assert_eq!(req(p, "DELETE", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"cama"}"#)).0, 200);
    assert_eq!(req(p, "DELETE", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"cama"}"#)).0, 404);
    // a user with a manage grant cannot become device
    assert_eq!(req(p, "PUT", "/users/mem4", &uh(ad), Some(r#"{"role":"member"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem4","camera":"camc","level":"manage"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/users/mem4", &uh(ad), Some(r#"{"role":"device"}"#)).0, 409);
    assert_eq!(req(p, "DELETE", "/grants", &uh(ad), Some(r#"{"user":"mem4","camera":"camc"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/users/mem4", &uh(ad), Some(r#"{"role":"device"}"#)).0, 200);

    // ---- role/grant changes apply to the next request
    assert_eq!(req(p, "PUT", "/users/mem5", &uh(ad), Some(r#"{"role":"member"}"#)).0, 200);
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem5","camera":"camd","level":"view"}"#)).0, 200);
    assert_eq!(req(p, "POST", "/events", &uh("mem5"), Some(&body("camd", 7, "motion", &[]))).0, 403);
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem5","camera":"camd","level":"manage"}"#)).0, 200);
    assert_eq!(req(p, "POST", "/events", &uh("mem5"), Some(&body("camd", 7, "motion", &[]))).0, 201);
    assert_eq!(req(p, "POST", "/events", &uh("mem5"), Some(&body("came", 7, "motion", &[]))).0, 403);

    // ---- idempotency
    let b1 = body("camc", 2000, "motion", &[]);
    let mut h = uh(ad);
    h.push(("Idempotency-Key", "k1".into()));
    let (s, e1) = req(p, "POST", "/events", &h, Some(&b1));
    assert_eq!(s, 201, "{e1}");
    let (s, e2) = req(p, "POST", "/events", &h, Some(&b1));
    assert_eq!(s, 201);
    assert_eq!(e2["id"], e1["id"], "same key returns the same event");
    // different body, same key
    let b2 = body("camc", 2000, "motion", &["z"]);
    assert_eq!(req(p, "POST", "/events", &h, Some(&b2)).0, 409);
    // same key, other user -> independent
    assert_eq!(req(p, "PUT", "/grants", &uh(ad), Some(r#"{"user":"mem1","camera":"camc","level":"manage"}"#)).0, 200);
    let mut hm = uh("mem1");
    hm.push(("Idempotency-Key", "k1".into()));
    let (s, e3) = req(p, "POST", "/events", &hm, Some(&b1));
    assert_eq!(s, 201);
    assert_ne!(e3["id"], e1["id"]);
    // burst of the same request all at once: one event, all get 201
    let mut handles = Vec::new();
    for _ in 0..8 {
        let port = p;
        let bb = b1.clone();
        let adm = admin.clone();
        handles.push(std::thread::spawn(move || {
            let mut hh = uh(&adm);
            hh.push(("Idempotency-Key", "burst-key".into()));
            let (s, e) = req(port, "POST", "/events", &hh, Some(&bb));
            (s, e["id"].as_str().unwrap_or_default().to_string())
        }));
    }
    let mut ids = Vec::new();
    let mut hs = Vec::new();
    for h in handles {
        let (s, id) = h.join().unwrap();
        hs.push(s);
        ids.push(id);
    }
    assert!(hs.iter().all(|s| *s == 201), "burst statuses: {hs:?}");
    assert!(ids.windows(2).all(|w| w[0] == w[1]), "burst produced different ids: {ids:?}");
    assert!(!ids[0].is_empty());
    // bad keys
    let mut h0 = uh(ad);
    h0.push(("Idempotency-Key", "".into()));
    assert_eq!(req(p, "POST", "/events", &h0, Some(&b1)).0, 400);
    let mut hbig = uh(ad);
    hbig.push(("Idempotency-Key", "k".repeat(101)));
    assert_eq!(req(p, "POST", "/events", &hbig, Some(&b1)).0, 400);

    // ---- listing
    for i in 0..5 {
        let (s, _) = req(p, "POST", "/events", &uh(ad), Some(&body("caml", 5000, "person", &[&format!("l{i}")])));
        assert_eq!(s, 201);
    }
    let (_, v) = req(p, "GET", "/events?camera=caml&limit=100", &uh(ad), None);
    let ids5: Vec<String> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids5.len(), 5);
    // newest at first
    let (s, v) = req(p, "GET", "/events?limit=500", &uh(ad), None);
    assert_eq!(s, 200);
    let its = v["events"].as_array().unwrap();
    let ats: Vec<i64> = its.iter().map(|e| e["at"].as_i64().unwrap()).collect();
    assert!(ats.windows(2).all(|w| w[0] >= w[1]), "not newest first: {ats:?}");

    // paging walks every event exactly once, even while events appear in between
    let (s, v) = req(p, "GET", "/events?camera=caml&limit=2", &uh(ad), None);
    assert_eq!(s, 200);
    let mut seen: Vec<String> = v["events"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_string()).collect();
    let mut next = v["next"].as_str().map(|s| s.to_string());
    // insert more events mid-walk (and delete one that was *not* on the first page)
    for i in 0..4 {
        req(p, "POST", "/events", &uh(ad), Some(&body("caml", 5000, "animal", &[&format!("m{i}")])));
    }
    let mut pages = 1;
    while let Some(a) = next.take() {
        let (s, v) = req(p, "GET", &format!("/events?camera=caml&limit=2&after={a}"), &uh(ad), None);
        assert_eq!(s, 200, "page with after={a}");
        pages += 1;
        assert!(pages < 50, "paging never ends");
        seen.extend(v["events"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_string()));
        next = v["next"].as_str().map(|s| s.to_string());
    }
    for id in &ids5 {
        assert_eq!(seen.iter().filter(|x| *x == id).count(), 1, "event {id} repeated/skipped");
    }
    assert_eq!(seen.len(), seen.iter().collect::<std::collections::HashSet<_>>().len(), "duplicates across pages");

    // filters
    let (s, v) = req(p, "GET", "/events?camera=caml&from=5000&to=5001", &uh(ad), None);
    assert_eq!(s, 200);
    assert!(v["events"].as_array().unwrap().iter().all(|e| e["at"] == 5000));
    let (s, v) = req(p, "GET", "/events?camera=caml&from=5001&to=6000", &uh(ad), None);
    assert_eq!(v["events"].as_array().unwrap().len(), 0);
    let (s, v) = req(p, "GET", "/events?kind=animal", &uh(ad), None);
    assert_eq!(v["events"].as_array().unwrap().len(), 4);
    // bad params
    for q in ["limit=0", "limit=501", "limit=x", "from=x", "to=y", "after=%20zz", "camera=BAD", "kind=bird", "bogus=1"] {
        assert_eq!(req(p, "GET", &format!("/events?{q}"), &uh(ad), None).0, 400, "query {q}");
    }
    // visibility
    let (_, v) = req(p, "GET", "/events?limit=500", &uh("mem5"), None);
    assert!(v["events"].as_array().unwrap().iter().all(|e| e["camera"] == "camd"));
    let (s, v) = req(p, "GET", "/events", &uh(mem3), None);
    assert_eq!(s, 200);
    assert_eq!(v["events"], json!([]));
    assert_eq!(v["next"], Value::Null);

    // ---- routes and limits
    assert_eq!(req(p, "GET", "/nope", &uh(ad), None).0, 404);
    assert_eq!(req(p, "GET", "/users", &uh(ad), None).0, 404);
    assert_eq!(req(p, "POST", "/grants", &uh(ad), Some("{}")).0, 405);
    assert_eq!(req(p, "PUT", "/events", &uh(ad), Some("{}")).0, 405);
    assert_eq!(req(p, "POST", &format!("/events/{}", ids5[0]), &uh(ad), Some("{}")).0, 405);
    assert_eq!(req(p, "GET", "/me", &uh("BAD USER!"), None).0, 401);
    // body over 64 KiB -> 413
    let big = format!(r#"{{"role":"member","pad":"{}"}}"#, "p".repeat(65536));
    assert_eq!(req(p, "PUT", "/users/big-body", &uh(ad), Some(&big)).0, 413);

    // ---- last admin protections (this database only ever had $ADMIN + adm2)
    assert_eq!(req(p, "PUT", "/users/adm2", &uh(ad), Some(r#"{"role":"admin"}"#)).0, 200);
    let (s1, s2) = two_concurrent(
        {
            let admin = admin.clone();
            move || req(p, "DELETE", &format!("/users/{admin}"), &uh(&admin), None).0
        },
        {
            let admin = admin.clone();
            move || req(p, "DELETE", "/users/adm2", &uh(&admin), None).0
        },
    );
    // deleting the last admin is refused even when tried at once: exactly one delete wins
    let (oks, nines) = (
        [s1, s2].iter().filter(|s| **s == 200).count(),
        [s1, s2].iter().filter(|s| **s == 409).count(),
    );
    assert_eq!(oks, 1, "concurrent delete of two admins: {s1} {s2}");
    assert_eq!(nines, 1, "concurrent delete of two admins: {s1} {s2}");
    // whoever is left is the only admin: demoting them is 409, also at once
    let survivor = if s1 == 200 { "adm2".to_string() } else { admin.clone() };
    let (s1, s2) = two_concurrent(
        {
            let s = survivor.clone();
            move || req(p, "PUT", &format!("/users/{s}"), &uh(&s), Some(r#"{"role":"member"}"#)).0
        },
        {
            let s = survivor.clone();
            move || req(p, "PUT", &format!("/users/{s}"), &uh(&s), Some(r#"{"role":"member"}"#)).0
        },
    );
    assert_eq!([s1, s2], [409, 409], "last admin demoted concurrently: {s1} {s2}");
    let (s, _) = req(p, "GET", "/me", &uh(&survivor), None);
    assert_eq!(s, 200);

    drop(a);
    drop_db(&base, &nn).await;
}

/// 40 threads hammer GET /events?limit=5 and POST /events; sampled every
/// 50 ms, the database must never see more than 10 client connections of
/// ours at once. A connection that closes is still counted by
/// pg_stat_activity until the server notices, so the pool must not open a
/// replacement before that — this test catches that overlap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_ten_connections() {
    let Some(base) = base_url() else {
        eprintln!("SKIP at_most_ten_connections: no DATABASE_URL");
        return;
    };
    let nn = nonce();
    let Some(url) = fresh_db(&base, &nn).await else {
        eprintln!("SKIP at_most_ten_connections: DATABASE_URL cannot CREATE DATABASE");
        return;
    };
    let admin = format!("adm-{nn}");
    let a = start(Some(&url), &admin);
    let p = a.port;
    // "ready" per the brief: GET /me as the admin is 200
    assert_eq!(req(p, "GET", "/me", &uh(&admin), None).0, 200);

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for t in 0..40 {
        let port = p;
        let adm = admin.clone();
        let stop = stop.clone();
        handles.push(std::thread::spawn(move || {
            let mut n = 0usize;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let (s, _) = req(port, "GET", "/events?limit=5", &uh(&adm), None);
                assert_eq!(s, 200, "hammer GET");
                let body = format!(
                    r#"{{"camera":"ham{:02}","at":170000000{n:04},"kind":"motion","labels":[]}}"#,
                    t % 4
                );
                let (s, _) = req(port, "POST", "/events", &uh(&adm), Some(&body));
                assert_eq!(s, 201, "hammer POST");
            }
            n
        }));
    }

    // watch pg_stat_activity the way the scorer does
    let (mon, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("monitor connects");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut peak = 0i64;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(4) {
        let n: i64 = mon
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() \
                   AND backend_type = 'client backend' \
                   AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("monitor query")
            .get(0);
        peak = peak.max(n);
        assert!(n <= 10, "{n} connections at once (peak {peak})");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let mut total = 0usize;
    for h in handles {
        total += h.join().unwrap();
    }
    assert!(total >= 200, "hammer produced no load ({total} requests)");
    drop(a);
    drop_db(&base, &nn).await;
}

/// the same interface driven by a real, ordinary HTTP client (hyper):
/// persistent keep-alive connection, normal client headers, and JSON bodies
/// spelled exactly as Python's json.dumps writes them — with a space after
/// every ':' and ','.
#[tokio::test(flavor = "multi_thread")]
async fn standard_http_client() {
    let Some(base) = base_url() else {
        eprintln!("SKIP standard_http_client: no DATABASE_URL");
        return;
    };
    let nn = nonce();
    let Some(url) = fresh_db(&base, &nn).await else {
        eprintln!("SKIP standard_http_client: DATABASE_URL cannot CREATE DATABASE");
        return;
    };
    let admin = format!("adm-{nn}");
    let a = start(Some(&url), &admin);
    let port = a.port;
    let adm = admin.as_str();

    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();

    let call = |method: &'static str,
                path: String,
                body: Option<String>,
                extra: Vec<(&'static str, String)>| {
        let client = client.clone();
        async move {
            let mut rb = hyper::Request::builder()
                .method(method)
                .uri(format!("http://127.0.0.1:{port}{path}"))
                .header("user-agent", "python-requests/2.32.4")
                .header("accept", "*/*")
                .header("accept-encoding", "gzip, deflate");
            for (k, v) in extra {
                rb = rb.header(k, v);
            }
            let req = match body {
                Some(b) => rb
                    .header("content-type", "application/json")
                    .body(http_body_util::Full::new(bytes::Bytes::from(b)))
                    .unwrap(),
                None => rb.body(http_body_util::Full::new(bytes::Bytes::new())).unwrap(),
            };
            let resp = client.request(req).await.expect("standard client request");
            let status = resp.status().as_u16();
            let bytes = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .expect("read body")
                .to_bytes();
            let v: Value = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).expect("json answer")
            };
            (status, v)
        }
    };

    // GET /me with only the normal headers a client adds
    let (s, v) = call("GET", "/me".into(), None, vec![("x-user", adm.to_string())]).await;
    assert_eq!(s, 200, "/me: {v}");
    assert_eq!(v["role"], "admin");

    // POST a body exactly as json.dumps writes it: spaces after ':' and ','
    let dumps_body =
        r#"{"camera": "cam-x", "at": 4242, "kind": "person", "labels": ["one", "two"]}"#.to_string();
    let (s, e) = call(
        "POST",
        "/events".into(),
        Some(dumps_body),
        vec![("x-user", adm.to_string())],
    )
    .await;
    assert_eq!(s, 201, "POST with dumps-style body: {e}");
    assert_eq!(e["labels"], json!(["one", "two"]));
    assert_eq!(e["version"], 1);
    let id = e["id"].as_str().unwrap().to_string();

    // PATCH on the same client (keep-alive reuse), quoted ETag as RFC 9110 spells it
    let (s, v) = call(
        "PATCH",
        format!("/events/{id}"),
        Some(r#"{"note": "hello world"}"#.to_string()),
        vec![("x-user", adm.to_string()), ("if-match", "\"1\"".to_string())],
    )
    .await;
    assert_eq!(s, 200, "PATCH quoted etag: {v}");
    assert_eq!(v["version"], 2);

    // list it back, then 404/405 shapes through a standard client
    let (s, v) = call("GET", "/events?limit=5".into(), None, vec![("x-user", adm.to_string())]).await;
    assert_eq!(s, 200);
    assert_eq!(v["events"].as_array().unwrap()[0]["id"], id.as_str());
    assert_eq!(call("GET", "/nope".into(), None, vec![("x-user", adm.to_string())]).await.0, 404);
    assert_eq!(
        call("POST", "/grants".into(), Some("{}".into()), vec![("x-user", adm.to_string())]).await.0,
        405
    );
    // no X-User at all -> 401
    assert_eq!(call("GET", "/me".into(), None, vec![]).await.0, 401);

    drop(a);
    drop_db(&base, &nn).await;
}

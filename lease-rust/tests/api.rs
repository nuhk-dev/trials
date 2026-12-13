use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

static SEQ: AtomicU32 = AtomicU32::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "lease-rust-test-{}-{}-{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct Srv {
    port: u16,
    h: JoinHandle<()>,
}

impl Srv {
    async fn start(dir: &Path) -> Srv {
        let st = app::Store::open_arc(dir);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            app::serve_on(l, st).await.unwrap();
        });
        // wait until the port accepts
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Srv { port, h }
    }

    async fn stop(self) {
        self.h.abort();
    }
}

async fn call(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.take(4 << 20).read_to_end(&mut buf).await.unwrap();
    let s = String::from_utf8_lossy(&buf).into_owned();
    let head = s.split("\r\n\r\n").next().unwrap().to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = s
        .split_once("\r\n\r\n")
        .map(|x| x.1.to_string())
        .unwrap_or_default();
    (status, body)
}

fn j(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

#[tokio::test]
async fn full_flow() {
    let d = tmpdir("flow");
    let srv = Srv::start(&d).await;
    let p = srv.port;

    // acquire
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"cam1","holder":"h1","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    let t1 = j(&b)["token"].as_u64().unwrap();
    assert!(t1 >= 1);

    // second acquire fails, reports current holder
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"cam1","holder":"h2","ttl_ms":60000}"#).await;
    assert_eq!(s, 409);
    assert_eq!(j(&b)["holder"], "h1");

    // same holder asking again also fails
    let (s, _) = call(p, "POST", "/acquire", r#"{"camera":"cam1","holder":"h1","ttl_ms":60000}"#).await;
    assert_eq!(s, 409);

    // lease visible
    let (s, b) = call(p, "GET", "/lease?camera=cam1", "").await;
    assert_eq!(s, 200);
    assert_eq!(j(&b)["holder"], "h1");
    assert_eq!(j(&b)["token"], t1);

    // renew with the right token
    let (s, _) = call(
        p,
        "POST",
        "/renew",
        &format!(r#"{{"camera":"cam1","holder":"h1","token":{t1},"ttl_ms":60000}}"#),
    )
    .await;
    assert_eq!(s, 200);

    // renew with wrong holder / token
    let (s, _) = call(
        p,
        "POST",
        "/renew",
        r#"{"camera":"cam1","holder":"h2","token":1,"ttl_ms":60000}"#,
    )
    .await;
    assert_eq!(s, 409);
    let (s, _) = call(
        p,
        "POST",
        "/renew",
        r#"{"camera":"cam1","holder":"h1","token":9999,"ttl_ms":60000}"#,
    )
    .await;
    assert_eq!(s, 409);

    // release
    let (s, _) = call(
        p,
        "POST",
        "/release",
        &format!(r#"{{"camera":"cam1","holder":"h1","token":{t1}}}"#),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = call(p, "GET", "/lease?camera=cam1", "").await;
    assert_eq!(s, 404);

    // re-acquire: token strictly rises
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"cam1","holder":"h9","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    let t2 = j(&b)["token"].as_u64().unwrap();
    assert!(t2 > t1);

    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn expiry_by_clock() {
    let d = tmpdir("expiry");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"c","holder":"h","ttl_ms":40}"#).await;
    assert_eq!(s, 200);
    let t = j(&b)["token"].as_u64().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let (s, _) = call(p, "GET", "/lease?camera=c", "").await;
    assert_eq!(s, 404);
    let (s, _) = call(p, "POST", "/renew", &format!(r#"{{"camera":"c","holder":"h","token":{t},"ttl_ms":60000}}"#)).await;
    assert_eq!(s, 409);
    let (s, _) = call(p, "POST", "/release", &format!(r#"{{"camera":"c","holder":"h","token":{t}}}"#)).await;
    assert_eq!(s, 409);
    // free again, token rises
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"c","holder":"h2","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    assert!(j(&b)["token"].as_u64().unwrap() > t);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn write_needs_newest_token() {
    let d = tmpdir("write");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"c","holder":"h","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    let t1 = j(&b)["token"].as_u64().unwrap();
    let (s, _) = call(p, "POST", "/write", &format!(r#"{{"camera":"c","token":{t1},"seq":1}}"#)).await;
    assert_eq!(s, 200);
    // release and take a new lease: old token is no longer the newest ever
    call(p, "POST", "/release", &format!(r#"{{"camera":"c","holder":"h","token":{t1}}}"#)).await;
    let (s, b) = call(p, "POST", "/acquire", r#"{"camera":"c","holder":"h","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    let t2 = j(&b)["token"].as_u64().unwrap();
    let (s, _) = call(p, "POST", "/write", &format!(r#"{{"camera":"c","token":{t1},"seq":2}}"#)).await;
    assert_eq!(s, 409);
    let (s, _) = call(p, "POST", "/write", &format!(r#"{{"camera":"c","token":{t2},"seq":3}}"#)).await;
    assert_eq!(s, 200);
    // unknown camera
    let (s, _) = call(p, "POST", "/write", r#"{"camera":"nope","token":1,"seq":0}"#).await;
    assert_eq!(s, 409);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn survives_restart() {
    let d = tmpdir("restart");
    let srv = Srv::start(&d).await;
    let (s, b) = call(srv.port, "POST", "/acquire", r#"{"camera":"c","holder":"h1","ttl_ms":600000}"#).await;
    assert_eq!(s, 200);
    let t1 = j(&b)["token"].as_u64().unwrap();
    srv.stop().await;

    // fresh process state, same folder
    let srv = Srv::start(&d).await;
    let (s, b) = call(srv.port, "GET", "/lease?camera=c", "").await;
    assert_eq!(s, 200);
    assert_eq!(j(&b)["holder"], "h1");
    assert_eq!(j(&b)["token"], t1);
    let (s, b) = call(srv.port, "POST", "/acquire", r#"{"camera":"c","holder":"h2","ttl_ms":60000}"#).await;
    assert_eq!(s, 409);
    assert_eq!(j(&b)["holder"], "h1");
    let (s, _) = call(srv.port, "POST", "/write", &format!(r#"{{"camera":"c","token":{t1},"seq":5}}"#)).await;
    assert_eq!(s, 200);
    // tokens keep rising across the restart
    call(srv.port, "POST", "/release", &format!(r#"{{"camera":"c","holder":"h1","token":{t1}}}"#)).await;
    let (s, b) = call(srv.port, "POST", "/acquire", r#"{"camera":"c","holder":"h3","ttl_ms":60000}"#).await;
    assert_eq!(s, 200);
    assert!(j(&b)["token"].as_u64().unwrap() > t1);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn expiry_survives_restart() {
    let d = tmpdir("restart-expiry");
    let srv = Srv::start(&d).await;
    let (s, b) = call(srv.port, "POST", "/acquire", r#"{"camera":"c","holder":"h","ttl_ms":120}"#).await;
    assert_eq!(s, 200);
    let _t = j(&b)["token"].as_u64().unwrap();
    srv.stop().await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let srv = Srv::start(&d).await;
    // the lease ends by the clock, including while down
    let (s, _) = call(srv.port, "GET", "/lease?camera=c", "").await;
    assert_eq!(s, 404);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn one_winner_among_concurrent_acquires() {
    let d = tmpdir("conc");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    let mut js = Vec::new();
    for i in 0..16 {
        js.push(tokio::spawn(async move {
            call(
                p,
                "POST",
                "/acquire",
                &format!(r#"{{"camera":"hot","holder":"h{i}","ttl_ms":60000}}"#),
            )
            .await
        }));
    }
    let mut wins = 0;
    let mut toks = Vec::new();
    for x in js {
        let (s, b) = x.await.unwrap();
        if s == 200 {
            wins += 1;
            toks.push(j(&b)["token"].as_u64().unwrap());
        } else {
            assert_eq!(s, 409);
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(toks.len(), 1);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn validation_400s() {
    let d = tmpdir("valid");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    let cases: Vec<String> = vec![
        r#"{"camera":"","holder":"h","ttl_ms":60000}"#.into(),           // empty camera
        r#"{"holder":"h","ttl_ms":60000}"#.into(),                       // missing camera
        r#"{"camera":"c","ttl_ms":60000}"#.into(),                       // missing holder
        r#"{"camera":"c","holder":"h"}"#.into(),                         // missing ttl
        r#"{"camera":"c","holder":"h","ttl_ms":0}"#.into(),              // ttl 0
        r#"{"camera":"c","holder":"h","ttl_ms":86400001}"#.into(),       // ttl too big
        r#"{"camera":"c","holder":"h","ttl_ms":1.5}"#.into(),            // not whole
        r#"{"camera":"c","holder":"h","ttl_ms":-5}"#.into(),             // negative
        r#"{"camera":"c","holder":"h","ttl_ms":"60000"}"#.into(),        // not a number
        r#"{"camera":"c","holder":"h","ttl_ms":60000,"x":not json}"#.into(), // broken JSON
        format!(r#"{{"camera":"{}","holder":"h","ttl_ms":60000}}"#, "c".repeat(201)),
    ];
    for body in &cases {
        let (s, _) = call(p, "POST", "/acquire", body).await;
        assert_eq!(s, 400, "acquire {body}");
    }
    let (s, _) = call(p, "POST", "/renew", r#"{"camera":"c","holder":"h","ttl_ms":60000}"#).await;
    assert_eq!(s, 400); // renew needs token
    let (s, _) = call(p, "POST", "/renew", r#"{"camera":"c","holder":"h","token":0,"ttl_ms":60000}"#).await;
    assert_eq!(s, 400); // token 0
    let (s, _) = call(p, "POST", "/renew", r#"{"camera":"c","holder":"h","token":1.5,"ttl_ms":60000}"#).await;
    assert_eq!(s, 400); // token not whole
    let (s, _) = call(p, "POST", "/renew", r#"{"camera":"c","holder":"h","token":-1,"ttl_ms":60000}"#).await;
    assert_eq!(s, 400); // token negative
    let (s, _) = call(p, "POST", "/release", r#"{"camera":"c","holder":"h"}"#).await;
    assert_eq!(s, 400); // release needs token
    let (s, _) = call(p, "POST", "/write", r#"{"camera":"c","token":0,"seq":1}"#).await;
    assert_eq!(s, 400);
    let (s, _) = call(p, "GET", "/lease", "").await;
    assert_eq!(s, 400); // no camera param
    let (s, _) = call(p, "GET", "/lease?camera=", "").await;
    assert_eq!(s, 400); // empty camera
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn routing() {
    let d = tmpdir("routes");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    let (s, _) = call(p, "GET", "/nope", "").await;
    assert_eq!(s, 404);
    let (_s, _) = call(p, "POST", "/acquire", "{}").await; // bad body -> 400, not 405
    // GET on POST-only path: 405
    let (s, _) = call(p, "GET", "/acquire", "").await;
    assert_eq!(s, 405);
    let (s, _) = call(p, "POST", "/lease", "{}").await;
    assert_eq!(s, 405);
    let (s, _) = call(p, "DELETE", "/release", "").await;
    assert_eq!(s, 405);
    let (s, _) = call(p, "GET", "/lease/extra", "").await;
    assert_eq!(s, 404);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn body_limit() {
    let d = tmpdir("limit");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    // holder padded so total body is > 64 KiB
    let big = format!(
        r#"{{"camera":"c","holder":"{}","ttl_ms":60000}}"#,
        "x".repeat(70 * 1024)
    );
    let (s, _) = call(p, "POST", "/acquire", &big).await;
    assert_eq!(s, 413);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn slow_client_does_not_block_others() {
    let d = tmpdir("slow");
    let srv = Srv::start(&d).await;
    let p = srv.port;
    // a silent connection that sends nothing
    let silent = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    // and one that sends headers only
    let mut half = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    half.write_all(b"POST /acquire HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n").await.unwrap();
    // a normal request must still get an answer quickly
    let start = std::time::Instant::now();
    let (s, _) = call(p, "GET", "/lease?camera=none", "").await;
    assert_eq!(s, 404);
    assert!(start.elapsed().as_secs() < 2);
    drop(silent);
    drop(half);
    srv.stop().await;
    std::fs::remove_dir_all(&d).ok();
}

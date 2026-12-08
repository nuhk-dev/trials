mod state;
mod ws;

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use state::State;
use ws::serve_ws;

fn generate_hello() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:016x}", 0x1234_5678_u64 ^ (n as u64))
}

#[tokio::main]
async fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("bind {}: {}", addr, e));
    eprintln!("listening on {}", addr);

    let state = Arc::new(Mutex::new(State::new()));
    let hello = Arc::new(generate_hello());

    // SIGTERM handler: close every socket with 1001, then exit.
    {
        let sig_state = state.clone();
        tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
                eprintln!("SIGTERM: closing clients with 1001");
                {
                    let reg = sig_state.lock().unwrap();
                    for (_id, c) in reg.clients().iter() {
                        let code: u16 = 1001;
                        let mut buf = Vec::with_capacity(4);
                        buf.push(0x80 | 0x8);
                        buf.extend_from_slice(&code.to_be_bytes());
                        if let Ok(mut guard) = c.writer.lock() {
                            let _ = guard.write_all(&buf).await;
                            let _ = guard.flush().await;
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                std::process::exit(0);
            }
        });
    }

    loop {
        let (stream, _addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("accept error: {}", e);
                continue;
            }
        };
        let state = state.clone();
        let hello = hello.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, &state, &hello).await {
                eprintln!("conn error: {}", e);
            }
        });
    }
}

async fn handle_conn(
    stream: TcpStream,
    state: &Arc<Mutex<State>>,
    hello: &Arc<String>,
) -> std::io::Result<()> {
    let (read_half, write_half) = stream.into_split();
    let write_half = Arc::new(Mutex::new(write_half));
    let mut reader = BufReader::new(read_half);

    loop {
        let req = match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            read_request(&mut reader),
        )
        .await
        {
            Ok(Ok(Some(r))) => r,
            _ => return Ok(()),
        };

        let known = req.path == "/publish" || req.path == "/stats" || req.path == "/ws";

        match req.path.as_str() {
            "/ws" => {
                if req.method == "GET" && ws::is_valid_upgrade(&req.headers) {
                    let extra = reader.buffer().to_vec();
                    let read_half = reader.into_inner();
                    let id = state.lock().unwrap().register(write_half.clone());
                    let writer = {
                        let reg = state.lock().unwrap();
                        reg.clients().get(&id).unwrap().writer.clone()
                    };
                    tokio::spawn(async move {
                        serve_ws(
                            Box::new(tokio::io::chain(std::io::Cursor::new(extra), read_half)),
                            writer,
                            state.clone(),
                            id,
                            hello.clone(),
                        )
                        .await;
                    });
                    return Ok(());
                } else {
                    return send_json(&write_half, 400, b"{\"error\":\"bad upgrade\"}").await;
                }
            }
            "/publish" => {
                if req.method != "POST" {
                    return send_json(&write_half, 405, b"{\"error\":\"method not allowed\"}").await;
                }
                let body = match read_exact_body(&mut reader, &req).await {
                    Some(b) => b,
                    None => {
                        return send_json(&write_half, 400, b"{\"error\":\"malformed\"}").await;
                    }
                };
                return handle_publish(&body, state, &write_half).await;
            }
            "/stats" => {
                if req.method != "GET" {
                    return send_json(&write_half, 405, b"{\"error\":\"method not allowed\"}").await;
                }
                let (clients, dropped) = state.lock().unwrap().stats();
                let body = format!(
                    "{{\"clients\":{},\"dropped\":{}}}",
                    clients, dropped
                )
                .into_bytes();
                return send_bytes(&write_half, 200, &body).await;
            }
            _ => {
                let status = if known { 405 } else { 404 };
                let msg: &'static [u8] = if status == 404 {
                    b"{\"error\":\"not found\"}"
                } else {
                    b"{\"error\":\"method not allowed\"}"
                };
                return send_json(&write_half, status, msg).await;
            }
        }
    }
}

async fn handle_publish(
    body: &[u8],
    state: &Arc<Mutex<State>>,
    w: &Arc<Mutex<OwnedWriteHalf>>,
) -> std::io::Result<()> {
    use serde_json::{json, Value};
    let _ = json!({});
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return send_json(w, 400, b"{\"error\":\"malformed json\"}").await,
    };
    let topic = match v.get("topic").and_then(|t| t.as_str()) {
        Some(t) => t,
        None => return send_json(w, 400, b"{\"error\":\"missing topic\"}").await,
    };
    let data = match v.get("data").and_then(|d| d.as_str()) {
        Some(d) => d,
        None => return send_json(w, 400, b"{\"error\":\"missing data\"}").await,
    };
    if topic.is_empty() || topic.len() > 60 {
        return send_json(w, 400, b"{\"error\":\"bad topic\"}").await;
    }
    for b in topic.bytes() {
        let ok = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-';
        if !ok {
            return send_json(w, 400, b"{\"error\":\"bad topic\"}").await;
        }
    }
    if data.chars().count() > 16384 {
        return send_json(w, 413, b"{\"error\":\"data too long\"}").await;
    }
    let n = state.lock().unwrap().publish(topic, data);
    send_json(w, 200, format!("{{\"n\":{}}}", n).as_bytes()).await
}

// ---------------------------------------------------------------------------
// response helpers
// ---------------------------------------------------------------------------

async fn send_bytes(
    w: &Arc<Mutex<OwnedWriteHalf>>,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    let mut guard = w.lock().unwrap();
    guard.write_all(head.as_bytes()).await?;
    guard.write_all(body).await?;
    guard.flush().await
}

async fn send_json(
    w: &Arc<Mutex<OwnedWriteHalf>>,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    send_bytes(w, status, body).await
}

async fn read_request_line<R: AsyncReadExt + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(line))
}

async fn read_request<R: AsyncReadExt + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Request> {
    let line = match read_request_line(reader).await? {
        Some(l) => l,
        None => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof")),
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).await?;
        if n == 0 {
            break;
        }
        if h == "\r\n" || h == "\n" {
            break;
        }
        if let Some(idx) = h.find(':') {
            let key = h[..idx].trim().to_lowercase();
            let value = h[idx + 1..].trim().to_string();
            headers.insert(key, value);
        }
    }
    Ok(Request {
        method,
        path,
        headers,
    })
}

async fn read_exact_body<R: AsyncReadExt + Unpin>(
    reader: &mut BufReader<R>,
    req: &Request,
) -> Option<Vec<u8>> {
    let len = match req
        .headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
    {
        Some(n) => n,
        None => return Some(Vec::new()),
    };
    if len > 10 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    match reader.read_exact(&mut buf).await {
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

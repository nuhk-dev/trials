use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub close: bool,
}

pub fn read_request(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
) -> Result<Option<Request>, ()> {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(_) => return Err(()),
        }
        if line.len() > 8192 {
            return Err(());
        }
        let l = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if l.is_empty() {
            continue;
        }
        let mut parts = l.split_whitespace();
        let method = parts.next().ok_or(())?.to_string();
        let target = parts.next().ok_or(())?.to_string();
        let version = parts.next().ok_or(())?;
        if parts.next().is_some() {
            return Err(());
        }
        if !version.starts_with("HTTP/1.") {
            return Err(());
        }

        let mut content_length: Option<usize> = None;
        let mut close = version == "HTTP/1.0";
        let mut expect_continue = false;
        let mut bad = false;
        loop {
            let mut h = String::new();
            let n = reader.read_line(&mut h).map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            if h.len() > 8192 {
                return Err(());
            }
            let hh = h.trim_end_matches(|c| c == '\r' || c == '\n');
            if hh.is_empty() {
                break;
            }
            let (name, val) = match hh.split_once(':') {
                Some(x) => x,
                None => return Err(()),
            };
            let name = name.trim().to_ascii_lowercase();
            let val = val.trim();
            match name.as_str() {
                "content-length" => {
                    let v = val.parse::<usize>().map_err(|_| ())?;
                    if v > 32 * 1024 * 1024 {
                        return Err(());
                    }
                    content_length = Some(v);
                }
                "connection" => {
                    for tok in val.split(',') {
                        let tok = tok.trim();
                        if tok.eq_ignore_ascii_case("close") {
                            close = true;
                        } else if tok.eq_ignore_ascii_case("keep-alive") {
                            close = false;
                        }
                    }
                }
                "transfer-encoding" => {
                    if !val.eq_ignore_ascii_case("identity") {
                        bad = true;
                    }
                }
                "expect" => {
                    if val.eq_ignore_ascii_case("100-continue") {
                        expect_continue = true;
                    }
                }
                _ => {}
            }
        }
        if bad {
            return Err(());
        }
        if expect_continue {
            let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = writer.flush();
        }
        let len = content_length.unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).map_err(|_| ())?;
        }
        let path = target.split('?').next().unwrap_or("").to_string();
        return Ok(Some(Request {
            method,
            path,
            body,
            close,
        }));
    }
}

pub fn respond(
    writer: &mut TcpStream,
    status: u16,
    body: &[u8],
    close: bool,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        reason,
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

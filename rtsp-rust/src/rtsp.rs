//! RTSP 1.0 (RFC 2326) framing and message model over a single TCP connection.

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct RtspMessage {
    pub first: String,
    /// Header names are lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RtspMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// All values of a repeated header (e.g. two `WWW-Authenticate` lines, one
    /// per scheme) joined so a challenge parser sees every offer.
    pub fn header_all(&self, name: &str) -> Option<String> {
        let mut it = self
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str());
        let first = it.next()?;
        Some(it.fold(first.to_string(), |mut a, v| {
            a.push_str(", ");
            a.push_str(v);
            a
        }))
    }
    /// True if the first line looks like an RTSP request (method uri version).
    pub fn is_request(&self) -> bool {
        let parts: Vec<&str> = self.first.split_whitespace().collect();
        parts.len() >= 3 && parts[2].starts_with("RTSP/")
    }
    pub fn is_response(&self) -> bool {
        self.first.starts_with("RTSP/")
    }
    pub fn status(&self) -> Option<u16> {
        self.first.split_whitespace().nth(1).and_then(|s| s.parse().ok())
    }
    pub fn cseq(&self) -> Option<u32> {
        self.header("cseq").and_then(|v| v.trim().parse().ok())
    }
}

#[derive(Debug)]
pub enum Event {
    Msg(RtspMessage),
    Interleaved { ch: u8, data: Vec<u8> },
}

const MAX_HDR: usize = 64 * 1024;

/// Incremental framer: turns TCP bytes into RTSP messages / interleaved packets.
#[derive(Default)]
pub struct Framer {
    buf: Vec<u8>,
}

impl Framer {
    pub fn new() -> Self {
        Framer { buf: Vec::new() }
    }
    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    /// `Err(())` means the stream is unreadable (the session is over).
    pub fn next_event(&mut self) -> Result<Option<Event>, ()> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        if self.buf[0] == b'$' {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            if self.buf.len() < 4 + len {
                return Ok(None);
            }
            let ch = self.buf[1];
            let data = self.buf.drain(4..4 + len).collect();
            self.buf.drain(0..4);
            return Ok(Some(Event::Interleaved { ch, data }));
        }
        match find_header_end(&self.buf) {
            None => {
                if self.buf.len() > MAX_HDR {
                    Err(())
                } else {
                    Ok(None)
                }
            }
            Some(end) => {
                let text = String::from_utf8_lossy(&self.buf[..end]).into_owned();
                let mut lines = text.split("\r\n");
                let first = lines.next().unwrap_or("").to_string();
                let mut headers = Vec::new();
                for l in lines {
                    if l.is_empty() {
                        continue;
                    }
                    if let Some(i) = l.find(':') {
                        let k = l[..i].trim().to_lowercase();
                        let v = l[i + 1..].trim().to_string();
                        headers.push((k, v));
                    }
                }
                let cl = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let total = end + 4 + cl;
                if self.buf.len() < total {
                    return Ok(None);
                }
                let body = self.buf[end + 4..total].to_vec();
                self.buf.drain(0..total);
                Ok(Some(Event::Msg(RtspMessage {
                    first,
                    headers,
                    body,
                })))
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
}

/// Read the next complete event, waiting for more bytes as needed.
pub async fn read_event(fr: &mut Framer, s: &mut TcpStream) -> Result<Event, ()> {
    let mut tmp = [0u8; 65536];
    loop {
        if let Some(ev) = fr.next_event()? {
            return Ok(ev);
        }
        let n = s.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        fr.feed(&tmp[..n]);
    }
}

/// Build a request: request line + given headers.
pub fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut v = format!("{} {} RTSP/1.0\r\n", method, uri).into_bytes();
    for (k, val) in headers {
        v.extend_from_slice(format!("{}: {}\r\n", k, val).as_bytes());
    }
    v.extend_from_slice(b"\r\n");
    v
}

/// A generic RTSP response (used to answer camera requests).
pub fn reply(cseq: Option<u32>, code: u16, reason: &str) -> Vec<u8> {
    let mut v = format!("RTSP/1.0 {} {}\r\n", code, reason).into_bytes();
    if let Some(c) = cseq {
        v.extend_from_slice(format!("CSeq: {}\r\n", c).as_bytes());
    }
    v.extend_from_slice(b"\r\n");
    v
}

/// `Session: 123;timeout=60` -> ("123", Some(60))
pub fn parse_session(h: &str) -> (String, Option<u64>) {
    let mut parts = h.split(';');
    let sid = parts.next().unwrap_or("").trim().to_string();
    let mut timeout = None;
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            if k.trim().eq_ignore_ascii_case("timeout") {
                timeout = v.trim().parse::<u64>().ok();
            }
        }
    }
    (sid, timeout)
}

/// From a `Transport` header, read the server's interleaved channels.
pub fn parse_interleaved(h: &str) -> Option<(u8, u8)> {
    for tok in h.split(';') {
        let tok = tok.trim();
        if let Some(v) = strip_key(tok, "interleaved") {
            let mut it = v.split('-');
            if let (Some(a), Some(b)) = (it.next(), it.next()) {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u8>(), b.trim().parse::<u8>()) {
                    return Some((a, b));
                }
            }
        }
    }
    None
}

fn strip_key<'a>(tok: &'a str, key: &str) -> Option<&'a str> {
    let (k, v) = tok.split_once('=')?;
    if k.trim().eq_ignore_ascii_case(key) {
        Some(v.trim().trim_matches('"'))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_then_text() {
        let mut fr = Framer::new();
        fr.feed(&[b'$', 0, 0x00, 0x03, 0xAA, 0xBB, 0xCC]);
        match fr.next_event().unwrap().unwrap() {
            Event::Interleaved { ch, data } => {
                assert_eq!(ch, 0);
                assert_eq!(data, vec![0xAA, 0xBB, 0xCC]);
            }
            _ => panic!("wrong event"),
        }
        fr.feed(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        match fr.next_event().unwrap().unwrap() {
            Event::Msg(m) => {
                assert_eq!(m.status(), Some(200));
                assert_eq!(m.cseq(), Some(1));
                assert!(m.is_response());
            }
            _ => panic!("wrong event"),
        }
        // split across feeds
        fr.feed(&[b'$', 1]);
        assert!(fr.next_event().unwrap().is_none());
        fr.feed(&[0, 1, b'x']);
        match fr.next_event().unwrap().unwrap() {
            Event::Interleaved { ch, data } => {
                assert_eq!(ch, 1);
                assert_eq!(data, vec![b'x']);
            }
            _ => panic!("wrong event"),
        }
    }

    #[test]
    fn body_by_content_length() {
        let mut fr = Framer::new();
        fr.feed(b"RTSP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhi");
        // body incomplete -> wait
        assert!(fr.next_event().unwrap().is_none());
        fr.feed(b"there");
        match fr.next_event().unwrap().unwrap() {
            Event::Msg(m) => {
                assert_eq!(m.body, b"hithe");
                assert!(m.is_response());
            }
            _ => panic!("wrong event"),
        }
    }

    #[test]
    fn request_and_reply_build() {
        let r = request("DESCRIBE", "rtsp://h/p", &[("CSeq", "1"), ("Accept", "application/sdp")]);
        assert_eq!(
            String::from_utf8(r).unwrap(),
            "DESCRIBE rtsp://h/p RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n"
        );
        let p = reply(Some(4), 501, "Not Implemented");
        assert_eq!(
            String::from_utf8(p).unwrap(),
            "RTSP/1.0 501 Not Implemented\r\nCSeq: 4\r\n\r\n"
        );
    }

    #[test]
    fn session_and_transport() {
        let (sid, to) = parse_session("12345678;timeout=60");
        assert_eq!(sid, "12345678");
        assert_eq!(to, Some(60));
        let (sid, to) = parse_session("99; timeout = 30");
        assert_eq!(sid, "99");
        assert_eq!(to, Some(30));
        let (sid, to) = parse_session("7");
        assert_eq!(sid, "7");
        assert_eq!(to, None);
        assert_eq!(
            parse_interleaved("RTP/AVP/TCP;unicast;destination=1.2.3.4;interleaved=2-3"),
            Some((2, 3))
        );
        assert_eq!(parse_interleaved("RTP/AVP/TCP;unicast"), None);
    }
}

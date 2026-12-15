//! Wire protocol: messages are `type(1) | len(4 BE) | body`, body at most 4 MiB.
//! The reader is resumable across socket-read timeouts (used to notice a
//! replaced connection).

use crate::core::Config;
use serde::Deserialize;
use std::io::{BufReader, Read};
use std::net::TcpStream;
use std::time::Duration;

pub const MAX_BODY: usize = 4 * 1024 * 1024;

pub struct Msg {
    pub typ: u8,
    pub body: Vec<u8>,
}

pub struct Reader {
    r: BufReader<TcpStream>,
    phase: u8, // 0 = header, 1 = body
    hdr: [u8; 5],
    hpos: usize,
    len: usize,
    typ: u8,
    body: Vec<u8>,
    bpos: usize,
}

impl Reader {
    pub fn new(s: TcpStream) -> Reader {
        Reader {
            r: BufReader::with_capacity(1 << 16, s),
            phase: 0,
            hdr: [0; 5],
            hpos: 0,
            len: 0,
            typ: 0,
            body: Vec::new(),
            bpos: 0,
        }
    }

    /// Ok(None) = clean EOF at a message boundary. Err(TimedOut) = socket
    /// timeout; the reader keeps its place and can be called again.
    pub fn read_msg(&mut self) -> std::io::Result<Option<Msg>> {
        loop {
            match self.phase {
                0 => {
                    while self.hpos < 5 {
                        match self.fill_header() {
                            Ok(true) => {}
                            Ok(false) => {
                                if self.hpos == 0 {
                                    return Ok(None);
                                }
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "eof mid header",
                                ));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    self.typ = self.hdr[0];
                    self.len = u32::from_be_bytes([self.hdr[1], self.hdr[2], self.hdr[3], self.hdr[4]]) as usize;
                    if self.len > MAX_BODY {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "body too long",
                        ));
                    }
                    self.body = vec![0u8; self.len];
                    self.bpos = 0;
                    self.phase = 1;
                }
                _ => {
                    while self.bpos < self.len {
                        match self.fill_body() {
                            Ok(true) => {}
                            Ok(false) => {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "eof mid body",
                                ))
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    self.phase = 0;
                    self.hpos = 0;
                    return Ok(Some(Msg {
                        typ: self.typ,
                        body: std::mem::take(&mut self.body),
                    }));
                }
            }
        }
    }

    fn fill_header(&mut self) -> std::io::Result<bool> {
        match self.r.read(&mut self.hdr[self.hpos..]) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.hpos += n;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(e),
        }
    }

    fn fill_body(&mut self) -> std::io::Result<bool> {
        match self.r.read(&mut self.body[self.bpos..]) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.bpos += n;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Drain the receive side (up to the 4 MiB protocol limit, until the
    /// socket goes quiet) and half-close the write side before the socket is
    /// dropped. Closing with unread data pending makes the kernel send RST,
    /// and the client's next write then fails with EPIPE; after a full
    /// drain, close sends FIN and the client sees a clean end.
    pub fn drain(&mut self) {
        self.r
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))
            .ok();
        let mut buf = [0u8; 8192];
        let mut total = 0usize;
        while total < MAX_BODY {
            match self.r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break, // quiet socket (timed out) or dead: done
            }
        }
        self.r.get_ref().shutdown(std::net::Shutdown::Write).ok();
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct HelloJ {
    camera: String,
    epoch: i64,
    width: i64,
    height: i64,
}

pub struct Hello {
    pub camera: String,
    pub epoch: u64,
    pub width: u32,
    pub height: u32,
}

pub fn valid_camera(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn parse_hello(body: &[u8]) -> Option<Hello> {
    let s = std::str::from_utf8(body).ok()?;
    let h: HelloJ = serde_json::from_str(s).ok()?;
    if h.epoch < 0 {
        return None;
    }
    if h.width < 16 || h.width > 8192 {
        return None;
    }
    if h.height < 16 || h.height > 8192 {
        return None;
    }
    if !valid_camera(&h.camera) {
        return None;
    }
    Some(Hello {
        camera: h.camera,
        epoch: h.epoch as u64,
        width: h.width as u32,
        height: h.height as u32,
    })
}

pub fn parse_cfg(body: &[u8]) -> Option<Config> {
    if body.len() < 4 {
        return None;
    }
    let s1 = u16::from_be_bytes([body[0], body[1]]) as usize;
    if s1 == 0 || body.len() < 2 + s1 + 2 {
        return None;
    }
    let s2 = u16::from_be_bytes([body[2 + s1], body[3 + s1]]) as usize;
    if s2 == 0 || body.len() != 2 + s1 + 2 + s2 {
        return None;
    }
    Some(Config {
        sps: body[2..2 + s1].to_vec(),
        pps: body[4 + s1..4 + s1 + s2].to_vec(),
    })
}

pub fn cfg_payload(c: &Config) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + c.sps.len() + c.pps.len());
    v.extend_from_slice(&(c.sps.len() as u16).to_be_bytes());
    v.extend_from_slice(&c.sps);
    v.extend_from_slice(&(c.pps.len() as u16).to_be_bytes());
    v.extend_from_slice(&c.pps);
    v
}

pub struct FrameRef<'a> {
    pub key: bool,
    pub pts: u64,
    pub au: &'a [u8],
}

pub fn parse_frame(body: &[u8]) -> Option<FrameRef<'_>> {
    if body.len() < 14 {
        return None;
    }
    if body[0] & !1 != 0 {
        return None;
    }
    let pts = u64::from_be_bytes(body[1..9].try_into().ok()?);
    let au = &body[9..];
    let mut p = 0usize;
    let mut n = 0usize;
    while p < au.len() {
        if au.len() - p < 4 {
            return None;
        }
        let l = u32::from_be_bytes(au[p..p + 4].try_into().ok()?) as usize;
        if l == 0 || p + 4 + l > au.len() {
            return None;
        }
        p += 4 + l;
        n += 1;
    }
    if n == 0 || p != au.len() {
        return None;
    }
    Some(FrameRef {
        key: body[0] & 1 == 1,
        pts,
        au,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_ok() {
        let h = parse_hello(
            br#"{"camera":"cam-1","epoch":1700000000000,"width":640,"height":480}"#,
        )
        .unwrap();
        assert_eq!(h.camera, "cam-1");
        assert_eq!(h.epoch, 1700000000000);
        assert_eq!(h.width, 640);
        assert_eq!(h.height, 480);
    }

    #[test]
    fn hello_bad() {
        assert!(parse_hello(br#"{"camera":"Cam","epoch":0,"width":640,"height":480}"#).is_none());
        assert!(parse_hello(br#"{"camera":"","epoch":0,"width":640,"height":480}"#).is_none());
        assert!(parse_hello(br#"{"camera":"a","epoch":-1,"width":640,"height":480}"#).is_none());
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":8,"height":480}"#).is_none());
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":640,"height":8193}"#).is_none());
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":640,"height":480,"x":1}"#).is_none());
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":640}"#).is_none());
        let long = "a".repeat(41);
        assert!(
            parse_hello(format!(r#"{{"camera":"{long}","epoch":0,"width":640,"height":480}}"#).as_bytes()).is_none()
        );
    }

    #[test]
    fn cfg_ok() {
        let b = [0u8, 2, 0x67, 0x42, 0u8, 1, 0x68];
        let c = parse_cfg(&b).unwrap();
        assert_eq!(c.sps, vec![0x67, 0x42]);
        assert_eq!(c.pps, vec![0x68]);
        assert_eq!(cfg_payload(&c), b.to_vec());
    }

    #[test]
    fn cfg_bad() {
        assert!(parse_cfg(&[]).is_none());
        assert!(parse_cfg(&[0, 0]).is_none()); // empty sps
        assert!(parse_cfg(&[0, 2, 0x67, 0x42]).is_none()); // truncated pps header
        assert!(parse_cfg(&[0, 1, 0x67, 0, 1, 0x68, 0x00]).is_none()); // trailing byte
    }

    #[test]
    fn frame_ok() {
        let mut b = vec![1u8];
        b.extend(12345u64.to_be_bytes());
        b.extend(3u32.to_be_bytes());
        b.extend([9, 9, 9]);
        let f = parse_frame(&b).unwrap();
        assert!(f.key);
        assert_eq!(f.pts, 12345);
        assert_eq!(f.au.len(), 7);
    }

    #[test]
    fn frame_bad() {
        assert!(parse_frame(&[2u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 9]).is_none()); // flags bit1
        assert!(parse_frame(&[0u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]).is_none()); // zero nal len
        assert!(parse_frame(&[0u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 9]).is_none()); // nal overruns
        assert!(parse_frame(&[0u8, 0, 0, 0, 0, 0, 0, 0, 1]).is_none()); // no nal
        assert!(parse_frame(&[0u8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 9, 0]).is_none()); // trailing
    }

    #[test]
    fn camera_names() {
        assert!(valid_camera("a"));
        assert!(valid_camera("cam-2-x9"));
        assert!(!valid_camera("A"));
        assert!(!valid_camera("a_b"));
        assert!(!valid_camera(&"a".repeat(41)));
    }
}

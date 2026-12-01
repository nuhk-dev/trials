use std::io::{self, Read};
use std::net::TcpStream;
use std::time::Instant;

pub struct ConnBuf {
    pub data: Vec<u8>,
    pub pos: usize,
}

impl ConnBuf {
    pub fn new() -> Self {
        ConnBuf { data: Vec::new(), pos: 0 }
    }

    pub fn avail(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.data.len() {
            self.data.clear();
            self.pos = 0;
        } else if self.pos > 65536 {
            self.data.drain(..self.pos);
            self.pos = 0;
        }
    }

    pub fn fill(&mut self, stream: &mut TcpStream, last: &mut Instant) -> io::Result<usize> {
        let mut tmp = [0u8; 16384];
        match stream.read(&mut tmp) {
            Ok(0) => Ok(0),
            Ok(n) => {
                self.data.extend_from_slice(&tmp[..n]);
                *last = Instant::now();
                Ok(n)
            }
            Err(e) => Err(e),
        }
    }

    /// Ensure at least `n` bytes are buffered. Returns Ok(false) on a read
    /// timeout (with whatever arrived kept in the buffer).
    pub fn ensure(
        &mut self,
        stream: &mut TcpStream,
        n: usize,
        last: &mut Instant,
    ) -> io::Result<bool> {
        while self.avail() < n {
            match self.fill(stream, last) {
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
                }
                Ok(_) => {}
                Err(e) if is_timeout(&e) => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

pub fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}

pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum FrameErr {
    Protocol(u16),
    Eof,
    Io,
}

/// Read one frame. `max_len` is the largest payload this frame may carry
/// (4096 minus bytes already accumulated for a fragmented message).
/// Oversized data frames fail immediately without consuming the payload.
pub fn read_frame(
    stream: &mut TcpStream,
    buf: &mut ConnBuf,
    last: &mut Instant,
    frag_active: bool,
    max_len: usize,
) -> Result<Option<Frame>, FrameErr> {
    if !buf.ensure(stream, 2, last).map_err(|_| FrameErr::Eof)? {
        return Ok(None);
    }
    let base = buf.pos;
    let b0 = buf.data[base];
    let b1 = buf.data[base + 1];
    let fin = b0 & 0x80 != 0;
    let rsv = b0 & 0x70;
    let opcode = b0 & 0x0f;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7f) as usize;

    if rsv != 0 {
        return Err(FrameErr::Protocol(1002));
    }
    if !masked {
        return Err(FrameErr::Protocol(1002));
    }
    match opcode {
        0 | 1 | 2 | 8 | 9 | 10 => {}
        _ => return Err(FrameErr::Protocol(1002)),
    }
    let is_control = opcode >= 8;
    if is_control {
        if !fin {
            return Err(FrameErr::Protocol(1002));
        }
        if len7 > 125 {
            return Err(FrameErr::Protocol(1002));
        }
    } else {
        if opcode == 0 && !frag_active {
            return Err(FrameErr::Protocol(1002));
        }
        if (opcode == 1 || opcode == 2) && frag_active {
            return Err(FrameErr::Protocol(1002));
        }
        if opcode == 2 {
            return Err(FrameErr::Protocol(1003));
        }
    }

    let mut idx = base + 2;
    let mut len = len7;
    if len7 == 126 {
        if !buf.ensure(stream, 4, last).map_err(|_| FrameErr::Eof)? {
            return Ok(None);
        }
        len = ((buf.data[base + 2] as usize) << 8) | (buf.data[base + 3] as usize);
        idx = base + 4;
    } else if len7 == 127 {
        if !buf.ensure(stream, 10, last).map_err(|_| FrameErr::Eof)? {
            return Ok(None);
        }
        let mut v: u64 = 0;
        for k in 0..8 {
            v = (v << 8) | (buf.data[base + 2 + k] as u64);
        }
        if v & 0x8000_0000_0000_0000 != 0 {
            return Err(FrameErr::Protocol(1002));
        }
        if !is_control && v > max_len as u64 {
            return Err(FrameErr::Protocol(1009));
        }
        len = v as usize;
        idx = base + 10;
    }

    if !is_control && len > max_len {
        return Err(FrameErr::Protocol(1009));
    }

    let total = (idx + 4 + len) - base;
    if !buf
        .ensure(stream, total, last)
        .map_err(|_| FrameErr::Eof)?
    {
        return Ok(None);
    }
    let mask = [
        buf.data[idx],
        buf.data[idx + 1],
        buf.data[idx + 2],
        buf.data[idx + 3],
    ];
    let start = idx + 4;
    let mut payload = Vec::with_capacity(len);
    for k in 0..len {
        payload.push(buf.data[start + k] ^ mask[k & 3]);
    }
    buf.consume(total);
    Ok(Some(Frame { fin, opcode, payload }))
}

pub fn build_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= 65535 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

pub fn close_frame(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());
    build_frame(0x8, &payload)
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for k in 0..16 {
            w[k] = u32::from_be_bytes([
                chunk[4 * k],
                chunk[4 * k + 1],
                chunk[4 * k + 2],
                chunk[4 * k + 3],
            ]);
        }
        for k in 16..80 {
            w[k] = (w[k - 3] ^ w[k - 8] ^ w[k - 14] ^ w[k - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for k in 0..80 {
            let (f, kk) = match k {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(kk)
                .wrapping_add(w[k]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for k in 0..5 {
        out[4 * k..4 * k + 4].copy_from_slice(&h[k].to_be_bytes());
    }
    out
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

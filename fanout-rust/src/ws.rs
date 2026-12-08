//! WebSocket (RFC 6455) framing, minimal crypto, and the connection task.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, OwnedReadHalf, OwnedWriteHalf};

use crate::state::{Outgoing, State};

const MAX_MESSAGE: usize = 4096;
const DATA_LIMIT: usize = 1_048_576; // 1 MiB of queued data
const MSG_LIMIT: u64 = 1000;

// ---------------------------------------------------------------------------
// crypto: SHA-1 + base64 (dependency free)
// ---------------------------------------------------------------------------

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A82_7999)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6)
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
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
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn ws_accept(key: &str) -> String {
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut s = String::with_capacity(key.len() + GUID.len());
    s.push_str(key);
    s.push_str(std::str::from_utf8(GUID).unwrap());
    base64_encode(&sha1(s.as_bytes()))
}

// ---------------------------------------------------------------------------
// frame reader
// ---------------------------------------------------------------------------

struct RawFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<RawFrame, u16> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await.map_err(|_| 1006u16)?;
    let b0 = b0[0];
    let fin = b0 & 0x80 != 0;
    let rsv1 = b0 & 0x40;
    let opcode = b0 & 0x0f;
    if rsv1 != 0 {
        return Err(1002);
    }
    let mut b1 = [0u8; 1];
    r.read_exact(&mut b1).await.map_err(|_| 1006u16)?;
    let b1 = b1[0];
    let masked = b1 & 0x80 != 0;
    let mut len = (b1 & 0x7f) as usize;
    if !masked {
        return Err(1002);
    }
    if len == 126 {
        let mut l = [0u8; 2];
        r.read_exact(&mut l).await.map_err(|_| 1006u16)?;
        len = u16::from_be_bytes(l) as usize;
    } else if len == 127 {
        let mut l = [0u8; 8];
        r.read_exact(&mut l).await.map_err(|_| 1006u16)?;
        len = u64::from_be_bytes(l) as usize;
    }
    let is_control = matches!(opcode, 0x8 | 0x9 | 0xa);
    if is_control {
        if !fin {
            return Err(1002);
        }
        if len > 125 {
            return Err(1002);
        }
    } else if len > MAX_MESSAGE {
        return Err(1009);
    }
    let mut key = [0u8; 4];
    r.read_exact(&mut key).await.map_err(|_| 1006u16)?;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.map_err(|_| 1006u16)?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[i % 4];
        }
    }
    Ok(RawFrame {
        fin,
        opcode,
        payload,
    })
}

// ---------------------------------------------------------------------------
// writing
// ---------------------------------------------------------------------------

async fn write_frame(
    w: &mut OwnedWriteHalf,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(payload.len() + 14);
    head.push((if fin { 0x80 } else { 0 }) | opcode);
    let n = payload.len();
    if n < 126 {
        head.push(n as u8);
    } else if n < 65536 {
        head.push(126);
        head.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        head.push(127);
        head.extend_from_slice(&(n as u64).to_be_bytes());
    }
    head.extend_from_slice(payload);
    w.write_all(&head).await?;
    w.flush().await
}

async fn send_close(w: &Arc<Mutex<OwnedWriteHalf>>, code: u16) {
    let mut payload = [0u8; 2];
    payload.copy_from_slice(&code.to_be_bytes());
    if let Ok(mut guard) = w.lock() {
        let _ = write_frame(&mut guard, true, 0x8, &payload).await;
    }
}

// ---------------------------------------------------------------------------
// connection
// ---------------------------------------------------------------------------

pub async fn serve_ws(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    write_half: Arc<Mutex<OwnedWriteHalf>>,
    state: Arc<Mutex<State>>,
    id: u64,
    hello: Arc<String>,
) {
    let hello_val = serde_json::json!({"hello": &*hello});
    let hb = serde_json::to_vec(&hello_val).unwrap();
    {
        let mut guard = write_half.lock().unwrap();
        if write_frame(&mut guard, true, 0x1, &hb).await.is_err() {
            return;
        }
    }

    let mut msg_opcode: Option<u8> = None;
    let mut msg_buf: Vec<u8> = Vec::new();
    let mut last_activity = Instant::now();
    let mut ping_counter: u32 = 0;
    let mut last_ping = Instant::now();

    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(400)) => {
                if last_activity.elapsed() > Duration::from_secs(10) {
                    let mut reg = state.lock().unwrap();
                    reg.mark_dropped();
                    drop(reg);
                    send_close(&write_half, 1001).await;
                    break;
                }
                let over = {
                    let reg = state.lock().unwrap();
                    reg.clients
                        .get(&id)
                        .map(|c| c.queued_bytes > DATA_LIMIT || c.queued_msgs > MSG_LIMIT)
                        .unwrap_or(false)
                };
                if over {
                    let mut reg = state.lock().unwrap();
                    reg.mark_dropped();
                    drop(reg);
                    send_close(&write_half, 1013).await;
                    break;
                }
                let items: VecDeque<Outgoing> = {
                    let mut reg = state.lock().unwrap();
                    if let Some(c) = reg.clients.get_mut(&id) {
                        c.queued_bytes = 0;
                        c.queued_msgs = 0;
                        std::mem::take(&mut c.queue)
                    } else {
                        break;
                    }
                };
                if !items.is_empty() {
                    match tokio::time::timeout(Duration::from_millis(400), write_items(&write_half, items.as_slice())).await {
                        Ok(Ok(())) => {}
                        _ => {
                            let mut reg = state.lock().unwrap();
                            reg.mark_dropped();
                            drop(reg);
                            send_close(&write_half, 1013).await;
                            break;
                        }
                    }
                }
                if last_ping.elapsed() > Duration::from_secs(3) {
                    let p = ping_counter.to_be_bytes();
                    ping_counter = ping_counter.wrapping_add(1);
                    {
                        let mut guard = write_half.lock().unwrap();
                        if write_frame(&mut guard, true, 0x9, &p).await.is_err() {
                            break;
                        }
                    }
                    last_ping = Instant::now();
                }
            }
            res = read_frame(&mut reader) => {
                match res {
                    Ok(f) => {
                        if f.opcode == 0x8 {
                            let code = parse_close_code(&f.payload);
                            send_close(&write_half, code).await;
                            break;
                        } else if f.opcode == 0x9 {
                            {
                                let mut guard = write_half.lock().unwrap();
                                if write_frame(&mut guard, true, 0xa, &f.payload).await.is_err() {
                                    break;
                                }
                            }
                            last_activity = Instant::now();
                        } else if f.opcode == 0xa {
                            last_activity = Instant::now();
                        } else {
                            match f.opcode {
                                0x1 => {
                                    if msg_opcode.is_some() {
                                        send_close(&write_half, 1002).await;
                                        break;
                                    }
                                    msg_opcode = Some(0x1);
                                    msg_buf = f.payload;
                                    if f.fin {
                                        if !complete_text(&mut msg_opcode, &mut msg_buf, &write_half, &state, id).await {
                                            break;
                                        }
                                    }
                                }
                                0x2 => {
                                    if msg_opcode.is_some() {
                                        send_close(&write_half, 1002).await;
                                        break;
                                    }
                                    msg_opcode = Some(0x2);
                                    msg_buf = f.payload;
                                    if f.fin {
                                        send_close(&write_half, 1003).await;
                                        msg_opcode = None;
                                        break;
                                    }
                                }
                                0x0 => {
                                    if msg_opcode.is_none() {
                                        send_close(&write_half, 1002).await;
                                        break;
                                    }
                                    if msg_buf.len() + f.payload.len() > 4096 {
                                        send_close(&write_half, 1009).await;
                                        break;
                                    }
                                    msg_buf.extend_from_slice(&f.payload);
                                    if f.fin {
                                        let op = msg_opcode.unwrap();
                                        msg_opcode = None;
                                        if op == 0x2 {
                                            send_close(&write_half, 1003).await;
                                            break;
                                        }
                                        if !complete_text(&mut msg_opcode, &mut msg_buf, &write_half, &state, id).await {
                                            break;
                                        }
                                    }
                                }
                                _ => {
                                    send_close(&write_half, 1002).await;
                                    break;
                                }
                            }
                        }
                        last_activity = Instant::now();
                    }
                    Err(code) => {
                        send_close(&write_half, code).await;
                        break;
                    }
                }
            }
        }
    }

    {
        let mut reg = state.lock().unwrap();
        reg.remove_client(id);
    }
}

async fn write_items(w: &Arc<Mutex<OwnedWriteHalf>>, items: &[Outgoing]) -> std::io::Result<()> {
    let guard = w.lock().unwrap();
    write_items_inner(&guard, items).await
}

async fn write_items_inner(w: &OwnedWriteHalf, items: &[Outgoing]) -> std::io::Result<()> {
    for item in items {
        let n = item.bytes.len();
        let mut head = Vec::with_capacity(n + 2);
        head.push(0x80 | 0x1);
        if n < 126 {
            head.push(n as u8);
        } else {
            head.push(126);
            head.extend_from_slice(&(n as u16).to_be_bytes());
        }
        head.extend_from_slice(&item.bytes);
        w.write_all(&head).await?;
    }
    w.flush().await
}

fn encode_message(topic: &str, n: u64, data: &str) -> Arc<[u8]> {
    let v = serde_json::json!({"topic": topic, "n": n, "data": data});
    serde_json::to_vec(&v).expect("json").into()
}

fn parse_close_code(payload: &[u8]) -> u16 {
    if payload.len() >= 2 {
        u16::from_be_bytes([payload[0], payload[1]])
    } else {
        1000
    }
}

// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_keys)]
enum ClientMsg {
    #[serde(rename = "sub")]
    Sub(String),
    #[serde(rename = "unsub")]
    Unsub(String),
}

/// Returns false if the connection must be torn down.
async fn complete_text(
    msg_opcode: &mut Option<u8>,
    msg_buf: &mut Vec<u8>,
    write_half: &Arc<Mutex<OwnedWriteHalf>>,
    state: &Arc<Mutex<State>>,
    id: u64,
) -> bool {
    *msg_opcode = None;
    let s = match std::str::from_utf8(msg_buf) {
        Ok(s) => s,
        Err(_) => {
            send_close(write_half, 1007).await;
            return false;
        }
    };
    msg_buf.clear();
    match serde_json::from_str::<ClientMsg>(s) {
        Ok(ClientMsg::Sub(topic)) => {
            let last = {
                let mut reg = state.lock().unwrap();
                reg.add_sub(id, &topic)
            };
            let resp = serde_json::json!({"sub": topic, "last": last});
            let rb = serde_json::to_vec(&resp).unwrap();
            {
                let mut guard = write_half.lock().unwrap();
                if write_frame(&mut guard, true, 0x1, &rb).await.is_err() {
                    return false;
                }
            }
            true
        }
        Ok(ClientMsg::Unsub(topic)) => {
            {
                let mut reg = state.lock().unwrap();
                reg.remove_sub(id, &topic);
            }
            let resp = serde_json::json!({"unsub": topic});
            let rb = serde_json::to_vec(&resp).unwrap();
            {
                let mut guard = write_half.lock().unwrap();
                if write_frame(&mut guard, true, 0x1, &rb).await.is_err() {
                    return false;
                }
            }
            true
        }
        Err(_) => {
            send_close(write_half, 1008).await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_vector() {
        // "abc"
        let d = sha1(b"abc");
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn ws_accept_known() {
        // RFC 6455 example
        assert_eq!(
            ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}

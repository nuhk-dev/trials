//! One camera connection: reads messages, applies the segment rules, and
//! appends each frame to the current segment as soon as it arrives.

use std::io::{BufReader, Read};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use crate::json::{self, Json};
use crate::mp4;
use crate::segment::Segment;
use crate::Ctx;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_STEP: u64 = 5 * 90_000;
const KEY_SPLIT: u64 = 2 * 90_000;
const HARD_SPLIT: u64 = 60 * 90_000;
const LONE_DURATION: u32 = 3600;

struct Hello {
    camera: String,
    epoch: u64,
    width: u16,
    height: u16,
}

struct State {
    hello: Option<Hello>,
    dir: PathBuf,
    config: Option<(Vec<u8>, Vec<u8>)>,
    init: Vec<u8>,
    /// PTS of the previous frame in the current timeline (None: a new timeline).
    prev_pts: Option<u64>,
    seg: Option<Segment>,
}

pub fn handle(stream: TcpStream, ctx: Arc<Ctx>, id: u64) {
    let mut st = State {
        hello: None,
        dir: PathBuf::new(),
        config: None,
        init: Vec::new(),
        prev_pts: None,
        seg: None,
    };
    let _ = run(&stream, &ctx, id, &mut st);
    if let Some(seg) = st.seg.take() {
        seg.finish(&ctx.syncer);
    }
    if let Some(h) = &st.hello {
        ctx.unregister(&h.camera, id);
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn run(stream: &TcpStream, ctx: &Ctx, id: u64, st: &mut State) -> Result<(), ()> {
    let mut r = BufReader::with_capacity(256 * 1024, stream);
    let mut body: Vec<u8> = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        r.read_exact(&mut hdr).map_err(|_| ())?;
        let typ = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_BODY {
            return Err(());
        }
        body.clear();
        body.resize(len, 0);
        r.read_exact(&mut body).map_err(|_| ())?;
        match typ {
            b'H' => on_hello(st, ctx, id, stream, &body)?,
            b'C' => on_config(st, ctx, &body)?,
            b'F' => on_frame(st, ctx, &body)?,
            _ => return Err(()),
        }
    }
}

fn json_uint(j: &Json) -> Option<u64> {
    match j {
        Json::Num(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}

fn parse_hello(body: &[u8]) -> Option<Hello> {
    let s = std::str::from_utf8(body).ok()?;
    let j = json::parse(s)?;
    let camera = match j.get("camera")? {
        Json::Str(c) => c.clone(),
        _ => return None,
    };
    if camera.is_empty()
        || camera.len() > 40
        || !camera
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return None;
    }
    let epoch = json_uint(j.get("epoch")?)?;
    let width = json_uint(j.get("width")?)?;
    let height = json_uint(j.get("height")?)?;
    if !(16..=8192).contains(&width) || !(16..=8192).contains(&height) {
        return None;
    }
    Some(Hello {
        camera,
        epoch,
        width: width as u16,
        height: height as u16,
    })
}

fn on_hello(st: &mut State, ctx: &Ctx, id: u64, stream: &TcpStream, body: &[u8]) -> Result<(), ()> {
    if st.hello.is_some() {
        return Err(());
    }
    let h = parse_hello(body).ok_or(())?;
    st.dir = ctx.camera_dir(&h.camera);
    ctx.register(&h.camera, id, stream);
    st.hello = Some(h);
    Ok(())
}

fn on_config(st: &mut State, ctx: &Ctx, body: &[u8]) -> Result<(), ()> {
    let hello = st.hello.as_ref().ok_or(())?;
    if body.len() < 2 {
        return Err(());
    }
    let a = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + a + 2 {
        return Err(());
    }
    let sps = &body[2..2 + a];
    let b = u16::from_be_bytes([body[2 + a], body[3 + a]]) as usize;
    if body.len() != 4 + a + b {
        return Err(());
    }
    let pps = &body[4 + a..];
    if a == 0 || b == 0 {
        return Err(());
    }
    let same = match &st.config {
        Some((s, p)) => s.as_slice() == sps && p.as_slice() == pps,
        None => false,
    };
    if !same {
        // A new configuration ends the segment and starts a new timeline.
        let init = mp4::init_segment(hello.width, hello.height, sps, pps);
        if let Some(seg) = st.seg.take() {
            seg.finish(&ctx.syncer);
        }
        st.prev_pts = None;
        st.init = init;
        st.config = Some((sps.to_vec(), pps.to_vec()));
    }
    Ok(())
}

fn on_frame(st: &mut State, ctx: &Ctx, body: &[u8]) -> Result<(), ()> {
    let epoch = st.hello.as_ref().ok_or(())?.epoch;
    if st.config.is_none() {
        return Err(());
    }
    if body.len() < 9 {
        return Err(());
    }
    let flags = body[0];
    if flags & !1u8 != 0 {
        return Err(());
    }
    let key = flags & 1 == 1;
    let mut p8 = [0u8; 8];
    p8.copy_from_slice(&body[1..9]);
    let pts = u64::from_be_bytes(p8);
    let data = &body[9..];
    if !mp4::nal_units_ok(data) || data.len() > u32::MAX as usize - 8 {
        return Err(());
    }

    let prev = st.prev_pts;
    let in_timeline = match prev {
        Some(p) => pts > p && pts - p <= MAX_STEP,
        None => false,
    };

    let mut end_segment = false;
    if !in_timeline {
        end_segment = true;
    } else if let Some(seg) = st.seg.as_mut() {
        // The previous frame now has a known next frame in its timeline.
        seg.extend_last(pts);
        let since = pts - seg.first_pts;
        if (key && since >= KEY_SPLIT) || since >= HARD_SPLIT {
            end_segment = true;
        }
    }
    if end_segment {
        if let Some(seg) = st.seg.take() {
            seg.finish(&ctx.syncer);
        }
    }

    // Until the next frame arrives, a frame lasts as long as the one before it.
    let dur: u32 = match prev {
        Some(p) if in_timeline => (pts - p) as u32,
        _ => LONE_DURATION,
    };
    st.prev_pts = Some(pts);

    if st.seg.is_none() && key {
        let start = epoch.saturating_add(pts / 90);
        st.seg = Segment::create(&st.dir, &ctx.video_dir, start, pts, &st.init, &ctx.syncer);
    }
    // A frame that cannot be written (disk full) is lost; the segment ends
    // just before it with everything already written (its last frame lasts
    // until the lost frame's PTS), and a new segment starts at the next
    // keyframe that can be written. Never append frames after a hole.
    let mut end_now = false;
    if let Some(seg) = st.seg.as_mut() {
        if seg.has_frames() || key {
            if !seg.write_frame(pts, dur, key, data) {
                end_now = true;
            }
        }
    }
    if end_now {
        if let Some(seg) = st.seg.take() {
            seg.finish(&ctx.syncer);
        }
    }
    Ok(())
}

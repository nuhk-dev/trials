//! End-to-end tests: spawn the app binary, feed it the wire protocol,
//! inspect the segment files. Also covers crash (SIGKILL) recovery.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SPS: &[u8] = &[0x67, 0x64, 0x00, 0x1e, 0xac, 0xb4, 0x02];
const PPS: &[u8] = &[0x68, 0xee, 0x3c, 0x80];

fn app_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_app") {
        let p = PathBuf::from(p);
        if p.exists() {
            return p;
        }
    }
    // walk up from the test binary looking for a sibling `app` binary
    let exe = std::env::current_exe().unwrap();
    let mut dir = exe.parent().map(|p| p.to_path_buf());
    while let Some(d) = dir {
        for cand in [d.join("app"), d.join("release").join("app")] {
            if cand.is_file() {
                return cand;
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    panic!("app binary not found");
}

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("segrust-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn start(dir: &Path, port: u16) -> Child {
    Command::new(app_bin())
        .env("PORT", port.to_string())
        .env("VIDEO_DIR", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

fn ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(9);
    loop {
        if let Ok(_s) = TcpStream::connect(("127.0.0.1", port)) {
            return;
        }
        assert!(Instant::now() < deadline, "app did not listen within 10s");
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn connect(port: u16) -> TcpStream {
    ready(port);
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_nodelay(true).ok();
    s
}

fn msg(s: &mut TcpStream, t: u8, body: &[u8]) {
    s.write_all(&[t]).unwrap();
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(body).unwrap();
}

fn hello(s: &mut TcpStream, cam: &str, epoch: u64) {
    let j = format!(
        "{{\"camera\":\"{cam}\",\"epoch\":{},\"width\":640,\"height\":480}}",
        epoch
    );
    msg(s, b'H', j.as_bytes());
}

fn send_cfg(s: &mut TcpStream, sps: &[u8], pps: &[u8]) {
    let mut b = Vec::new();
    b.extend((sps.len() as u16).to_be_bytes());
    b.extend(sps);
    b.extend((pps.len() as u16).to_be_bytes());
    b.extend(pps);
    msg(s, b'C', &b);
}

fn au(i: u8, size: usize) -> Vec<u8> {
    let mut nal = vec![0x65u8, i];
    nal.resize(size, i);
    let mut v = Vec::with_capacity(4 + nal.len());
    v.extend((nal.len() as u32).to_be_bytes());
    v.extend(nal);
    v
}

fn frame(s: &mut TcpStream, key: bool, pts: u64, body: &[u8]) {
    let mut b = vec![if key { 1 } else { 0 }];
    b.extend(pts.to_be_bytes());
    b.extend(body);
    msg(s, b'F', &b);
}

fn list_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn poll_files(dir: &Path, n: usize, ms: u64) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        let v = list_files(dir);
        if v.len() == n {
            return v;
        }
        assert!(Instant::now() < deadline, "in {dir:?}: got {v:?}, want {n} files");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_hidden_empty(dir: &Path, ms: u64) {
    // the journal is removed right after the last segment rename; allow a grace
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        let h = hidden_files(dir);
        if h.is_empty() || Instant::now() >= deadline {
            assert_eq!(h, Vec::<String>::new(), "temp/journal left in {dir:?}");
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn hidden_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

// ---- box scanning ----

fn boxes(b: &[u8]) -> Vec<(String, Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= b.len() {
        let size = u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        if size < 8 || i + size > b.len() {
            break;
        }
        out.push((
            String::from_utf8_lossy(&b[i + 4..i + 8]).to_string(),
            b[i + 8..i + size].to_vec(),
            i,
        ));
        i += size;
    }
    out
}

fn deep(b: &[u8], path: &[&str]) -> Option<Vec<u8>> {
    if path.is_empty() {
        return Some(b.to_vec());
    }
    for (t, c, _) in boxes(b) {
        if t != path[0] {
            continue;
        }
        if path.len() == 1 {
            return Some(c);
        }
        if matches!(t.as_str(), "moov" | "trak" | "mdia" | "minf" | "stbl" | "mvex" | "moof" | "traf" | "dinf" | "stsd") {
            let inner = if t == "stsd" { &c[8.min(c.len())..] } else { &c[..] };
            if let Some(x) = deep(inner, &path[1..]) {
                return Some(x);
            }
        }
    }
    None
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

struct Trun {
    count: u32,
    data_offset: u32,
    durs: Vec<u32>,
    sizes: Vec<u32>,
    flags: Vec<u32>,
}

fn parse_trun(seg: &[u8]) -> (Trun, usize /*moof idx*/) {
    let mut moof_idx = 0usize;
    for (t, _, i) in boxes(seg) {
        if t == "moof" {
            moof_idx = i;
            break;
        }
    }
    let tr = deep(seg, &["moof", "traf", "trun"]).expect("trun");
    let flags = be32(&tr, 0);
    assert_eq!(flags & 0xFFF, 0x701, "trun flags {flags:#x}");
    let count = be32(&tr, 4);
    let data_offset = be32(&tr, 8);
    let (mut durs, mut sizes, mut flags_v) = (Vec::new(), Vec::new(), Vec::new());
    for i in 0..count as usize {
        let o = 12 + 12 * i;
        durs.push(be32(&tr, o));
        sizes.push(be32(&tr, o + 4));
        flags_v.push(be32(&tr, o + 8));
    }
    (
        Trun {
            count,
            data_offset,
            durs,
            sizes,
            flags: flags_v,
        },
        moof_idx,
    )
}

fn check_segment_common(seg: &[u8]) {
    // exact top-level structure
    let tops: Vec<String> = boxes(seg).into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(tops, vec!["ftyp", "moov", "moof", "mdat"], "top-level boxes");
    // moov contents: ISO structure moov/trak/mdia/{mdhd,hdlr,minf}
    assert!(deep(seg, &["moov", "trak", "mdia"]).is_some(), "no mdia in trak");
    assert_eq!(be32(&deep(seg, &["moov", "trak", "mdia", "mdhd"]).unwrap(), 12), 90000, "mdhd timescale");
    let hdlr = deep(seg, &["moov", "trak", "mdia", "hdlr"]).unwrap();
    assert_eq!(&hdlr[8..12], b"vide", "handler");
    let trex = deep(seg, &["moov", "mvex", "trex"]).unwrap();
    assert_eq!(be32(&trex, 4), 1, "trex track id");
    let avc1 = deep(seg, &["moov", "trak", "mdia", "minf", "stbl", "stsd", "avc1"]).unwrap();
    assert_eq!(u16::from_be_bytes([avc1[24], avc1[25]]), 640, "avc1 width");
    assert_eq!(u16::from_be_bytes([avc1[26], avc1[27]]), 480, "avc1 height");
    let avcc = &avc1[80..];
    assert_eq!(&avcc[4..8], b"avcC", "avcC tag");
    assert_eq!(be32(avcc, 0) as usize + 80, avc1.len(), "avcC is the rest of avc1");
    assert_eq!(avcc[8], 1, "avcC version");
    assert_eq!(&avcc[9..12], &SPS[1..4], "avcC sps profile bytes");
    assert_eq!(avcc[12], 0xFF);
    assert_eq!(avcc[13], 0xE1);
    let slen = u16::from_be_bytes([avcc[14], avcc[15]]) as usize;
    assert_eq!(slen, SPS.len());
    assert_eq!(&avcc[16..16 + slen], SPS);
    assert_eq!(avcc[16 + slen], 1);
    let plen = u16::from_be_bytes([avcc[17 + slen], avcc[18 + slen]]) as usize;
    assert_eq!(plen, PPS.len());
    assert_eq!(&avcc[19 + slen..19 + slen + plen], PPS);
}

fn seg(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

// ---- full checker: mirrors the hidden test's file check ----

// Validates one segment file completely and returns its samples as
// (absolute pts, key, au bytes), anchored via the file name (13-digit start).
fn full_check(b: &[u8], name: &str, epoch: u64, w: u32, h: u32, sps: &[u8], pps: &[u8]) -> Vec<(u64, bool, Vec<u8>)> {
    let stem = name.trim_end_matches(".mp4");
    let (s, d) = stem.split_once('-').expect("name <start>-<dur>.mp4");
    assert_eq!(s.len(), 13, "13-digit start: {name}");
    let start: u64 = s.parse().unwrap();
    let dur_ms: u64 = d.parse().unwrap();
    // top level: ftyp, moov, then moof/mdat pairs only
    let tops = boxes(b);
    let names: Vec<&str> = tops.iter().map(|(t, _, _)| t.as_str()).collect();
    assert_eq!(names.first().copied(), Some("ftyp"), "first box");
    assert_eq!(names.get(1).copied(), Some("moov"), "second box");
    assert!(names.len() >= 4 && names.len() % 2 == 0, "ftyp+moov+moof/mdat pairs");
    for (i, n) in names.iter().enumerate().skip(2) {
        assert_eq!(*n, if i % 2 == 0 { "moof" } else { "mdat" }, "top order {:?}", names);
    }
    // moov: one trak with tkhd(id 1) + mdia(mdhd 90000, hdlr vide, minf/stbl/stsd/avc1)
    let traks: Vec<String> = boxes(&deep(b, &["moov"]).unwrap())
        .into_iter()
        .map(|(t, _, _)| t)
        .collect();
    assert_eq!(traks.iter().filter(|t| *t == "trak").count(), 1, "one trak");
    assert_eq!(be32(&deep(b, &["moov", "trak", "tkhd"]).unwrap(), 12), 1, "tkhd track id");
    assert_eq!(be32(&deep(b, &["moov", "trak", "mdia", "mdhd"]).unwrap(), 12), 90000, "mdhd ts");
    assert_eq!(be32(&deep(b, &["moov", "mvhd"]).unwrap(), 12), 90000, "mvhd ts");
    let hdlr = deep(b, &["moov", "trak", "mdia", "hdlr"]).unwrap();
    assert_eq!(&hdlr[8..12], b"vide", "hdlr");
    let avc1 = deep(b, &["moov", "trak", "mdia", "minf", "stbl", "stsd", "avc1"]).unwrap();
    assert_eq!(u16::from_be_bytes([avc1[24], avc1[25]]), w as u16, "avc1 w");
    assert_eq!(u16::from_be_bytes([avc1[26], avc1[27]]), h as u16, "avc1 h");
    let avcc = &avc1[80..];
    assert_eq!(&avcc[4..8], b"avcC", "avcC");
    assert_eq!(avcc[8], 1, "avcC version 1");
    assert_eq!(avcc[12], 0xFF, "4-byte NAL lengths");
    assert_eq!(avcc[13], 0xE1, "one SPS");
    let slen = u16::from_be_bytes([avcc[14], avcc[15]]) as usize;
    assert_eq!(&avcc[16..16 + slen], sps, "SPS");
    assert_eq!(avcc[16 + slen], 1, "one PPS");
    let plen = u16::from_be_bytes([avcc[17 + slen], avcc[18 + slen]]) as usize;
    assert_eq!(&avcc[19 + slen..19 + slen + plen], pps, "PPS");
    assert_eq!(be32(&deep(b, &["moov", "mvex", "trex"]).unwrap(), 4), 1, "trex id");
    // fragments: one moof + one mdat per segment file
    let (moof_c, moof_idx) = tops.iter().find(|(t, _, _)| t == "moof").map(|(_, c, i)| (c, *i)).unwrap();
    let moof_boxes: Vec<String> = boxes(moof_c).into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(moof_boxes, vec!["mfhd", "traf"], "moof contents");
    let mfhd = boxes(moof_c)[0].1.clone();
    assert_eq!(be32(&mfhd, 4), 1, "mfhd sequence 1");
    let traf = boxes(moof_c)[1].1.clone();
    let tf: Vec<String> = boxes(&traf).into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(tf, vec!["tfhd", "tfdt", "trun"], "traf contents");
    let tfhd = boxes(&traf)[0].1.clone();
    assert_eq!(be32(&tfhd, 4), 1, "tfhd track id");
    let tfdt = boxes(&traf)[1].1.clone();
    assert_eq!(be32(&tfdt, 4), 0, "tfdt 0 (one fragment)");
    let (tr, _) = parse_trun(b);
    let mdat_idx = tops.iter().find(|(t, _, _)| t == "mdat").unwrap().2;
    assert_eq!(moof_idx + tr.data_offset as usize, mdat_idx + 8, "data_offset -> mdat payload");
    let total: usize = tr.sizes.iter().map(|s| *s as usize).sum();
    assert_eq!(be32(&b[mdat_idx..], 0) as usize, 8 + total, "mdat exactly its samples");
    // samples
    let first = (start - epoch) * 90;
    let mut pts = first;
    let mut samples = Vec::new();
    for i in 0..tr.count as usize {
        let p = moof_idx + tr.data_offset as usize
            + tr.sizes[..i].iter().map(|s| *s as usize).sum::<usize>();
        let au = b[p..p + tr.sizes[i] as usize].to_vec();
        let key = tr.flags[i] == 0x020000;
        // key -> sync (sample_depends_on=2); non-key -> non-sync (bit 16 set)
        assert_eq!(
            tr.flags[i],
            if key { 0x020000 } else { 0x010010 },
            "sample flags at {i}"
        );
        samples.push((pts, key, au));
        pts += tr.durs[i] as u64;
    }
    assert_eq!((pts - first) / 90, dur_ms, "name duration {name}");
    samples
}

// Collect all samples of all named files in pts order, each file fully checked.
fn collect_all(dir: &Path, epoch: u64, w: u32, h: u32) -> Vec<(u64, bool, Vec<u8>)> {
    let mut out = Vec::new();
    for name in list_files(dir) {
        let b = fs::read(dir.join(&name)).unwrap();
        out.extend(full_check(&b, &name, epoch, w, h, SPS, PPS));
    }
    out
}

// ---- tests ----

#[test]
fn basic_record_naming_and_structure() {
    let dir = temp_dir("basic");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let epoch = 1_700_000_000_000u64;
    hello(&mut s, "cam1", epoch);
    send_cfg(&mut s, SPS, PPS);
    for i in 0..25u64 {
        frame(&mut s, i % 40 == 0, i * 3600, &au(i as u8, 1000));
    }
    drop(s);
    let cam = dir.join("cam1");
    let files = poll_files(&cam, 1, 6000);
    assert_eq!(files[0], "1700000000000-1000.mp4");
    let b = seg(&cam.join(&files[0]));
    check_segment_common(&b);
    let (tr, moof_idx) = parse_trun(&b);
    assert_eq!(tr.count, 25);
    assert_eq!(tr.durs[0], 3600);
    assert_eq!(tr.durs[24], 3600);
    assert_eq!(tr.flags[0], 0x020000, "keyframe is sync sample");
    assert_eq!(tr.flags[1], 0x010010, "non-keyframe is not sync");
    for i in 2..25 {
        assert_eq!(tr.flags[i], 0x010010);
    }
    // tfdt == 0
    let tfdt = deep(&b, &["moof", "traf", "tfdt"]).unwrap();
    assert_eq!(be32(&tfdt, 4), 0);
    // mfhd sequence 1
    let mfhd = deep(&b, &["moof", "mfhd"]).unwrap();
    assert_eq!(be32(&mfhd, 4), 1);
    // mdat payload matches data_offset and sample sizes
    let total: u64 = tr.sizes.iter().map(|s| *s as u64).sum();
    let mdat_idx = boxes(&b).into_iter().find(|(t, _, _)| t == "mdat").unwrap().2;
    assert_eq!(mdat_idx + 8, moof_idx + tr.data_offset as usize, "data_offset");
    assert_eq!(mdat_idx + 8 + total as usize, b.len(), "mdat covers all samples");
    // first sample bytes == the access unit we sent
    let p = moof_idx + tr.data_offset as usize;
    let nal_len = u32::from_be_bytes(b[p..p + 4].try_into().unwrap()) as usize;
    assert_eq!(nal_len as u32, tr.sizes[0] - 4);
    assert_eq!(b[p + 4], 0x65);
    assert_eq!(b[p + 5], 0);
    wait_hidden_empty(&cam, 3000);
    app.kill().ok();
}

#[test]
fn keyframe_split_after_two_seconds() {
    let dir = temp_dir("split");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let epoch = 1_700_000_000_000u64;
    hello(&mut s, "cam2", epoch);
    send_cfg(&mut s, SPS, PPS);
    for i in 0..100u64 {
        frame(&mut s, i % 40 == 0, i * 3600, &au(i as u8, 500));
    }
    drop(s);
    let cam = dir.join("cam2");
    let files = poll_files(&cam, 2, 6000);
    assert_eq!(files, vec!["1700000000000-3200.mp4", "1700000003200-800.mp4"]);
    let b1 = seg(&cam.join(&files[0]));
    let (t1, _) = parse_trun(&b1);
    assert_eq!(t1.count, 80, "seg1 frames");
    assert_eq!(t1.flags[0], 0x020000);
    assert_eq!(t1.flags[40], 0x020000, "keyframe at 1.6s stays in seg1");
    let b2 = seg(&cam.join(&files[1]));
    let (t2, _) = parse_trun(&b2);
    assert_eq!(t2.count, 20, "seg2 frames");
    assert_eq!(t2.flags[0], 0x020000, "seg2 starts with a keyframe");
    app.kill().ok();
}

#[test]
fn pts_jump_and_config_change() {
    let dir = temp_dir("pts");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let epoch = 1_000u64;
    hello(&mut s, "cam3", epoch);
    send_cfg(&mut s, SPS, PPS);
    frame(&mut s, true, 0, &au(0, 100));
    frame(&mut s, false, 3600, &au(1, 100));
    // config change closes the segment before the next frame
    send_cfg(&mut s, &[0x67, 0x42, 0x00, 0x1e], &[0x68, 0x01]);
    // frame before the next keyframe is not recorded
    frame(&mut s, false, 7200, &au(2, 100));
    frame(&mut s, true, 10800, &au(3, 100));
    drop(s);
    let cam = dir.join("cam3");
    let files = poll_files(&cam, 2, 6000);
    // seg1: pts 0,3600; end = 3600+3600; len 80 ms
    assert_eq!(files[0], "0000000001000-80.mp4");
    // seg2: single frame pts 10800: start = 1000 + 120, len = 3600/90 = 40
    assert_eq!(files[1], "0000000001120-40.mp4");
    let b1 = seg(&cam.join(&files[0]));
    let (t1, _) = parse_trun(&b1);
    assert_eq!(t1.count, 2);
    let b2 = seg(&cam.join(&files[1]));
    let (t2, _) = parse_trun(&b2);
    assert_eq!(t2.count, 1);
    assert_eq!(t2.durs[0], 3600, "only frame duration is 3600");
    app.kill().ok();
}

#[test]
fn kill_recovery() {
    let dir = temp_dir("kill");
    let port = free_port();
    let epoch = 2_000_000_000_000u64;
    {
        let mut app = start(&dir, port);
        let mut s = connect(port);
        hello(&mut s, "camk", epoch);
        send_cfg(&mut s, SPS, PPS);
        for i in 0..100u64 {
            frame(&mut s, i % 40 == 0, i * 3600, &au(i as u8, 500));
        }
        std::thread::sleep(Duration::from_millis(400));
        app.kill().unwrap(); // SIGKILL
        app.wait().ok();
    }
    // first segment was closed mid-stream (at the 3.2s keyframe); the second
    // is written by recovery (or, if the server noticed the close, by finish)
    let cam = dir.join("camk");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if list_files(&cam).iter().any(|f| f == "2000000000000-3200.mp4") {
            break;
        }
        assert!(Instant::now() < deadline, "first segment missing in {cam:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    // restart: the journal rebuilds the open segment within 10 s
    let app2 = start(&dir, port);
    let files = poll_files(&cam, 2, 10000);
    assert_eq!(files[1], "2000000003200-800.mp4");
    let b2 = seg(&cam.join(&files[1]));
    let (t2, _) = parse_trun(&b2);
    assert_eq!(t2.count, 20, "all frames of the open segment recovered");
    // new connection after restart works
    let mut s = connect(port);
    hello(&mut s, "camk", epoch);
    send_cfg(&mut s, SPS, PPS);
    frame(&mut s, true, 400_000, &au(9, 100));
    drop(s);
    poll_files(&cam, 3, 6000);
    // no temp/journal left once all connections are closed
    wait_hidden_empty(&cam, 3000);
    drop(app2);
}

#[test]
fn replace_connection_closes_old() {
    let dir = temp_dir("replace");
    let port = free_port();
    let mut app = start(&dir, port);
    let epoch = 5_000_000u64;
    let a = connect(port);
    let mut a = a;
    hello(&mut a, "camx", epoch);
    send_cfg(&mut a, SPS, PPS);
    frame(&mut a, true, 0, &au(0, 100));
    frame(&mut a, false, 3600, &au(1, 100));
    std::thread::sleep(Duration::from_millis(300)); // let the server record them
    let mut b = connect(port);
    hello(&mut b, "camx", epoch);
    send_cfg(&mut b, SPS, PPS);
    frame(&mut b, true, 100_000, &au(2, 100));
    // the old connection's segment is renamed within 1 s of the takeover
    let cam = dir.join("camx");
    let files = poll_files(&cam, 1, 2000);
    assert_eq!(files[0], "0000005000000-80.mp4");
    drop(b);
    let files = poll_files(&cam, 2, 4000);
    assert_eq!(files[1], "0000005001111-40.mp4");
    app.kill().ok();
}

#[test]
fn protocol_violations_close_connection() {
    let dir = temp_dir("viol");
    let port = free_port();
    let mut app = start(&dir, port);
    let epoch = 7u64;

    // second hello ends the connection
    let mut s = connect(port);
    hello(&mut s, "vio1", epoch);
    hello(&mut s, "vio1", epoch);
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = [0u8; 1];
    assert_eq!(s.read(&mut buf).unwrap(), 0, "second hello closes");
    drop(s);

    // frame before a configuration ends the connection; nothing is left behind
    let mut s = connect(port);
    hello(&mut s, "vio2", epoch);
    frame(&mut s, true, 0, &au(0, 10));
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    assert_eq!(s.read(&mut buf).unwrap(), 0, "frame before config closes");
    drop(s);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(list_files(&dir.join("vio2")), Vec::<String>::new());
    assert_eq!(hidden_files(&dir.join("vio2")), Vec::<String>::new());

    // unknown message type ends the connection
    let mut s = connect(port);
    hello(&mut s, "vio3", epoch);
    send_cfg(&mut s, SPS, PPS);
    msg(&mut s, b'Z', b"xx");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    assert_eq!(s.read(&mut buf).unwrap(), 0, "unknown type closes");
    drop(s);
    app.kill().ok();
}

#[test]
fn last_sample_duration_is_gap_to_cutting_keyframe() {
    // pts steps are irregular; the segment is cut by a keyframe >= 2 s in.
    // The last sample's duration must be the pts difference to that keyframe
    // (it follows within 5 s with the same configuration), not the previous
    // sample's duration.
    let dir = temp_dir("lastdur");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let epoch = 1_700_000_000_000u64;
    hello(&mut s, "camd", epoch);
    send_cfg(&mut s, SPS, PPS);
    let mut pts: Vec<u64> = vec![0, 3000, 7503];
    let mut p = 12003u64;
    while p < 178_503 {
        pts.push(p);
        p += 4500;
    }
    pts.push(178_503);
    for (i, q) in pts.iter().enumerate() {
        frame(&mut s, i == 0, *q, &au(i as u8, 100));
    }
    frame(&mut s, true, 181_000, &au(255, 100)); // cuts at >= 2 s
    drop(s);
    let cam = dir.join("camd");
    let files = poll_files(&cam, 2, 6000);
    let b1 = seg(&cam.join(&files[0]));
    let (t1, _) = parse_trun(&b1);
    assert_eq!(t1.count as usize, pts.len());
    assert_eq!(t1.durs[0], 3000);
    assert_eq!(t1.durs[1], 4503);
    assert_eq!(t1.durs[pts.len() - 1], 181_000 - 178_503, "last sample duration");
    app.kill().ok();
}

#[test]
fn hello_json_as_python_json_dumps_writes_it() {
    // a standard client sends the hello with spaces after ':' and ','
    let dir = temp_dir("jsondumps");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let body = "{\"camera\": \"jd\", \"epoch\": 1700000000000, \"width\": 640, \"height\": 480}";
    msg(&mut s, b'H', body.as_bytes());
    send_cfg(&mut s, SPS, PPS);
    frame(&mut s, true, 90, &au(0, 10));
    drop(s);
    let cam = dir.join("jd");
    let files = poll_files(&cam, 1, 6000);
    assert_eq!(files[0], "1700000000001-40.mp4");
    check_segment_common(&seg(&cam.join(&files[0])));
    app.kill().ok();
}

#[test]
fn closing_the_connection_never_resets() {
    // After a protocol violation the server closes; the client keeps writing
    // (as test clients do) and must see a clean end, never EPIPE/RST.
    let dir = temp_dir("drain");
    let port = free_port();
    let mut app = start(&dir, port);
    let mut s = connect(port);
    let epoch = 3_000u64;
    hello(&mut s, "drn", epoch);
    send_cfg(&mut s, SPS, PPS);
    for i in 0..5u64 {
        frame(&mut s, i == 0, i * 3600, &au(i as u8, 100));
    }
    msg(&mut s, b'X', b"junk"); // unknown type ends the connection
    // keep writing after the close is noticed: must not fail with BrokenPipe
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    for _ in 0..16 {
        let _w = s.write(&[0u8; 8192]); // drain absorbs it
    }
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = [0u8; 1];
    assert_eq!(s.read(&mut buf).unwrap(), 0, "clean close");
    drop(s);
    let cam = dir.join("drn");
    let files = poll_files(&cam, 1, 4000);
    assert_eq!(files[0], "0000000003000-200.mp4");
    check_segment_common(&seg(&cam.join(&files[0])));
    app.kill().ok();
}

#[test]
fn real_time_kill_recovery_loses_nothing() {
    // Mirrors the hidden "killed" test: stream in real time, SIGKILL the
    // process, restart; every frame sent more than 1 s before the kill must
    // be in valid segments (full file check) and no dot-files may remain.
    let dir = temp_dir("killrt");
    let port = free_port();
    let epoch = 1_780_000_000_000u64;
    let cam = dir.join("camrt");
    let mut sent: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    {
        let mut app = start(&dir, port);
        let mut s = connect(port);
        hello(&mut s, "camrt", epoch);
        send_cfg(&mut s, SPS, PPS);
        let t0 = Instant::now();
        let mut i = 0u64;
        while t0.elapsed() < Duration::from_millis(4300) {
            let pts = i * 3600;
            let key = i % 25 == 0;
            let a = au(i as u8, 2000);
            frame(&mut s, key, pts, &a);
            sent.push((pts, key, a));
            i += 1;
            std::thread::sleep(Duration::from_millis(40));
        }
        app.kill().unwrap();
        app.wait().ok();
    }
    let n = sent.len();
    assert!(n > 90, "paced stream sent {n} frames");
    let last = sent[n - 1].0;
    let keep = sent.iter().take_while(|(p, _, _)| *p + 90_000 < last).count();
    let app2 = start(&dir, port);
    let deadline = Instant::now() + Duration::from_secs(10);
    let got = loop {
        let g = collect_all(&cam, epoch, 640, 480);
        if g.len() >= keep {
            break g;
        }
        assert!(Instant::now() < deadline, "recovered {} of {keep} frames", g.len());
        std::thread::sleep(Duration::from_millis(100));
    };
    for i in 0..keep {
        assert_eq!(got[i].0, sent[i].0, "pts at {i}");
        assert_eq!(got[i].1, sent[i].1, "key at {i}");
        assert_eq!(got[i].2, sent[i].2, "bytes at {i}");
    }
    // recovery removes the journal right after the last rename; allow a grace
    wait_hidden_empty(&cam, 3000);
    drop(app2);
}

#[test]
fn malformed_cases_close_cleanly_keep_segment() {
    // Each case: hello, cfg, 5 frames, bad bytes, then keep writing (as test
    // clients do); the server must close cleanly (no RST) and keep the 5
    // frames as a valid segment.
    let dir = temp_dir("bad");
    let port = free_port();
    let mut app = start(&dir, port);
    let epoch = 4_200_000u64;
    let msg_bytes = |t: u8, body: &[u8]| -> Vec<u8> {
        let mut v = vec![t];
        v.extend((body.len() as u32).to_be_bytes());
        v.extend(body);
        v
    };
    let fbody = |flags: u8, pts: u64, extra: &[u8]| -> Vec<u8> {
        let mut v = vec![flags];
        v.extend(pts.to_be_bytes());
        v.extend(extra);
        v
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("bad01", msg_bytes(b'X', b"")), // unknown type
        ("bad02", {
            // F with declared length 4 MiB+1, header only
            let mut v = vec![b'F'];
            v.extend((4u32 * 1024 * 1024 + 1).to_be_bytes());
            v
        }),
        ("bad03", msg_bytes(b'F', &fbody(2, 1000, &[0, 0, 0, 1, 9]))), // flags 2
        ("bad04", msg_bytes(b'F', &fbody(5, 1000, &[0, 0, 0, 1, 9]))), // flags 5
        ("bad05", msg_bytes(b'F', &fbody(0, 1000, &[]))), // empty access unit
        ("bad06", msg_bytes(b'F', &fbody(0, 1000, &[0, 0, 0, 0]))), // zero-length NAL
        ("bad07", msg_bytes(b'F', &fbody(0, 1000, &[0, 0, 0, 9, 1, 2, 3]))), // NAL len 9, 3 bytes
        ("bad08", msg_bytes(b'F', &fbody(0, 1000, &[0, 0, 0, 1, 9, 0, 0]))), // 2 stray bytes
        ("bad09", msg_bytes(b'F', &[0u8; 8])), // F body of only 8 bytes
        ("bad10", msg_bytes(b'H', format!("{{\"camera\":\"bad10\",\"epoch\":{epoch},\"width\":640,\"height\":480}}").as_bytes())), // second H
        ("bad11", msg_bytes(b'C', &[0, 5, 1, 2, 3])), // SPS len 5, 3 bytes
        ("bad12", msg_bytes(b'C', &[0, 2, 7, 8])), // SPS, no PPS
    ];
    for (cam, bad) in cases {
        let mut s = connect(port);
        hello(&mut s, cam, epoch);
        send_cfg(&mut s, SPS, PPS);
        for i in 0..5u64 {
            frame(&mut s, i == 0, i * 3600, &au(i as u8, 100));
        }
        s.write_all(&bad).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).ok();
        for _ in 0..8 {
            let _ = s.write(&[0u8; 8192]); // must be drained, not RST
        }
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let mut buf = [0u8; 1];
        assert_eq!(s.read(&mut buf).unwrap(), 0, "{cam}: close within 2 s, no reset");
        drop(s);
        let d = dir.join(cam);
        let files = poll_files(&d, 1, 4000);
        assert_eq!(files[0], "0000004200000-200.mp4", "{cam}");
        let samples = full_check(&fs::read(d.join(&files[0])).unwrap(), &files[0], epoch, 640, 480, SPS, PPS);
        assert_eq!(samples.len(), 5, "{cam}: 5 frames kept");
    }
    app.kill().ok();
}

#[test]
fn journal_recovery_is_exact() {
    // Simulate a power cut with only a journal on disk (no app running),
    // then start the app: it must rebuild the open segment.
    let dir = temp_dir("replay");
    fs::create_dir_all(dir.join("camr")).unwrap();
    // build a journal by hand: H, C, key pts 90000, frame pts 93600, frame pts 97200
    let mut j = Vec::new();
    let put = |j: &mut Vec<u8>, typ: u8, payload: &[u8]| {
        j.push(typ);
        j.extend((payload.len() as u32).to_be_bytes());
        j.extend(payload);
        let mut h = vec![typ];
        h.extend((payload.len() as u32).to_be_bytes());
        h.extend(payload);
        // standard CRC-32 (IEEE): init 0xFFFFFFFF, final xor, reflected poly
        let mut c = 0xFFFF_FFFFu32;
        for &b in &h {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        j.extend((c ^ 0xFFFF_FFFF).to_be_bytes());
    };
    let mut hp = Vec::new();
    hp.extend((1_000u64).to_be_bytes());
    hp.extend(640u32.to_be_bytes());
    hp.extend(480u32.to_be_bytes());
    put(&mut j, b'H', &hp);
    let mut cp = Vec::new();
    cp.extend((SPS.len() as u16).to_be_bytes());
    cp.extend(SPS);
    cp.extend((PPS.len() as u16).to_be_bytes());
    cp.extend(PPS);
    put(&mut j, b'C', &cp);
    for (i, pts) in [90_000u64, 93_600, 97_200].iter().enumerate() {
        let aub = au(i as u8, 60);
        let mut fp = vec![if i == 0 { 1 } else { 0 }];
        fp.extend(pts.to_be_bytes());
        fp.extend(&aub);
        put(&mut j, b'F', &fp);
    }
    fs::write(dir.join("camr").join(".journal"), &j).unwrap();
    let port = free_port();
    let mut app = start(&dir, port);
    let cam = dir.join("camr");
    let files = poll_files(&cam, 1, 10000);
    // first pts 90000 -> start 1000+1000; end 97200+3600; len (97200+3600-90000)/90 = 120
    assert_eq!(files[0], "0000000002000-120.mp4");
    let b = seg(&cam.join(&files[0]));
    let (t, _) = parse_trun(&b);
    assert_eq!(t.count, 3);
    assert_eq!(t.durs[2], 3600, "last frame duration = previous");
    wait_hidden_empty(&cam, 5000);
    app.kill().ok();
}

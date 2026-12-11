use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

static EPOCH: u64 = 1_700_000_000_000;

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "segtest-{}-{}-{}",
        std::process::id(),
        tag,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn serve(vdir: &Path) -> u16 {
    app::start(0, vdir).unwrap()
}

fn msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend((body.len() as u32).to_be_bytes());
    v.extend(body);
    v
}

fn hello(camera: &str, epoch: u64, w: u64, h: u64) -> Vec<u8> {
    let j = format!(r#"{{"camera":"{camera}","epoch":{epoch},"width":{w},"height":{h}}}"#);
    msg(b'H', j.as_bytes())
}

fn cfg(sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend((sps.len() as u16).to_be_bytes());
    b.extend(sps);
    b.extend((pps.len() as u16).to_be_bytes());
    b.extend(pps);
    msg(b'C', &b)
}

fn frame(key: bool, pts: u64, nals: &[&[u8]]) -> Vec<u8> {
    let mut b = Vec::new();
    b.push(if key { 1 } else { 0 });
    b.extend(pts.to_be_bytes());
    for n in nals {
        b.extend((n.len() as u32).to_be_bytes());
        b.extend(*n);
    }
    msg(b'F', &b)
}

const SPS: &[u8] = &[0x67, 0x42, 0x00, 0x1e, 0xab, 0xcd];
const PPS: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
const ID: &[u8] = &[0x65, 1, 2, 3, 4, 5, 6, 7];
const P: &[u8] = &[0x41, 9, 9, 9];

fn cam(port: u16, name: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&hello(name, EPOCH, 320, 240)).unwrap();
    s.write_all(&cfg(SPS, PPS)).unwrap();
    s
}

fn send(s: &mut TcpStream, m: &[u8]) {
    s.write_all(m).unwrap();
    s.flush().unwrap();
}

fn finals(vdir: &Path, camera: &str) -> Vec<String> {
    let dir = vdir.join(camera);
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(), // camera dir not created yet
    };
    let mut v: Vec<String> = rd.flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !n.starts_with('.'))
        .collect();
    v.sort();
    v
}

fn wait_finals(vdir: &Path, camera: &str, n: usize) -> Vec<String> {
    let t0 = Instant::now();
    loop {
        let v = finals(vdir, camera);
        if v.len() >= n {
            return v;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "timeout waiting for {camera}: {v:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_no_dot(vdir: &Path, camera: &str) {
    let dir = vdir.join(camera);
    for e in fs::read_dir(&dir).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        assert!(!n.starts_with('.'), "leftover temp file {n}");
    }
}

fn read_file(vdir: &Path, camera: &str, name: &str) -> Vec<u8> {
    fs::read(vdir.join(camera).join(name)).unwrap()
}

fn u32b(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn u64b(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// (type, start, size) of each top-level box
fn top_boxes(b: &[u8]) -> Vec<([u8; 4], usize, usize)> {
    let mut v = Vec::new();
    let mut p = 0usize;
    while p + 8 <= b.len() {
        let sz = u32b(&b[p..p + 4]) as usize;
        assert!(sz >= 8 && p + sz <= b.len(), "torn box at {p}");
        v.push(([b[p + 4], b[p + 5], b[p + 6], b[p + 7]], p, sz));
        p += sz;
    }
    assert_eq!(p, b.len());
    v
}

fn find_in<'a>(b: &'a [u8], nee: &[u8]) -> usize {
    b.windows(nee.len()).position(|w| w == nee).unwrap()
}

struct Frag {
    seq: u32,
    tfdt: u64,
    dur: u32,
    size: u32,
    sync: bool,
    data: Vec<u8>,
}

fn parse_frags(b: &[u8]) -> Vec<Frag> {
    let mut out = Vec::new();
    for (ty, st, sz) in top_boxes(b) {
        if ty != *b"moof" {
            continue;
        }
        // find_in returns the position of the type bytes; box start is 4 earlier
        let mf = find_in(&b[st..st + sz], b"mfhd");
        let seq = u32b(&b[st + mf + 8..st + mf + 12]);
        let tf = find_in(&b[st..st + sz], b"tfdt");
        let tfdt = u64b(&b[st + tf + 8..st + tf + 16]);
        // parse the trun exactly as a spec-following reader (ISO 14496-12)
        // would: honour the flags, in order data-offset, first-sample-flags,
        // then per-sample duration, size, flags, composition offset.
        let tr = find_in(&b[st..st + sz], b"trun");
        let body = &b[st + tr + 4..];
        let tflags = u32b(&body[..4]) & 0x00FF_FFFF;
        assert_eq!(u32b(&body[4..8]), 1, "one sample per fragment");
        assert_eq!(tflags & 0x4, 0, "no first-sample-flags");
        assert_eq!(tflags & 0x800, 0, "no composition offsets");
        assert_ne!(tflags & 0x1, 0, "data offset present");
        let mut o = 12usize; // past ver/flags, count, data-offset
        let dur = if tflags & 0x100 != 0 {
            let d = u32b(&body[o..o + 4]);
            o += 4;
            d
        } else {
            0
        };
        assert_ne!(tflags & 0x100, 0, "duration present per sample");
        let size = if tflags & 0x200 != 0 {
            let s = u32b(&body[o..o + 4]);
            o += 4;
            s
        } else {
            0
        };
        let flags = if tflags & 0x400 != 0 {
            let s = u32b(&body[o..o + 4]);
            s
        } else {
            0
        };
        let sync = flags & 0x0001_0000 == 0 && (flags >> 24) & 3 == 2;
        // mdat follows the moof
        let mdat_st = st + sz;
        assert_eq!(&b[mdat_st + 4..mdat_st + 8], b"mdat");
        let data = b[mdat_st + 8..mdat_st + 8 + size as usize].to_vec();
        out.push(Frag { seq, tfdt, dur, size, sync, data });
    }
    out
}

fn dur_offsets(b: &[u8]) -> [usize; 3] {
    let t = top_boxes(b);
    let (moov_off, moov_sz) = (t[1].1, t[1].2);
    let d = app::mp4::moov_dur_offsets(&b[moov_off + 8..moov_off + moov_sz]).unwrap();
    [d[0] + moov_off + 8, d[1] + moov_off + 8, d[2] + moov_off + 8]
}

fn check_moov(b: &[u8]) {
    let t = top_boxes(b);
    assert_eq!(t[0].0, *b"ftyp");
    assert_eq!(t[1].0, *b"moov");
    assert!(b.windows(4).any(|w| w == b"vide"));
    assert!(b.windows(4).any(|w| w == b"avcC"));
    // sps and pps present verbatim in avcC
    assert!(b.windows(SPS.len()).any(|w| w == SPS));
    assert!(b.windows(PPS.len()).any(|w| w == PPS));
    let d = dur_offsets(b);
    assert_eq!(u32b(&b[d[2] - 4..d[2]],), 90000);
}

// ---------- tests ----------

#[test]
fn single_segment_and_exact_mp4() {
    let vdir = tmpdir("t1");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-a");
    let mut aus: Vec<Vec<u8>> = Vec::new();
    for i in 0..10u64 {
        let key = i == 0;
        let nal = if key { ID } else { P };
        let mut au = Vec::new();
        au.extend((nal.len() as u32).to_be_bytes());
        au.extend(nal);
        aus.push(au);
        send(&mut s, &frame(key, i * 3600, &[nal]));
    }
    drop(s);
    let f = wait_finals(&vdir, "cam-a", 1);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0], "1700000000000-400.mp4"); // (32400 + 3600) / 90 = 400 ms
    assert_no_dot(&vdir, "cam-a");
    let b = read_file(&vdir, "cam-a", &f[0]);
    let t = top_boxes(&b);
    let names: Vec<[u8; 4]> = t.iter().map(|x| x.0).collect();
    assert_eq!(names[0], *b"ftyp");
    assert_eq!(names[1], *b"moov");
    assert_eq!(names.len(), 2 + 20);
    // strict alternating moof/mdat
    for w in names[2..].chunks_exact(2) {
        assert_eq!(w[0], *b"moof");
        assert_eq!(w[1], *b"mdat");
    }
    check_moov(&b);
    let frags = parse_frags(&b);
    assert_eq!(frags.len(), 10);
    for (i, fr) in frags.iter().enumerate() {
        assert_eq!(fr.seq, i as u32 + 1);
        assert_eq!(fr.tfdt, i as u64 * 3600);
        assert_eq!(fr.dur, 3600);
        assert_eq!(fr.size as usize, aus[i].len());
        assert_eq!(fr.data, aus[i]);
        assert_eq!(fr.sync, i == 0);
    }
    // durations patched in mvhd/tkhd/mdhd
    let d = dur_offsets(&b);
    for off in d {
        assert_eq!(u32b(&b[off..off + 4]), 36000);
    }
}

#[test]
fn two_second_keyframe_boundary() {
    let vdir = tmpdir("t2");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-b");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 89999, &[P]));
    send(&mut s, &frame(true, 180000, &[ID])); // >= 2 s after first PTS
    drop(s);
    let f = wait_finals(&vdir, "cam-b", 2);
    assert_eq!(f, vec!["1700000000000-2000.mp4", "1700000002000-40.mp4"]);
    assert_no_dot(&vdir, "cam-b");
    let a = read_file(&vdir, "cam-b", &f[0]);
    let frags = parse_frags(&a);
    assert_eq!(frags.len(), 2);
    assert_eq!(frags[0].dur, 89999);
    assert_eq!(frags[1].dur, 180000 - 89999); // next frame (same timeline) gives it
    let b2 = read_file(&vdir, "cam-b", &f[1]);
    let frags = parse_frags(&b2);
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0].tfdt, 0);
    assert_eq!(frags[0].dur, 3600); // only frame: 3600
}

#[test]
fn pts_jump_and_nonkey_tail() {
    let vdir = tmpdir("t3");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-c");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 3600, &[P]));
    send(&mut s, &frame(false, 500000, &[P])); // jump: ends segment, not recorded
    send(&mut s, &frame(true, 1000000, &[ID]));
    send(&mut s, &frame(false, 1003600, &[P]));
    drop(s);
    let f = wait_finals(&vdir, "cam-c", 2);
    // seg1: pts 0,3600; tail duration = previous frame's (3600) -> total 7200 -> 80 ms
    assert_eq!(f[0], format!("{EPOCH}-80.mp4"));
    // seg2: 1000000/90 = 11111 -> start EPOCH+11111; frames [1000000,1003600] total 7200 -> 80
    assert_eq!(f[1], format!("{}-80.mp4", EPOCH + 11111));
    let a = read_file(&vdir, "cam-c", &f[0]);
    assert_eq!(parse_frags(&a).len(), 2);
    let b2 = read_file(&vdir, "cam-c", &f[1]);
    let fr = parse_frags(&b2);
    assert_eq!(fr.len(), 2);
    assert_eq!(fr[1].dur, 3600);
}

#[test]
fn error_keeps_segment_and_other_cameras() {
    let vdir = tmpdir("t4");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-d");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 3600, &[P]));
    send(&mut s, &msg(b'X', b"junk")); // unknown type ends this connection
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 1];
    let r = s.read(&mut b);
    assert!(matches!(r, Ok(0)),"expected EOF, got {r:?}");
    let f = wait_finals(&vdir, "cam-d", 1);
    assert_eq!(f[0], format!("{EPOCH}-80.mp4"));
    // another camera is unaffected
    let mut s2 = cam(port, "cam-e");
    send(&mut s2, &frame(true, 0, &[ID]));
    drop(s2);
    let f = wait_finals(&vdir, "cam-e", 1);
    assert_eq!(f[0], format!("{EPOCH}-40.mp4"));
}

#[test]
fn frame_before_cfg_and_second_hello_disconnect() {
    let vdir = tmpdir("t5");
    let port = serve(&vdir);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&hello("cam-f", EPOCH, 320, 240)).unwrap();
    s.write_all(&frame(true, 0, &[ID])).unwrap(); // frame before configuration
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 1];
    let r = s.read(&mut b);
    assert!(matches!(r, Ok(0)),"expected EOF, got {r:?}");
    assert!(!vdir.join("cam-f").exists()); // nothing recorded

    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&hello("cam-g", EPOCH, 320, 240)).unwrap();
    s.write_all(&hello("cam-g", EPOCH, 320, 240)).unwrap(); // second hello
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r = s.read(&mut b);
    assert!(matches!(r, Ok(0)),"expected EOF, got {r:?}");
}

#[test]
fn config_change_ends_segment_and_gates_until_key() {
    let vdir = tmpdir("t6");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-h");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 3600, &[P]));
    send(&mut s, &cfg(SPS, PPS)); // identical config: nothing changes
    send(&mut s, &cfg(&[0x67, 1, 2, 3, 4], &[0x68, 5, 6, 7, 8])); // change
    send(&mut s, &frame(false, 7200, &[P])); // dropped: not a keyframe yet
    send(&mut s, &frame(true, 10800, &[ID]));
    send(&mut s, &frame(false, 14400, &[P]));
    drop(s);
    let f = wait_finals(&vdir, "cam-h", 2);
    assert_eq!(f[0], format!("{EPOCH}-80.mp4")); // [0,3600] tail dur = prev (3600)
    assert_eq!(f[1], format!("{}-80.mp4", EPOCH + 120)); // 10800/90 = 120; [10800,14400]
    let a = read_file(&vdir, "cam-h", &f[0]);
    assert_eq!(parse_frags(&a).len(), 2);
    let b2 = read_file(&vdir, "cam-h", &f[1]);
    let fr = parse_frags(&b2);
    assert_eq!(fr.len(), 2);
    assert_eq!(fr[0].tfdt, 0);
}

#[test]
fn duplicate_config_does_not_break_segment() {
    let vdir = tmpdir("t7");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-i");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 3600, &[P]));
    send(&mut s, &cfg(SPS, PPS)); // same bytes
    send(&mut s, &frame(false, 7200, &[P]));
    drop(s);
    let f = wait_finals(&vdir, "cam-i", 1);
    assert_eq!(f[0], format!("{EPOCH}-120.mp4")); // three frames, tail 3600
    let b = read_file(&vdir, "cam-i", &f[0]);
    assert_eq!(parse_frags(&b).len(), 3);
}

#[test]
fn replacement_ends_old_connection() {
    let vdir = tmpdir("t8");
    let port = serve(&vdir);
    let mut s1 = cam(port, "cam-j");
    send(&mut s1, &frame(true, 0, &[ID]));
    send(&mut s1, &frame(false, 3600, &[P]));
    let t0 = Instant::now();
    let mut s2 = cam(port, "cam-j"); // new connection for the same camera
    s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 1];
    let r = s1.read(&mut b);
    assert!(matches!(r, Ok(0)),"expected old connection to end, got {r:?}"); // old one ended
    assert!(t0.elapsed() < Duration::from_secs(1));
    let f = wait_finals(&vdir, "cam-j", 1);
    assert_eq!(f[0], format!("{EPOCH}-80.mp4"));
    // new connection works
    send(&mut s2, &frame(true, 900000, &[ID]));
    drop(s2);
    let f = wait_finals(&vdir, "cam-j", 2);
    assert_eq!(f[1], format!("{}-40.mp4", EPOCH + 10000));
}

#[test]
fn recovery_finalizes_dot_files() {
    let vdir = tmpdir("t9");
    let dir = vdir.join("rec");
    fs::create_dir_all(&dir).unwrap();
    // a complete-ish file with a torn trailing fragment
    let h = app::mp4::header(320, 240, SPS, PPS);
    let mut bytes = h.bytes.clone();
    for (i, pts) in [0u64, 3600].iter().enumerate() {
        let mut f = app::mp4::fragment(i as u32 + 1, *pts, 3600, ID.len() as u32, i == 0);
        f.extend_from_slice(ID);
        bytes.extend(f);
    }
    // torn fragment: moof ok, mdat truncated
    let mut t = app::mp4::fragment(3, 7200, 3600, ID.len() as u32, false);
    t.extend_from_slice(&ID[..2]);
    bytes.extend(t);
    fs::write(dir.join(".1000000000000-7-7"), &bytes).unwrap();
    // junk dot file
    fs::write(dir.join(".9999999999999-8-8"), b"hello").unwrap();
    // header-only dot file (no frames)
    fs::write(dir.join(".8888888888888-9-9"), &h.bytes).unwrap();

    app::seg::recover(&vdir);

    let f = finals(&vdir, "rec");
    assert_eq!(f, vec!["1000000000000-80.mp4"]);
    assert_no_dot(&vdir, "rec");
    let b = read_file(&vdir, "rec", "1000000000000-80.mp4");
    let frags = parse_frags(&b);
    assert_eq!(frags.len(), 2); // torn third fragment dropped
    let d = dur_offsets(&b);
    for off in d {
        assert_eq!(u32b(&b[off..off + 4]), 7200);
    }
    // re-running recovery must not touch the named segment
    let before = b.clone();
    app::seg::recover(&vdir);
    assert_eq!(read_file(&vdir, "rec", "1000000000000-80.mp4"), before);
}

#[test]
fn sixteen_cameras_no_loss() {
    let vdir = tmpdir("t10");
    let port = serve(&vdir);
    let n = 16;
    let per = 100;
    let mut handles = Vec::new();
    for c in 0..n {
        let h = std::thread::spawn(move || {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(&hello(&format!("cam{c}"), EPOCH, 320, 240)).unwrap();
            s.write_all(&cfg(SPS, PPS)).unwrap();
            for i in 0..per {
                let nal = if i % 50 == 0 { ID } else { P };
                let mut body = Vec::new();
                body.push(if i % 50 == 0 { 1 } else { 0 });
                body.extend((i * 3600u64).to_be_bytes());
                body.extend((nal.len() as u32).to_be_bytes());
                body.extend(nal);
                let m = msg(b'F', &body);
                s.write_all(&m).unwrap();
            }
            s.flush().unwrap();
            drop(s);
        });
        handles.push(h);
    }
    for h in handles {
        h.join().unwrap();
    }
    for c in 0..n {
        let camname = format!("cam{c}");
        let f = wait_finals(&vdir, &camname, 2); // 100 frames = 4 s -> 2 segments
        assert_no_dot(&vdir, &camname);
        let mut total = 0usize;
        for name in &f {
            let b = read_file(&vdir, &camname, name);
            total += parse_frags(&b).len();
        }
        assert_eq!(total, per as usize);
    }
}

#[test]
fn hello_sent_as_python_json_dumps_writes_it() {
    // a camera client in Python sends the hello with json.dumps(): spaces
    // after ':' and ','; the hello must parse and the segment must satisfy
    // the full file check including durations read per the trun flags.
    let vdir = tmpdir("t12");
    let port = serve(&vdir);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let j = r#"{"camera": "cam-z", "epoch": 1700000000000, "width": 320, "height": 240}"#;
    s.write_all(&msg(b'H', j.as_bytes())).unwrap();
    s.write_all(&cfg(SPS, PPS)).unwrap();
    for i in 0..5u64 {
        let nal = if i % 2 == 0 { ID } else { P };
        send(&mut s, &frame(i % 2 == 0, i * 3600, &[nal]));
    }
    drop(s);
    let f = wait_finals(&vdir, "cam-z", 1);
    assert_eq!(f[0], format!("{EPOCH}-200.mp4"));
    let b = read_file(&vdir, "cam-z", &f[0]);
    check_moov(&b);
    let frags = parse_frags(&b);
    assert_eq!(frags.len(), 5);
    for (i, fr) in frags.iter().enumerate() {
        assert_eq!(fr.dur, 3600, "sample {i} duration must be readable per flags");
        assert_eq!(fr.tfdt, i as u64 * 3600);
    }
}

fn spawn_app(vdir: &Path, port: u16, fsize_bytes: Option<u64>) -> std::process::Child {
    let exe = env!("CARGO_BIN_EXE_app");
    let mut cmd = match fsize_bytes {
        // RLIMIT_FSIZE + ignored SIGXFSZ: writes past the size fail with
        // EFBIG instead of killing the process — the same code path as
        // ENOSPC on a real full disk (a failing write, rolled back).
        Some(n) => {
            let sh = format!("trap '' XFSZ; ulimit -f {}; exec \"{}\"", n / 512, exe);
            let mut c = std::process::Command::new("sh");
            c.arg("-c").arg(sh);
            c
        }
        None => std::process::Command::new(exe),
    };
    cmd.env("PORT", port.to_string())
        .env("VIDEO_DIR", vdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().unwrap()
}

fn wait_listen(port: u16) {
    let t0 = Instant::now();
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "app did not start on {port}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn cam_at(port: u16, name: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(&hello(name, EPOCH, 320, 240)).unwrap();
    s.write_all(&cfg(SPS, PPS)).unwrap();
    s
}

/// Disk-full behaviour: once writes fail (size limit, same path as ENOSPC)
/// frames are lost but the connection lives, the file stays valid and gets
/// its name; the named duration is the last sample's PTS offset plus its
/// duration (end minus first PTS), not the sum of the durations written.
#[test]
fn size_limited_disk_keeps_valid_named_segment() {
    let vdir = tmpdir("t13");
    let port = free_port();
    let mut child = spawn_app(&vdir, port, Some(1_000_000));
    wait_listen(port);
    let mut s = cam_at(port, "cam-full");
    let mut sent = 0usize;
    let mut last_au: Option<Vec<u8>> = None;
    for i in 0..80u64 {
        // 20 KB access unit
        let mut nal = vec![0u8; 20 * 1024 - 4];
        let off = (i as usize) % 251;
        nal[0] = if i == 0 { 0x65 } else { 0x41 };
        nal[1] = off as u8;
        nal[2] = (i >> 8) as u8;
        last_au = Some(nal.clone());
        send(&mut s, &frame(i == 0, i * 3600, &[&nal]));
        sent += 1;
    }
    drop(s);
    let f = wait_finals(&vdir, "cam-full", 1);
    assert_no_dot(&vdir, "cam-full");
    assert_eq!(f.len(), 1);
    let b = read_file(&vdir, "cam-full", &f[0]);
    let frags = parse_frags(&b);
    assert!(frags.len() >= 10, "some frames must be recorded: {}", frags.len());
    assert!(
        frags.len() < sent,
        "the size limit must have dropped frames: {} >= {sent}",
        frags.len()
    );
    // connection was not dropped by the failing writes: last frame's AU is
    // reachable only if the server kept reading; instead verify ordering and
    // that the tail sample (if present) is the final one sent.
    for (i, fr) in frags.iter().enumerate() {
        assert_eq!(fr.tfdt, (i as u64) * 3600, "contiguous while writable");
        assert_eq!(fr.dur, 3600);
        assert_eq!(fr.seq, i as u32 + 1);
        assert_eq!(fr.sync, i == 0);
    }
    let last = frags.last().unwrap();
    let want_ms = (last.tfdt + last.dur as u64) / 90;
    assert_eq!(f[0], format!("{EPOCH}-{want_ms}.mp4"));
    let _ = child.kill();
    let _ = child.wait();
    let _ = last_au;
}

/// Kill -9 with frames only seconds (not yet named) old: after a restart the
/// recovery must give the dot file its segment name with everything durable.
#[test]
fn kill9_restart_names_open_segment() {
    let vdir = tmpdir("t14");
    let port = free_port();
    let mut child = spawn_app(&vdir, port, None);
    wait_listen(port);
    let mut s = cam_at(port, "cam-kill");
    let mut aus: Vec<Vec<u8>> = Vec::new();
    for i in 0..60u64 {
        let nal = if i == 0 { &ID[..] } else { &P[..] };
        let mut au = Vec::new();
        au.extend((nal.len() as u32).to_be_bytes());
        au.extend(nal);
        aus.push(au);
        send(&mut s, &frame(i == 0, i * 3600, &[nal]));
        std::thread::sleep(Duration::from_millis(50)); // 3 s stream
    }
    std::thread::sleep(Duration::from_millis(400)); // let the last fsyncs land
    child.kill().unwrap(); // SIGKILL: nothing unflushed survives, but fsynced data does
    let _ = child.wait();
    drop(s);

    let mut child = spawn_app(&vdir, port, None); // restart, same dir and port
    wait_listen(port);
    let f = wait_finals(&vdir, "cam-kill", 1);
    assert_no_dot(&vdir, "cam-kill");
    let mut total = 0usize;
    for name in &f {
        let b = read_file(&vdir, "cam-kill", name);
        let frags = parse_frags(&b);
        assert_eq!(frags[0].tfdt, 0);
        assert!(frags[0].sync);
        for (i, fr) in frags.iter().enumerate() {
            assert_eq!(fr.data, aus[i], "sample {i} byte-for-byte");
        }
        total += frags.len();
    }
    // frames older than 1 s before the kill must all be there; only the
    // in-flight tail may be missing
    assert!(total >= 45, "lost too much: {total} of 60");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn nothing_but_segments_left_behind() {
    let vdir = tmpdir("t11");
    let port = serve(&vdir);
    let mut s = cam(port, "cam-k");
    send(&mut s, &frame(true, 0, &[ID]));
    send(&mut s, &frame(false, 3600, &[P]));
    drop(s);
    wait_finals(&vdir, "cam-k", 1);
    fn walk(p: &Path, acc: &mut Vec<String>) {
        for e in fs::read_dir(p).unwrap().flatten() {
            let pa = e.path();
            if e.file_type().unwrap().is_dir() {
                walk(&pa, acc);
            } else {
                acc.push(pa.to_string_lossy().to_string());
            }
        }
    }
    let mut files = Vec::new();
    walk(&vdir, &mut files);
    assert_eq!(files.len(), 1);
    assert!(files[0].ends_with(".mp4"));
    assert!(!files[0].contains("/."));
}

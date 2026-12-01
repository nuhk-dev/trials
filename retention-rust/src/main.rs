mod http;
mod json;
mod scan;
mod state;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::BufReader;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use scan::{HoldIndex, Segment};
use state::{Hold, Limits, Policy};

struct SharedState {
    policy: Option<Arc<Policy>>,
    holds: Arc<Vec<Hold>>,
    damaged: bool,
}

struct Ctx {
    // Held for a whole deletion pass and for every mutation, so a mutation
    // answered 200 can never race a deletion chosen from stale holds.
    gate: Mutex<()>,
    state: Mutex<SharedState>,
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: PathBuf,
}

fn lock<'a, T>(m: &'a Mutex<T>) -> MutexGuard<'a, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn main() {
    let port: u16 = match env::var("PORT").ok().and_then(|s| s.parse().ok()) {
        Some(p) => p,
        None => {
            eprintln!("PORT must be set to a number");
            std::process::exit(2);
        }
    };
    let video_dir = PathBuf::from(env::var("VIDEO_DIR").unwrap_or_default());
    let state_dir = PathBuf::from(env::var("STATE_DIR").unwrap_or_default());
    let clock_file = PathBuf::from(env::var("CLOCK_FILE").unwrap_or_default());
    if video_dir.as_os_str().is_empty()
        || state_dir.as_os_str().is_empty()
        || clock_file.as_os_str().is_empty()
    {
        eprintln!("VIDEO_DIR, STATE_DIR and CLOCK_FILE must be set");
        std::process::exit(2);
    }

    let _ = fs::create_dir_all(&state_dir);

    // Listen first: after a power cut the kernel can complete handshakes while
    // the (small) record file is being read.
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind failed: {}", e);
            std::process::exit(1);
        }
    };

    let (policy, holds, damaged) = match state::load(&state_dir) {
        state::Loaded::Clean(p, h) => (p.map(Arc::new), Arc::new(h), false),
        state::Loaded::Damaged => (None, Arc::new(Vec::new()), true),
    };

    let ctx = Arc::new(Ctx {
        gate: Mutex::new(()),
        state: Mutex::new(SharedState {
            policy,
            holds,
            damaged,
        }),
        video_dir,
        state_dir,
        clock_file,
    });

    let worker_ctx = ctx.clone();
    thread::spawn(move || worker(worker_ctx));

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let c = ctx.clone();
                thread::spawn(move || handle_conn(stream, c));
            }
            Err(_) => continue,
        }
    }
}

fn handle_conn(stream: TcpStream, ctx: Arc<Ctx>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    loop {
        match http::read_request(&mut reader, &mut writer) {
            Ok(Some(req)) => {
                let close = req.close;
                let (status, body) = route(&req, &ctx);
                if http::respond(&mut writer, status, body.as_bytes(), close).is_err() {
                    break;
                }
                if close {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                let _ = http::respond(&mut writer, 400, b"{}", true);
                break;
            }
        }
    }
}

fn route(req: &http::Request, ctx: &Ctx) -> (u16, String) {
    let m = req.method.as_str();
    let p = req.path.as_str();

    if p == "/policy" {
        if m != "PUT" {
            return (405, "{}".to_string());
        }
        return put_policy(&req.body, ctx);
    }
    if p == "/hold" {
        if m != "PUT" {
            return (405, "{}".to_string());
        }
        return put_hold(&req.body, ctx);
    }
    if let Some(id) = p.strip_prefix("/hold/") {
        if m != "DELETE" {
            return (405, "{}".to_string());
        }
        if id.contains('/') || !state::valid_name(id) {
            return (404, "{}".to_string());
        }
        return delete_hold(id, ctx);
    }
    if p == "/holds" {
        if m != "GET" {
            return (405, "{}".to_string());
        }
        return get_holds(ctx);
    }
    if p == "/status" {
        if m != "GET" {
            return (405, "{}".to_string());
        }
        return get_status(ctx);
    }
    (404, "{}".to_string())
}

fn parse_policy(body: &[u8]) -> Result<Policy, ()> {
    let j = json::parse(body)?;
    let obj = j.as_obj().ok_or(())?;
    let mut reserve: Option<u64> = None;
    let mut cameras: Option<BTreeMap<String, Limits>> = None;
    for (k, v) in obj {
        match k.as_str() {
            "reserve" => reserve = Some(v.as_u64().ok_or(())?),
            "cameras" => cameras = Some(parse_cameras(v)?),
            _ => return Err(()),
        }
    }
    let reserve = reserve.ok_or(())?;
    let cameras = cameras.ok_or(())?;
    if !cameras.contains_key("*") {
        return Err(());
    }
    Ok(Policy { reserve, cameras })
}

fn parse_cameras(v: &json::J) -> Result<BTreeMap<String, Limits>, ()> {
    let obj = v.as_obj().ok_or(())?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if k.as_str() != "*" && !state::valid_name(k) {
            return Err(());
        }
        let lim = v.as_obj().ok_or(())?;
        let mut min: Option<u64> = None;
        let mut max: Option<u64> = None;
        for (kk, vv) in lim {
            match kk.as_str() {
                "min" => min = Some(vv.as_u64().ok_or(())?),
                "max" => max = Some(vv.as_u64().ok_or(())?),
                _ => return Err(()),
            }
        }
        let min = min.ok_or(())?;
        let max = max.ok_or(())?;
        if min > max {
            return Err(());
        }
        out.insert(k.as_str().to_string(), Limits { min, max });
    }
    Ok(out)
}

fn parse_hold(body: &[u8]) -> Result<Hold, ()> {
    let j = json::parse(body)?;
    let obj = j.as_obj().ok_or(())?;
    let mut id: Option<String> = None;
    let mut camera: Option<String> = None;
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    for (k, v) in obj {
        match k.as_str() {
            "id" => id = Some(v.as_str().ok_or(())?.to_string()),
            "camera" => camera = Some(v.as_str().ok_or(())?.to_string()),
            "from" => from = Some(v.as_u64().ok_or(())?),
            "to" => to = Some(v.as_u64().ok_or(())?),
            _ => return Err(()),
        }
    }
    let id = id.ok_or(())?;
    let camera = camera.ok_or(())?;
    let from = from.ok_or(())?;
    let to = to.ok_or(())?;
    if !state::valid_name(&id) || !state::valid_name(&camera) || from >= to {
        return Err(());
    }
    Ok(Hold {
        id,
        camera,
        from,
        to,
    })
}

fn put_policy(body: &[u8], ctx: &Ctx) -> (u16, String) {
    let policy = match parse_policy(body) {
        Ok(p) => p,
        Err(_) => return (400, "{}".to_string()),
    };
    let _gate = lock(&ctx.gate);
    let mut st = lock(&ctx.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    let new_policy = Arc::new(policy);
    match state::save(&ctx.state_dir, Some(new_policy.as_ref()), st.holds.as_slice()) {
        Ok(()) => {
            st.policy = Some(new_policy);
            (200, "{}".to_string())
        }
        Err(_) => (507, "{}".to_string()),
    }
}

fn put_hold(body: &[u8], ctx: &Ctx) -> (u16, String) {
    let hold = match parse_hold(body) {
        Ok(h) => h,
        Err(_) => return (400, "{}".to_string()),
    };
    let _gate = lock(&ctx.gate);
    let mut st = lock(&ctx.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    if let Some(existing) = st.holds.iter().find(|h| h.id.as_str() == hold.id.as_str()) {
        if *existing == hold {
            return (200, "{}".to_string());
        }
        return (409, "{}".to_string());
    }
    let mut new_holds: Vec<Hold> = (*st.holds).clone();
    new_holds.push(hold);
    new_holds.sort_by(|a, b| a.id.cmp(&b.id));
    match state::save(&ctx.state_dir, st.policy.as_deref(), &new_holds) {
        Ok(()) => {
            st.holds = Arc::new(new_holds);
            (200, "{}".to_string())
        }
        Err(_) => (507, "{}".to_string()),
    }
}

fn delete_hold(id: &str, ctx: &Ctx) -> (u16, String) {
    let _gate = lock(&ctx.gate);
    let mut st = lock(&ctx.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    let pos = match st.holds.iter().position(|h| h.id.as_str() == id) {
        Some(p) => p,
        None => return (404, "{}".to_string()),
    };
    let mut new_holds: Vec<Hold> = (*st.holds).clone();
    new_holds.remove(pos);
    match state::save(&ctx.state_dir, st.policy.as_deref(), &new_holds) {
        Ok(()) => {
            st.holds = Arc::new(new_holds);
            (200, "{}".to_string())
        }
        Err(_) => (507, "{}".to_string()),
    }
}

fn get_holds(ctx: &Ctx) -> (u16, String) {
    let st = lock(&ctx.state);
    let mut out = String::from("{\"holds\":[");
    for (i, h) in st.holds.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":\"");
        out.push_str(&h.id);
        out.push_str("\",\"camera\":\"");
        out.push_str(&h.camera);
        out.push_str("\",\"from\":");
        out.push_str(&h.from.to_string());
        out.push_str(",\"to\":");
        out.push_str(&h.to.to_string());
        out.push('}');
    }
    out.push_str("]}");
    (200, out)
}

fn get_status(ctx: &Ctx) -> (u16, String) {
    let (damaged, policy, holds) = {
        let st = lock(&ctx.state);
        (st.damaged, st.policy.clone(), st.holds.clone())
    };
    let segments = scan::scan(&ctx.video_dir, true);
    let free = scan::free_bytes(&ctx.video_dir).unwrap_or(0);
    let index = HoldIndex::build(holds.as_slice());
    let count = segments.len();
    let bytes = segments
        .iter()
        .fold(0u64, |a, s| a.saturating_add(s.size));
    let held = segments.iter().filter(|s| index.is_held(*s)).count();
    let state_name = match policy.as_ref() {
        _ if damaged => "stopped",
        None => "stopped",
        Some(p) => {
            if free < p.reserve {
                "short"
            } else {
                "ok"
            }
        }
    };
    let body = format!(
        "{{\"state\":\"{}\",\"free\":{},\"segments\":{},\"bytes\":{},\"held\":{}}}",
        state_name, free, count, bytes, held
    );
    (200, body)
}

fn worker(ctx: Arc<Ctx>) {
    loop {
        {
            let _gate = lock(&ctx.gate);
            let snapshot = {
                let st = lock(&ctx.state);
                if st.damaged {
                    None
                } else {
                    st.policy
                        .clone()
                        .map(|p| (p, st.holds.clone()))
                }
            };
            if let Some((policy, holds)) = snapshot {
                retention_tick(&ctx, policy.as_ref(), holds.as_slice());
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn retention_tick(ctx: &Ctx, policy: &Policy, holds: &[Hold]) {
    let segments = scan::scan(&ctx.video_dir, false);
    if segments.is_empty() {
        return;
    }
    let index = HoldIndex::build(holds);
    let now = scan::read_clock(&ctx.clock_file);
    let newest_end = match segments.iter().map(|s| s.end).max() {
        Some(e) => e,
        None => return,
    };
    let effective = now.map(|n| n.min(newest_end.saturating_add(600_000)));

    let mut deleted = vec![false; segments.len()];

    // Rule 3: age. Nothing is age-deleted if the clock is unreadable.
    if let Some(eff) = effective {
        for (i, seg) in segments.iter().enumerate() {
            if index.is_held(seg) {
                continue;
            }
            let max_ms = (policy.limits(&seg.camera).max as u128).saturating_mul(1000);
            if eff > seg.end.saturating_add(max_ms) && delete_segment(&ctx.video_dir, seg) {
                deleted[i] = true;
            }
        }
    }

    // Rule 2: space. Two oldest-first passes over all cameras together.
    // If free space cannot be read, delete nothing for space.
    let mut free = match scan::free_bytes(&ctx.video_dir) {
        Some(f) => f,
        None => return,
    };
    if free >= policy.reserve {
        return;
    }
    let mut order: Vec<usize> = (0..segments.len()).filter(|&i| !deleted[i]).collect();
    order.sort_by(|&a, &b| {
        segments[a]
            .start
            .cmp(&segments[b].start)
            .then_with(|| segments[a].camera.cmp(&segments[b].camera))
            .then_with(|| segments[a].name.cmp(&segments[b].name))
    });

    for pass in 0..2 {
        for &i in &order {
            if free >= policy.reserve {
                return;
            }
            if deleted[i] {
                continue;
            }
            let seg = &segments[i];
            if index.is_held(seg) {
                continue;
            }
            if pass == 0 {
                let eligible = match effective {
                    Some(eff) => {
                        let min_ms =
                            (policy.limits(&seg.camera).min as u128).saturating_mul(1000);
                        eff > seg.end.saturating_add(min_ms)
                    }
                    None => false,
                };
                if !eligible {
                    continue;
                }
            }
            if delete_segment(&ctx.video_dir, seg) {
                deleted[i] = true;
            }
            free = match scan::free_bytes(&ctx.video_dir) {
                Some(f) => f,
                None => return,
            };
        }
    }
}

fn delete_segment(video_dir: &Path, seg: &Segment) -> bool {
    fs::remove_file(video_dir.join(&seg.camera).join(&seg.name)).is_ok()
}

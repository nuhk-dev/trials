// Change feed: one append-only, fsynced ordered log.
//
// The only file written at runtime is $DATA_DIR/log.  Each record is framed as
//   u32 payload_len | u32 crc32(payload) | payload
// and payload is
//   u8 op | u64 n | u16 id_len | u16 key_len | id | key | u32 data_len | data
//
// A record becomes visible (and is answered 200) only after the whole batch has
// been written and fsynced.  On startup the log is scanned; scanning stops at
// the first bad/truncated record and the file is truncated there, so numbers
// never have gaps.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const STRIDE: u64 = 128;
const MAX_RECORD: usize = 1 << 20;
const MAX_BODY: usize = 1 << 20;
const MAX_HEADER: usize = 64 * 1024;
const MAX_BATCH_JOBS: usize = 512;
const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_DATA_CHARS: usize = 32768;
const MAX_NAME_CHARS: usize = 200;

// ---------------------------------------------------------------------------
// Hashing (deterministic across restarts; domain-separated).
// ---------------------------------------------------------------------------

const FNV_OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
const FNV_PRIME: u128 = 0x0000000001000000000000000000013b;

struct Fnv(u128);

impl Fnv {
    fn new(domain: u8) -> Fnv {
        let mut f = Fnv(FNV_OFFSET);
        f.write(&[domain]);
        f
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 ^= x as u128;
            self.0 = self.0.wrapping_mul(FNV_PRIME);
        }
    }
    fn write_u32(&mut self, v: u32) {
        self.write(&v.to_le_bytes());
    }
    fn finish(&self) -> u128 {
        self.0
    }
}

fn key_hash(k: &str) -> u128 {
    let mut f = Fnv::new(1);
    f.write(k.as_bytes());
    f.finish()
}

fn id_hash(id: &str) -> u128 {
    let mut f = Fnv::new(3);
    f.write(id.as_bytes());
    f.finish()
}

// Fingerprint of the logical request, so a reused key can be compared.
fn req_fp(op: u8, id: &str, data: &str) -> u128 {
    let mut f = Fnv::new(2);
    f.write(&[op]);
    f.write_u32(id.len() as u32);
    f.write(id.as_bytes());
    f.write_u32(data.len() as u32);
    f.write(data.as_bytes());
    f.finish()
}

// ---------------------------------------------------------------------------
// CRC32 (IEEE), table generated at compile time.
// ---------------------------------------------------------------------------

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb88320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = crc_table();

fn crc32(b: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &x in b {
        c = CRC_TABLE[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

// ---------------------------------------------------------------------------
// Record encoding / decoding.
// ---------------------------------------------------------------------------

struct Parsed<'a> {
    op: u8,
    n: u64,
    id: &'a str,
    key: &'a str,
    data: &'a str,
}

fn parse_payload(p: &[u8]) -> Option<Parsed<'_>> {
    if p.len() < 1 + 8 + 2 + 2 + 4 {
        return None;
    }
    let op = p[0];
    if op != 1 && op != 2 {
        return None;
    }
    let n = u64::from_le_bytes(p[1..9].try_into().ok()?);
    let il = u16::from_le_bytes(p[9..11].try_into().ok()?) as usize;
    let kl = u16::from_le_bytes(p[11..13].try_into().ok()?) as usize;
    let mut pos = 13usize;
    if pos + il + kl + 4 > p.len() {
        return None;
    }
    let id = std::str::from_utf8(&p[pos..pos + il]).ok()?;
    pos += il;
    let key = std::str::from_utf8(&p[pos..pos + kl]).ok()?;
    pos += kl;
    let dl = u32::from_le_bytes(p[pos..pos + 4].try_into().ok()?) as usize;
    pos += 4;
    if pos + dl != p.len() {
        return None;
    }
    let data = std::str::from_utf8(&p[pos..pos + dl]).ok()?;
    Some(Parsed {
        op,
        n,
        id,
        key,
        data,
    })
}

fn encode_record(op: u8, n: u64, id: &str, key: &str, data: &str) -> Vec<u8> {
    let il = id.len();
    let kl = key.len();
    let dl = data.len();
    let mut p = Vec::with_capacity(1 + 8 + 2 + 2 + il + kl + 4 + dl);
    p.push(op);
    p.extend_from_slice(&n.to_le_bytes());
    p.extend_from_slice(&(il as u16).to_le_bytes());
    p.extend_from_slice(&(kl as u16).to_le_bytes());
    p.extend_from_slice(id.as_bytes());
    p.extend_from_slice(key.as_bytes());
    p.extend_from_slice(&(dl as u32).to_le_bytes());
    p.extend_from_slice(data.as_bytes());
    p
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut n = 0usize;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => return Ok(false),
            Ok(m) => n += m,
            Err(e) => {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Shared state.
// ---------------------------------------------------------------------------

struct State {
    last_n: u64,
    log_len: u64,
    // Byte offset of every STRIDE-th record: index[k] is record k*STRIDE+1.
    index: Vec<u64>,
    // key hash -> (first answer n, request fingerprint)
    idem: HashMap<u128, (u64, u128)>,
    // hashes of ids that exist right now
    ids: HashSet<u128>,
}

struct Shared {
    file: File,
    state: Mutex<State>,
    cv: Condvar,
}

enum OpReq {
    Put { id: String, data: String },
    Remove { id: String },
}

struct Job {
    req: OpReq,
    key: String,
    reply: mpsc::Sender<Resp>,
}

enum Resp {
    Ok(u64),
    NotFound,
    Conflict,
    DiskFull,
}

// ---------------------------------------------------------------------------
// Startup: open and scan the log.
// ---------------------------------------------------------------------------

fn open_and_scan(data_dir: &str) -> io::Result<Shared> {
    let dir = Path::new(data_dir);
    let path = dir.join("log");
    let existed = path.exists();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)?;
    if !existed {
        // Make the directory entry durable too.
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }

    let mut last_n = 0u64;
    let mut index: Vec<u64> = Vec::new();
    let mut idem: HashMap<u128, (u64, u128)> = HashMap::new();
    let mut ids: HashSet<u128> = HashSet::new();
    let mut offset = 0u64;

    {
        let mut rdr = BufReader::with_capacity(1 << 20, &file);
        loop {
            let mut hdr = [0u8; 8];
            let have = match read_full(&mut rdr, &mut hdr) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if !have {
                break;
            }
            let len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if len == 0 || len > MAX_RECORD {
                break;
            }
            let mut payload = vec![0u8; len];
            let have = match read_full(&mut rdr, &mut payload) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if !have {
                break;
            }
            if crc32(&payload) != crc {
                break;
            }
            let p = match parse_payload(&payload) {
                Some(p) => p,
                None => break,
            };
            if p.n != last_n + 1 {
                break;
            }
            if (p.n - 1) % STRIDE == 0 {
                index.push(offset);
            }
            let kh = key_hash(p.key);
            let fp = req_fp(p.op, p.id, p.data);
            idem.entry(kh).or_insert((p.n, fp));
            let ih = id_hash(p.id);
            if p.op == 1 {
                ids.insert(ih);
            } else {
                ids.remove(&ih);
            }
            last_n = p.n;
            offset += 8 + len as u64;
        }
    }

    // Drop any partially written / corrupt tail.
    file.set_len(offset)?;
    let _ = file.sync_all();

    Ok(Shared {
        file,
        state: Mutex::new(State {
            last_n,
            log_len: offset,
            index,
            idem,
            ids,
        }),
        cv: Condvar::new(),
    })
}

// ---------------------------------------------------------------------------
// Writer thread: group commit.
// ---------------------------------------------------------------------------

fn job_size(j: &Job) -> usize {
    match &j.req {
        OpReq::Put { id, data } => id.len() + data.len() + 16,
        OpReq::Remove { id } => id.len() + 8,
    }
}

fn writer_loop(shared: Arc<Shared>, rx: mpsc::Receiver<Job>) {
    loop {
        let first = match rx.recv() {
            Ok(j) => j,
            Err(_) => return,
        };
        let mut jobs: Vec<Job> = Vec::with_capacity(16);
        let mut bytes_hint = job_size(&first);
        jobs.push(first);
        // Let other in-flight writers join this group commit.
        thread::sleep(Duration::from_micros(200));
        while jobs.len() < MAX_BATCH_JOBS && bytes_hint < MAX_BATCH_BYTES {
            match rx.try_recv() {
                Ok(j) => {
                    bytes_hint += job_size(&j);
                    jobs.push(j);
                }
                Err(_) => break,
            }
        }
        process_batch(&shared, jobs);
    }
}

fn process_batch(shared: &Shared, jobs: Vec<Job>) {
    enum R {
        Committed(u64),
        Pending(u64),
        NotFound,
        Conflict,
    }

    let mut results: Vec<R> = Vec::with_capacity(jobs.len());
    let mut buf: Vec<u8> = Vec::new();
    let mut appended: Vec<(u64, u64)> = Vec::new();
    let mut new_keys: Vec<(u128, u64, u128)> = Vec::new();
    let mut id_updates: Vec<(u128, bool)> = Vec::new();
    let base: u64;

    {
        let st = shared.state.lock().unwrap();
        base = st.log_len;
        let mut next_n = st.last_n + 1;
        let mut pending_keys: HashMap<u128, (u64, u128)> = HashMap::new();
        let mut pending_ids: HashMap<u128, bool> = HashMap::new();

        for job in &jobs {
            let (op, id, data): (u8, &str, &str) = match &job.req {
                OpReq::Put { id, data } => (1, id.as_str(), data.as_str()),
                OpReq::Remove { id } => (2, id.as_str(), ""),
            };
            let kh = key_hash(&job.key);
            let fp = req_fp(op, id, data);

            if let Some(&(pn, pfp)) = pending_keys.get(&kh) {
                results.push(if pfp == fp { R::Pending(pn) } else { R::Conflict });
                continue;
            }
            if let Some(&(cn, cfp)) = st.idem.get(&kh) {
                results.push(if cfp == fp {
                    R::Committed(cn)
                } else {
                    R::Conflict
                });
                continue;
            }

            let ih = id_hash(id);
            if op == 2 {
                let live = pending_ids
                    .get(&ih)
                    .copied()
                    .unwrap_or_else(|| st.ids.contains(&ih));
                if !live {
                    results.push(R::NotFound);
                    continue;
                }
            }

            let n = next_n;
            next_n += 1;
            let payload = encode_record(op, n, id, &job.key, data);
            let off = base + buf.len() as u64;
            let crc = crc32(&payload);
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&payload);
            appended.push((n, off));
            pending_keys.insert(kh, (n, fp));
            new_keys.push((kh, n, fp));

            if op == 1 {
                let was = pending_ids
                    .get(&ih)
                    .copied()
                    .unwrap_or_else(|| st.ids.contains(&ih));
                if !was {
                    pending_ids.insert(ih, true);
                    id_updates.push((ih, true));
                }
            } else {
                pending_ids.insert(ih, false);
                id_updates.push((ih, false));
            }
            results.push(R::Pending(n));
        }
    }

    let mut ok = true;
    if !buf.is_empty() {
        if shared.file.write_all_at(&buf, base).is_err() {
            ok = false;
        } else if shared.file.sync_all().is_err() {
            ok = false;
        }
        if !ok {
            // Nothing from this batch may become visible.
            let _ = shared.file.set_len(base);
            let _ = shared.file.sync_all();
        }
    }

    if ok && !buf.is_empty() {
        {
            let mut st = shared.state.lock().unwrap();
            for &(n, off) in &appended {
                if (n - 1) % STRIDE == 0 {
                    st.index.push(off);
                }
            }
            st.last_n += appended.len() as u64;
            st.log_len = base + buf.len() as u64;
            for &(kh, n, fp) in &new_keys {
                st.idem.insert(kh, (n, fp));
            }
            for &(ih, live) in &id_updates {
                if live {
                    st.ids.insert(ih);
                } else {
                    st.ids.remove(&ih);
                }
            }
        }
        shared.cv.notify_all();
    }

    for (job, r) in jobs.into_iter().zip(results.into_iter()) {
        let resp = match r {
            R::Committed(n) => Resp::Ok(n),
            R::Pending(n) => {
                if ok {
                    Resp::Ok(n)
                } else {
                    Resp::DiskFull
                }
            }
            R::NotFound => Resp::NotFound,
            R::Conflict => Resp::Conflict,
        };
        let _ = job.reply.send(resp);
    }
}

// ---------------------------------------------------------------------------
// Reading changes.
// ---------------------------------------------------------------------------

struct Change {
    n: u64,
    id: String,
    op: u8,
    data: Option<String>,
}

fn bad_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad record")
}

fn read_changes(
    file: &File,
    mut off: u64,
    mut cur: u64,
    start_n: u64,
    count: u64,
) -> io::Result<Vec<Change>> {
    while cur < start_n {
        let mut hdr = [0u8; 8];
        file.read_exact_at(&mut hdr, off)?;
        let len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        if len == 0 || len > MAX_RECORD {
            return Err(bad_data());
        }
        off += 8 + len as u64;
        cur += 1;
    }

    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut hdr = [0u8; 8];
        file.read_exact_at(&mut hdr, off)?;
        let len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if len == 0 || len > MAX_RECORD {
            return Err(bad_data());
        }
        let mut payload = vec![0u8; len];
        file.read_exact_at(&mut payload, off + 8)?;
        if crc32(&payload) != crc {
            return Err(bad_data());
        }
        let p = parse_payload(&payload).ok_or_else(bad_data)?;
        if p.n != cur {
            return Err(bad_data());
        }
        out.push(Change {
            n: p.n,
            id: p.id.to_string(),
            op: p.op,
            data: if p.op == 1 {
                Some(p.data.to_string())
            } else {
                None
            },
        });
        off += 8 + len as u64;
        cur += 1;
    }
    Ok(out)
}

fn handle_since(shared: &Shared, n: u64, limit: u64, wait_ms: u64) -> (u16, String) {
    let wait = Duration::from_millis(wait_ms);
    let started = Instant::now();

    let mut guard = shared.state.lock().unwrap();
    if n > guard.last_n {
        return (410, error_json("n is above the highest number"));
    }
    if wait_ms > 0 {
        while guard.last_n <= n {
            let elapsed = started.elapsed();
            if elapsed >= wait {
                break;
            }
            let (g, t) = shared.cv.wait_timeout(guard, wait - elapsed).unwrap();
            guard = g;
            if t.timed_out() {
                break;
            }
        }
    }

    let snapshot_last = guard.last_n;
    if snapshot_last <= n {
        return (200, format!("{{\"changes\":[],\"last\":{}}}", snapshot_last));
    }

    let start_n = n + 1;
    let end_n = std::cmp::min(snapshot_last, n.saturating_add(limit));
    let count = end_n - n;
    let idx = ((start_n - 1) / STRIDE) as usize;
    if idx >= guard.index.len() {
        return (500, error_json("index missing"));
    }
    let ckpt_n = (idx as u64) * STRIDE + 1;
    let ckpt_off = guard.index[idx];
    drop(guard);

    let changes = match read_changes(&shared.file, ckpt_off, ckpt_n, start_n, count) {
        Ok(c) => c,
        Err(_) => return (500, error_json("read failed")),
    };

    // Report the newest number in the feed at answer time.
    let answer_last = shared.state.lock().unwrap().last_n;

    let mut out = String::with_capacity(64 + count as usize * 64);
    out.push_str("{\"changes\":[");
    for (i, c) in changes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"n\":");
        out.push_str(&c.n.to_string());
        out.push_str(",\"id\":");
        out.push_str(&json_escape(&c.id));
        match c.op {
            1 => {
                out.push_str(",\"op\":\"put\",\"data\":");
                out.push_str(&json_escape(c.data.as_deref().unwrap_or("")));
            }
            2 => out.push_str(",\"op\":\"remove\""),
            _ => {}
        }
        out.push('}');
    }
    out.push_str("],\"last\":");
    out.push_str(&answer_last.to_string());
    out.push('}');
    (200, out)
}

// ---------------------------------------------------------------------------
// JSON.
// ---------------------------------------------------------------------------

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len()
            && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.i += 1;
        }
    }

    fn parse_object(&mut self) -> Result<HashMap<String, String>, ()> {
        self.ws();
        if self.b.get(self.i) != Some(&b'{') {
            return Err(());
        }
        self.i += 1;
        self.ws();
        let mut map = HashMap::new();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            self.ws();
            if self.i != self.b.len() {
                return Err(());
            }
            return Ok(map);
        }
        loop {
            self.ws();
            let k = self.parse_string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err(());
            }
            self.i += 1;
            self.ws();
            let v = self.parse_string()?;
            map.insert(k, v);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
        self.ws();
        if self.i != self.b.len() {
            return Err(());
        }
        Ok(map)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err(());
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or(())?;
            if c == b'"' {
                self.i += 1;
                break;
            }
            if c == b'\\' {
                self.i += 1;
                let e = *self.b.get(self.i).ok_or(())?;
                self.i += 1;
                match e {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'n' => out.push(10),
                    b'r' => out.push(13),
                    b't' => out.push(9),
                    b'u' => {
                        let u1 = self.hex4()?;
                        let cp: u32 = if (0xd800..=0xdbff).contains(&u1) {
                            if self.b.get(self.i) != Some(&b'\\') {
                                return Err(());
                            }
                            self.i += 1;
                            if self.b.get(self.i) != Some(&b'u') {
                                return Err(());
                            }
                            self.i += 1;
                            let u2 = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&u2) {
                                return Err(());
                            }
                            0x10000
                                + (((u1 as u32) - 0xd800) << 10)
                                + ((u2 as u32) - 0xdc00)
                        } else if (0xdc00..=0xdfff).contains(&u1) {
                            return Err(());
                        } else {
                            u1 as u32
                        };
                        let ch = char::from_u32(cp).ok_or(())?;
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    }
                    _ => return Err(()),
                }
            } else if c < 0x20 {
                return Err(());
            } else {
                out.push(c);
                self.i += 1;
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        let mut v = 0u16;
        for _ in 0..4 {
            let c = *self.b.get(self.i).ok_or(())?;
            self.i += 1;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(()),
            };
            v = (v << 4) | (d as u16);
        }
        Ok(v)
    }
}

fn parse_object(body: &[u8]) -> Result<HashMap<String, String>, ()> {
    if body.is_empty() {
        return Err(());
    }
    let mut p = JsonParser { b: body, i: 0 };
    p.parse_object()
}

fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                o.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

// ---------------------------------------------------------------------------
// HTTP.
// ---------------------------------------------------------------------------

struct Head {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    close: bool,
}

fn trim_eol(mut l: &[u8]) -> &[u8] {
    if l.ends_with(b"\n") {
        l = &l[..l.len() - 1];
    }
    if l.ends_with(b"\r") {
        l = &l[..l.len() - 1];
    }
    l
}

// Read one newline-terminated line without ever buffering more than `limit`
// bytes, so a hostile client cannot make us allocate without bound.
fn read_line_limited<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let mut take = 0usize;
        let mut found = false;
        {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                return Ok(total);
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                take = pos + 1;
                if total + take > limit {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                out.extend_from_slice(&available[..take]);
                found = true;
            } else {
                take = available.len();
                if total + take > limit {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
                }
                out.extend_from_slice(available);
            }
        }
        reader.consume(take);
        total += take;
        if found {
            return Ok(total);
        }
    }
}

fn read_head<R: BufRead>(reader: &mut R) -> Result<Option<Head>, u16> {
    let mut total = 0usize;
    let mut line: Vec<u8> = Vec::new();

    // Skip leading empty lines.
    loop {
        let n = match read_line_limited(reader, &mut line, MAX_HEADER - total) {
            Ok(n) => n,
            Err(_) => return Err(400),
        };
        if n == 0 {
            return Ok(None);
        }
        total += n;
        if total > MAX_HEADER {
            return Err(400);
        }
        if !trim_eol(&line).is_empty() {
            break;
        }
    }

    let first = match std::str::from_utf8(trim_eol(&line)) {
        Ok(s) => s,
        Err(_) => return Err(400),
    };
    let mut parts = first.split_whitespace();
    let method = match parts.next() {
        Some(s) => s.to_string(),
        None => return Err(400),
    };
    let target = match parts.next() {
        Some(s) => s.to_string(),
        None => return Err(400),
    };
    let version = match parts.next() {
        Some(s) => s.to_string(),
        None => return Err(400),
    };
    if parts.next().is_some() {
        return Err(400);
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let n = match read_line_limited(reader, &mut line, MAX_HEADER - total) {
            Ok(n) => n,
            Err(_) => return Err(400),
        };
        if n == 0 {
            return Err(400);
        }
        total += n;
        if total > MAX_HEADER {
            return Err(400);
        }
        let l = trim_eol(&line);
        if l.is_empty() {
            break;
        }
        let s = match std::str::from_utf8(l) {
            Ok(s) => s,
            Err(_) => return Err(400),
        };
        if let Some(c) = s.find(':') {
            let name = s[..c].trim().to_ascii_lowercase();
            let val = s[c + 1..].trim().to_string();
            headers.insert(name, val);
        } else {
            return Err(400);
        }
    }

    let (path, query) = match target.find('?') {
        Some(i) => (target[..i].to_string(), target[i + 1..].to_string()),
        None => (target.clone(), String::new()),
    };

    let conn = headers
        .get("connection")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let close = if version.eq_ignore_ascii_case("HTTP/1.0") {
        !conn.contains("keep-alive")
    } else if version.eq_ignore_ascii_case("HTTP/1.1") {
        conn.contains("close")
    } else {
        true
    };

    Ok(Some(Head {
        method,
        path,
        query,
        headers,
        close,
    }))
}

fn status_reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

fn send_json<W: Write>(w: &mut W, status: u16, body: &str, close: bool) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        status_reason(status),
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    w.write_all(head.as_bytes())?;
    w.write_all(body.as_bytes())?;
    w.flush()
}

fn error_json(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg)
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_cl(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<usize>().ok()
}

fn parse_query(q: &str) -> HashMap<&str, &str> {
    let mut m = HashMap::new();
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        match part.find('=') {
            Some(i) => {
                m.insert(&part[..i], &part[i + 1..]);
            }
            None => {
                m.insert(part, "");
            }
        }
    }
    m
}

fn dispatch(
    head: &Head,
    body: &[u8],
    shared: &Shared,
    wtx: &mpsc::Sender<Job>,
) -> (u16, String) {
    match head.path.as_str() {
        "/put" => {
            if head.method != "POST" {
                return (405, error_json("method not allowed"));
            }
            let map = match parse_object(body) {
                Ok(m) => m,
                Err(_) => return (400, error_json("malformed json")),
            };
            let id = match map.get("id") {
                Some(s) => s.clone(),
                None => return (400, error_json("missing id")),
            };
            let key = match map.get("key") {
                Some(s) => s.clone(),
                None => return (400, error_json("missing key")),
            };
            let data = match map.get("data") {
                Some(s) => s.clone(),
                None => return (400, error_json("missing data")),
            };
            if id.is_empty() || id.chars().count() > MAX_NAME_CHARS {
                return (400, error_json("bad id"));
            }
            if key.is_empty() || key.chars().count() > MAX_NAME_CHARS {
                return (400, error_json("bad key"));
            }
            if data.chars().count() > MAX_DATA_CHARS {
                return (413, error_json("data too long"));
            }
            let (tx, rx) = mpsc::channel();
            if wtx
                .send(Job {
                    req: OpReq::Put { id, data },
                    key,
                    reply: tx,
                })
                .is_err()
            {
                return (500, error_json("writer unavailable"));
            }
            match rx.recv() {
                Ok(Resp::Ok(n)) => (200, format!("{{\"n\":{}}}", n)),
                Ok(Resp::NotFound) => (404, error_json("not found")),
                Ok(Resp::Conflict) => (409, error_json("key conflict")),
                Ok(Resp::DiskFull) => (507, error_json("insufficient storage")),
                Err(_) => (500, error_json("internal")),
            }
        }
        "/remove" => {
            if head.method != "POST" {
                return (405, error_json("method not allowed"));
            }
            let map = match parse_object(body) {
                Ok(m) => m,
                Err(_) => return (400, error_json("malformed json")),
            };
            let id = match map.get("id") {
                Some(s) => s.clone(),
                None => return (400, error_json("missing id")),
            };
            let key = match map.get("key") {
                Some(s) => s.clone(),
                None => return (400, error_json("missing key")),
            };
            if id.is_empty() || id.chars().count() > MAX_NAME_CHARS {
                return (400, error_json("bad id"));
            }
            if key.is_empty() || key.chars().count() > MAX_NAME_CHARS {
                return (400, error_json("bad key"));
            }
            let (tx, rx) = mpsc::channel();
            if wtx
                .send(Job {
                    req: OpReq::Remove { id },
                    key,
                    reply: tx,
                })
                .is_err()
            {
                return (500, error_json("writer unavailable"));
            }
            match rx.recv() {
                Ok(Resp::Ok(n)) => (200, format!("{{\"n\":{}}}", n)),
                Ok(Resp::NotFound) => (404, error_json("not found")),
                Ok(Resp::Conflict) => (409, error_json("key conflict")),
                Ok(Resp::DiskFull) => (507, error_json("insufficient storage")),
                Err(_) => (500, error_json("internal")),
            }
        }
        "/since" => {
            if head.method != "GET" {
                return (405, error_json("method not allowed"));
            }
            let q = parse_query(&head.query);
            let n = match q.get("n").and_then(|v| parse_u64(*v)) {
                Some(v) => v,
                None => return (400, error_json("missing or bad n")),
            };
            let limit = match q.get("limit") {
                None => 100u64,
                Some(v) => match parse_u64(*v) {
                    Some(x) if (1..=1000).contains(&x) => x,
                    _ => return (400, error_json("bad limit")),
                },
            };
            let wait_ms = match q.get("wait_ms") {
                None => 0u64,
                Some(v) => match parse_u64(*v) {
                    Some(x) if x <= 30000 => x,
                    _ => return (400, error_json("bad wait_ms")),
                },
            };
            handle_since(shared, n, limit, wait_ms)
        }
        _ => (404, error_json("not found")),
    }
}

fn handle_conn(stream: TcpStream, shared: Arc<Shared>, wtx: mpsc::Sender<Job>) {
    let _ = stream.set_nodelay(true);
    // Reclaim threads from clients that never speak, but leave idle keep-alive
    // connections alone long enough not to surprise a slow test harness.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));

    // Use one file descriptor per connection: both the buffered reader and the
    // writer borrow the same socket (`&TcpStream` implements Read and Write).
    let mut reader = BufReader::with_capacity(64 * 1024, &stream);
    let mut writer = &stream;

    loop {
        let head = match read_head(&mut reader) {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(code) => {
                let _ = send_json(&mut writer, code, &error_json("bad request"), true);
                break;
            }
        };

        let cl = match head.headers.get("content-length") {
            None => 0usize,
            Some(v) => match parse_cl(v) {
                Some(n) => n,
                None => {
                    let _ = send_json(&mut writer, 400, &error_json("bad content-length"), true);
                    break;
                }
            },
        };
        if cl > MAX_BODY {
            let _ = send_json(&mut writer, 413, &error_json("body too large"), true);
            break;
        }
        if head.headers.contains_key("transfer-encoding") {
            let _ = send_json(&mut writer, 400, &error_json("chunked unsupported"), true);
            break;
        }

        if let Some(exp) = head.headers.get("expect") {
            if exp.eq_ignore_ascii_case("100-continue") {
                if writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
                    break;
                }
                if writer.flush().is_err() {
                    break;
                }
            }
        }

        let mut body = vec![0u8; cl];
        if cl > 0 && reader.read_exact(&mut body).is_err() {
            break;
        }

        let (status, resp_body) = dispatch(&head, &body, &shared, &wtx);
        let close = head.close || status == 400 || status == 413 || status == 500;
        if send_json(&mut writer, status, &resp_body, close).is_err() {
            break;
        }
        if close {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn bind_retry(addr: &str, timeout: Duration) -> io::Result<TcpListener> {
    let start = Instant::now();
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return Ok(l),
            Err(e) => {
                if start.elapsed() >= timeout {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn main() {
    let data_dir = env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    let port = env::var("PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8080);

    let shared = match open_and_scan(&data_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("cannot open data dir: {}", e);
            std::process::exit(1);
        }
    };

    let (wtx, wrx) = mpsc::channel::<Job>();
    {
        let sh = Arc::clone(&shared);
        let _ = thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || writer_loop(sh, wrx));
    }

    let addr = format!("127.0.0.1:{}", port);
    let listener = match bind_retry(&addr, Duration::from_secs(10)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind {}: {}", addr, e);
            std::process::exit(1);
        }
    };

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let sh = Arc::clone(&shared);
                let tx = wtx.clone();
                let _ = thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || handle_conn(stream, sh, tx));
            }
            Err(_) => {
                // e.g. transient fd exhaustion: back off instead of spinning.
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        }
    }
}

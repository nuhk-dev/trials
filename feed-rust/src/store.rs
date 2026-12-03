//! Append-only change log with group commit.
//!
//! File `feed.log` holds records back to back:
//!   magic u32 | body_len u32 | crc32(body) u32 | body
//!   body = n u64 | op u8 | key_len u16 | id_len u16 | data_len u32 | key | id | data
//! All integers little endian. Memory holds only the file offset of each record
//! and two hash maps (key hash -> n, id hash -> latest n); names are verified
//! against the record on disk, and true hash collisions go to an exact overflow map.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, BufReader, ErrorKind, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const OP_PUT: u8 = 1;
pub const OP_REMOVE: u8 = 2;

const MAGIC: u32 = 0x4b48_554e;
const HEADER: usize = 12;
const FIXED: usize = 17;
const MAX_REC_BODY: usize = 1 << 20;
const MAX_BATCH: usize = 512;
/// Rough cap on record bytes per /since answer, to keep memory small.
const READ_CAP: u64 = 1 << 20;

pub struct Record {
    pub n: u64,
    pub op: u8,
    pub key: String,
    pub id: String,
    pub data: String,
}

struct State {
    /// offsets[i] = file offset of record n = i + 1 (includes not-yet-durable records).
    offsets: Vec<u64>,
    /// End of the last record in `offsets`.
    end_len: u64,
    /// Highest number that has been fsynced; readers never see beyond it.
    durable_last: u64,
}

impl State {
    fn span(&self, n: u64) -> Option<(u64, u64)> {
        if n == 0 || n > self.offsets.len() as u64 {
            return None;
        }
        let i = (n - 1) as usize;
        let start = self.offsets[i];
        let end = if i + 1 < self.offsets.len() {
            self.offsets[i + 1]
        } else {
            self.end_len
        };
        Some((start, end))
    }
}

pub struct Shared {
    state: Mutex<State>,
    cond: Condvar,
    file: File,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_span(&self, start: u64, end: u64) -> io::Result<Record> {
        if end < start {
            return Err(io::Error::new(ErrorKind::InvalidData, "bad span"));
        }
        let len = (end - start) as usize;
        if len < HEADER + FIXED || len > HEADER + MAX_REC_BODY {
            return Err(io::Error::new(ErrorKind::InvalidData, "bad record length"));
        }
        let mut buf = vec![0u8; len];
        self.file.read_exact_at(&mut buf, start)?;
        parse_record(&buf).ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad record"))
    }

    fn read_n(&self, n: u64) -> io::Result<Record> {
        let span = self.lock().span(n);
        match span {
            Some((s, e)) => self.read_span(s, e),
            None => Err(io::Error::new(ErrorKind::InvalidInput, "no such record")),
        }
    }
}

fn encode(n: u64, op: u8, key: &str, id: &str, data: &str) -> Vec<u8> {
    let body_len = FIXED + key.len() + id.len() + data.len();
    let mut buf = Vec::with_capacity(HEADER + body_len);
    buf.extend_from_slice(&MAGIC.to_le_bytes());
    buf.extend_from_slice(&(body_len as u32).to_le_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&n.to_le_bytes());
    buf.push(op);
    buf.extend_from_slice(&(key.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(id.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(id.as_bytes());
    buf.extend_from_slice(data.as_bytes());
    let crc = crc32fast::hash(&buf[HEADER..]);
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn decode_body(b: &[u8]) -> Option<Record> {
    if b.len() < FIXED {
        return None;
    }
    let n = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let op = b[8];
    if op != OP_PUT && op != OP_REMOVE {
        return None;
    }
    let kl = u16::from_le_bytes([b[9], b[10]]) as usize;
    let il = u16::from_le_bytes([b[11], b[12]]) as usize;
    let dl = u32::from_le_bytes([b[13], b[14], b[15], b[16]]) as usize;
    if FIXED + kl + il + dl != b.len() {
        return None;
    }
    let k = &b[FIXED..FIXED + kl];
    let i = &b[FIXED + kl..FIXED + kl + il];
    let d = &b[FIXED + kl + il..];
    Some(Record {
        n,
        op,
        key: String::from_utf8(k.to_vec()).ok()?,
        id: String::from_utf8(i.to_vec()).ok()?,
        data: String::from_utf8(d.to_vec()).ok()?,
    })
}

fn parse_record(buf: &[u8]) -> Option<Record> {
    if buf.len() < HEADER + FIXED {
        return None;
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let blen = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if magic != MAGIC || blen != buf.len() - HEADER {
        return None;
    }
    decode_body(&buf[HEADER..])
}

fn hash_str(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => return Ok(false),
            Ok(k) => got += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Keys,
    Ids,
}

#[derive(Clone, Copy)]
enum Loc {
    Primary(u64),
    Overflow,
}

enum Undo {
    Primary(Which, u64, Option<u64>),
    Overflow(Which, String, Option<u64>),
}

#[derive(Default)]
struct NameMap {
    primary: HashMap<u64, u64>,
    overflow: HashMap<String, u64>,
}

#[derive(Clone, Copy)]
pub enum Reply {
    Ok(u64),
    NotFound,
    Conflict,
    Full,
    Error,
}

pub struct WriteReq {
    pub op: u8,
    pub id: String,
    pub key: String,
    pub data: String,
    pub reply: mpsc::Sender<Reply>,
}

pub struct Writer {
    shared: Arc<Shared>,
    keys: NameMap,
    ids: NameMap,
    next_n: u64,
    cur_len: u64,
    pending_truncate: Option<u64>,
}

impl Writer {
    fn map(&mut self, w: Which) -> &mut NameMap {
        match w {
            Which::Keys => &mut self.keys,
            Which::Ids => &mut self.ids,
        }
    }

    fn map_ref(&self, w: Which) -> &NameMap {
        match w {
            Which::Keys => &self.keys,
            Which::Ids => &self.ids,
        }
    }

    /// Finds the record number stored for `name`, and where an update should go.
    fn lookup(&self, w: Which, name: &str) -> io::Result<(Option<u64>, Loc)> {
        let m = self.map_ref(w);
        if let Some(&n) = m.overflow.get(name) {
            return Ok((Some(n), Loc::Overflow));
        }
        let h = hash_str(name);
        match m.primary.get(&h) {
            None => Ok((None, Loc::Primary(h))),
            Some(&n) => {
                let rec = self.shared.read_n(n)?;
                let field = if w == Which::Keys { &rec.key } else { &rec.id };
                if field.as_str() == name {
                    Ok((Some(n), Loc::Primary(h)))
                } else {
                    Ok((None, Loc::Overflow))
                }
            }
        }
    }

    fn set(&mut self, w: Which, name: &str, loc: Loc, n: u64, undo: Option<&mut Vec<Undo>>) {
        match loc {
            Loc::Primary(h) => {
                let prev = self.map(w).primary.insert(h, n);
                if let Some(u) = undo {
                    u.push(Undo::Primary(w, h, prev));
                }
            }
            Loc::Overflow => {
                let prev = self.map(w).overflow.insert(name.to_string(), n);
                if let Some(u) = undo {
                    u.push(Undo::Overflow(w, name.to_string(), prev));
                }
            }
        }
    }

    fn rollback(&mut self, undo: Vec<Undo>) {
        for u in undo.into_iter().rev() {
            match u {
                Undo::Primary(w, h, prev) => {
                    let m = self.map(w);
                    match prev {
                        Some(p) => {
                            m.primary.insert(h, p);
                        }
                        None => {
                            m.primary.remove(&h);
                        }
                    }
                }
                Undo::Overflow(w, k, prev) => {
                    let m = self.map(w);
                    match prev {
                        Some(p) => {
                            m.overflow.insert(k, p);
                        }
                        None => {
                            m.overflow.remove(&k);
                        }
                    }
                }
            }
        }
    }

    fn truncate_to(&mut self, len: u64) {
        match self.shared.file.set_len(len) {
            Ok(()) => {
                let _ = self.shared.file.sync_data();
                self.pending_truncate = None;
            }
            Err(_) => self.pending_truncate = Some(len),
        }
    }

    fn register_scanned(&mut self, pos: u64, len: u64, rec: &Record) -> io::Result<()> {
        let (_, kloc) = self.lookup(Which::Keys, &rec.key)?;
        let (_, iloc) = self.lookup(Which::Ids, &rec.id)?;
        {
            let mut st = self.shared.lock();
            st.offsets.push(pos);
            st.end_len = pos + len;
        }
        self.set(Which::Keys, &rec.key, kloc, rec.n, None);
        self.set(Which::Ids, &rec.id, iloc, rec.n, None);
        self.next_n = rec.n + 1;
        self.cur_len = pos + len;
        Ok(())
    }

    pub fn run(mut self, rx: mpsc::Receiver<WriteReq>) {
        while let Ok(first) = rx.recv() {
            let mut batch = vec![first];
            while batch.len() < MAX_BATCH {
                match rx.try_recv() {
                    Ok(r) => batch.push(r),
                    Err(_) => break,
                }
            }
            self.process(batch);
        }
    }

    fn process(&mut self, batch: Vec<WriteReq>) {
        let base = self.next_n - 1;
        let start_len = self.cur_len;
        let mut undo: Vec<Undo> = Vec::new();
        // (reply, depends on a record written in this batch)
        let mut results: Vec<(Reply, bool)> = Vec::with_capacity(batch.len());
        for req in &batch {
            let r = match self.apply(req, base, &mut undo) {
                Ok(r) => r,
                Err(_) => (Reply::Error, false),
            };
            results.push(r);
        }
        if self.next_n - 1 > base {
            if self.shared.file.sync_data().is_ok() {
                let last = self.next_n - 1;
                {
                    let mut st = self.shared.lock();
                    st.durable_last = last;
                }
                self.shared.cond.notify_all();
            } else {
                // Nothing of this batch is known to be on disk: undo it all.
                self.rollback(undo);
                {
                    let mut st = self.shared.lock();
                    st.offsets.truncate(base as usize);
                    st.end_len = start_len;
                }
                self.next_n = base + 1;
                self.cur_len = start_len;
                self.truncate_to(start_len);
                for r in results.iter_mut() {
                    if r.1 {
                        r.0 = Reply::Full;
                    }
                }
            }
        }
        for (req, (rep, _)) in batch.iter().zip(results) {
            let _ = req.reply.send(rep);
        }
    }

    fn apply(&mut self, req: &WriteReq, base: u64, undo: &mut Vec<Undo>) -> io::Result<(Reply, bool)> {
        let (kn, kloc) = self.lookup(Which::Keys, &req.key)?;
        if let Some(n) = kn {
            let rec = self.shared.read_n(n)?;
            let same = rec.op == req.op && rec.id == req.id && rec.data == req.data;
            let reply = if same { Reply::Ok(n) } else { Reply::Conflict };
            return Ok((reply, n > base));
        }
        let (inn, iloc) = self.lookup(Which::Ids, &req.id)?;
        if req.op == OP_REMOVE {
            let exists = match inn {
                Some(n) => self.shared.read_n(n)?.op == OP_PUT,
                None => false,
            };
            if !exists {
                return Ok((Reply::NotFound, inn.map_or(false, |n| n > base)));
            }
        }
        if let Some(t) = self.pending_truncate {
            if self.shared.file.set_len(t).is_err() {
                return Ok((Reply::Full, false));
            }
            self.pending_truncate = None;
        }
        let n = self.next_n;
        let buf = encode(n, req.op, &req.key, &req.id, &req.data);
        let pos = self.cur_len;
        if self.shared.file.write_all_at(&buf, pos).is_err() {
            self.truncate_to(pos);
            return Ok((Reply::Full, false));
        }
        let end = pos + buf.len() as u64;
        {
            let mut st = self.shared.lock();
            st.offsets.push(pos);
            st.end_len = end;
        }
        self.cur_len = end;
        self.next_n = n + 1;
        self.set(Which::Keys, &req.key, kloc, n, Some(&mut *undo));
        self.set(Which::Ids, &req.id, iloc, n, Some(&mut *undo));
        Ok((Reply::Ok(n), true))
    }
}

pub fn open(dir: &Path) -> io::Result<(Arc<Shared>, Writer)> {
    let path = dir.join("feed.log");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            offsets: Vec::new(),
            end_len: 0,
            durable_last: 0,
        }),
        cond: Condvar::new(),
        file,
    });
    let mut w = Writer {
        shared: shared.clone(),
        keys: NameMap::default(),
        ids: NameMap::default(),
        next_n: 1,
        cur_len: 0,
        pending_truncate: None,
    };

    let mut reader = BufReader::with_capacity(1 << 20, File::open(&path)?);
    let mut pos = 0u64;
    loop {
        let mut hdr = [0u8; HEADER];
        if !read_full(&mut reader, &mut hdr)? {
            break;
        }
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let blen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if magic != MAGIC || blen < FIXED || blen > MAX_REC_BODY {
            break;
        }
        let mut body = vec![0u8; blen];
        if !read_full(&mut reader, &mut body)? {
            break;
        }
        if crc32fast::hash(&body) != crc {
            break;
        }
        let rec = match decode_body(&body) {
            Some(r) if r.n == w.next_n => r,
            _ => break,
        };
        let len = (HEADER + blen) as u64;
        w.register_scanned(pos, len, &rec)?;
        pos += len;
    }
    drop(reader);

    // Drop any torn or unfinished tail, and make what survived durable before
    // anyone can read it.
    let file_len = shared.file.metadata()?.len();
    if file_len > pos {
        w.truncate_to(pos);
    }
    let _ = shared.file.sync_data();
    {
        let mut st = shared.lock();
        st.durable_last = w.next_n - 1;
    }
    Ok((shared, w))
}

pub enum SinceErr {
    Gone,
    Io,
}

/// Changes numbered above `n`, at most `limit`, waiting up to `wait_ms` for one.
pub fn since(shared: &Shared, n: u64, limit: u64, wait_ms: u64) -> Result<(Vec<Record>, u64), SinceErr> {
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let mut st = shared.lock();
    if n > st.durable_last {
        return Err(SinceErr::Gone);
    }
    while st.durable_last <= n {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        st = match shared.cond.wait_timeout(st, deadline - now) {
            Ok((g, _)) => g,
            Err(e) => e.into_inner().0,
        };
    }
    let last = st.durable_last;
    let hi = last.min(n.saturating_add(limit));
    let mut spans: Vec<(u64, u64)> = Vec::new();
    let mut m = n + 1;
    while m <= hi {
        match st.span(m) {
            Some(sp) => spans.push(sp),
            None => break,
        }
        m += 1;
    }
    drop(st);

    let mut out = Vec::with_capacity(spans.len());
    let mut total = 0u64;
    for (s, e) in spans {
        let len = e.saturating_sub(s);
        if !out.is_empty() && total + len > READ_CAP {
            break;
        }
        total += len;
        out.push(shared.read_span(s, e).map_err(|_| SinceErr::Io)?);
    }
    Ok((out, last))
}

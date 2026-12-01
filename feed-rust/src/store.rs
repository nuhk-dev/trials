// Append-only change log plus a durable hash index.
//
// feed.log : framed records (data records and commit markers), each with a CRC.
// index.dat: framed hash entries (key -> record, id -> latest record), append only.
//
// A batch of writes is committed by (1) appending the data records to feed.log,
// (2) appending the index entries and fsyncing index.dat, (3) appending a commit
// marker to feed.log and fsyncing feed.log.  Only then is the batch published.
// On startup the last valid commit marker decides what is committed; anything
// after it is truncated.  The index is validated and rebuilt from the log if
// necessary, so it is a cache that can never make us lose a change.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::io::{BufReader, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const KEY_KIND: u8 = 1;
pub const ID_KIND: u8 = 2;
const DATA_REC: u8 = 0;
const COMMIT_REC: u8 = 1;

pub const CHECKPOINT_EVERY: u64 = 256;
const BUCKETS: usize = 1 << 20;
const BUCKET_MASK: usize = BUCKETS - 1;
const MAX_PAYLOAD: usize = 1_000_000;
const MAX_IDX_PAYLOAD: usize = 1_000;
const MAX_BATCH: usize = 64;
const WRITE_CHUNK: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Hashing / checksums
// ---------------------------------------------------------------------------

pub struct Fnv(u64);

impl Fnv {
    pub fn new() -> Self {
        Fnv(0xcbf29ce484222325)
    }
    pub fn byte(&mut self, b: u8) {
        self.0 ^= b as u64;
        self.0 = self.0.wrapping_mul(0x100000001b3);
    }
    pub fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.byte(x);
        }
    }
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    pub fn finish(&self) -> u64 {
        self.0
    }
}

pub fn hash_str(s: &str) -> u64 {
    let mut h = Fnv::new();
    h.bytes(s.as_bytes());
    h.finish()
}

/// Fingerprint of the parts of a request that must match on a retry.
pub fn fingerprint(op: u8, id: &str, data: &str) -> u64 {
    let mut h = Fnv::new();
    h.byte(op);
    h.u32(id.len() as u32);
    h.bytes(id.as_bytes());
    h.u32(data.len() as u32);
    h.bytes(data.as_bytes());
    h.finish()
}

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB88320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = make_crc_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC_TABLE[idx];
    }
    !crc
}

// ---------------------------------------------------------------------------
// Small byte helpers
// ---------------------------------------------------------------------------

fn rd_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn rd_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn append_framed(buf: &mut Vec<u8>, payload: &[u8]) {
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&crc32(payload).to_le_bytes());
    buf.extend_from_slice(payload);
}

fn data_payload(n: u64, op: u8, id: &str, key: &str, fp: u64, data: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + 8 + 1 + 4 + id.len() + 4 + key.len() + 8 + 4 + data.len());
    p.push(DATA_REC);
    p.extend_from_slice(&n.to_le_bytes());
    p.push(op);
    p.extend_from_slice(&(id.len() as u32).to_le_bytes());
    p.extend_from_slice(id.as_bytes());
    p.extend_from_slice(&(key.len() as u32).to_le_bytes());
    p.extend_from_slice(key.as_bytes());
    p.extend_from_slice(&fp.to_le_bytes());
    p.extend_from_slice(&(data.len() as u32).to_le_bytes());
    p.extend_from_slice(data.as_bytes());
    p
}

fn commit_payload(committed_n: u64, index_end: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(17);
    p.push(COMMIT_REC);
    p.extend_from_slice(&committed_n.to_le_bytes());
    p.extend_from_slice(&index_end.to_le_bytes());
    p
}

fn idx_payload(kind: u8, hash: u64, n: u64, log_offset: u64, next: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(33);
    p.push(kind);
    p.extend_from_slice(&hash.to_le_bytes());
    p.extend_from_slice(&n.to_le_bytes());
    p.extend_from_slice(&log_offset.to_le_bytes());
    p.extend_from_slice(&next.to_le_bytes());
    p
}

// ---------------------------------------------------------------------------
// Record parsing
// ---------------------------------------------------------------------------

pub enum Rec {
    Data {
        n: u64,
        op: u8,
        id: String,
        key: String,
        fp: u64,
        data: String,
    },
    Commit {
        committed_n: u64,
        index_end: u64,
    },
}

struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn u8(&mut self) -> Option<u8> {
        if self.i >= self.b.len() {
            return None;
        }
        let v = self.b[self.i];
        self.i += 1;
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.bytes(4)?;
        Some(rd_u32(s))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.bytes(8)?;
        Some(rd_u64(s))
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.i.checked_add(n)?;
        if end > self.b.len() {
            return None;
        }
        let s = &self.b[self.i..end];
        self.i = end;
        Some(s)
    }
    fn str(&mut self, n: usize) -> Option<&'a str> {
        let s = self.bytes(n)?;
        std::str::from_utf8(s).ok()
    }
}

fn parse_payload(b: &[u8]) -> Option<Rec> {
    let mut c = Cur { b, i: 0 };
    let t = c.u8()?;
    match t {
        DATA_REC => {
            let n = c.u64()?;
            let op = c.u8()?;
            if op > 1 {
                return None;
            }
            let il = c.u32()? as usize;
            let id = c.str(il)?.to_string();
            let kl = c.u32()? as usize;
            let key = c.str(kl)?.to_string();
            let fp = c.u64()?;
            let dl = c.u32()? as usize;
            let data = c.str(dl)?.to_string();
            if c.i != b.len() {
                return None;
            }
            Some(Rec::Data {
                n,
                op,
                id,
                key,
                fp,
                data,
            })
        }
        COMMIT_REC => {
            let committed_n = c.u64()?;
            let index_end = c.u64()?;
            if c.i != b.len() {
                return None;
            }
            Some(Rec::Commit {
                committed_n,
                index_end,
            })
        }
        _ => None,
    }
}

struct IdxEntry {
    kind: u8,
    hash: u64,
    n: u64,
    log_offset: u64,
    next: u64,
}

fn parse_idx(b: &[u8]) -> Option<IdxEntry> {
    let mut c = Cur { b, i: 0 };
    let kind = c.u8()?;
    let hash = c.u64()?;
    let n = c.u64()?;
    let log_offset = c.u64()?;
    let next = c.u64()?;
    if c.i != b.len() {
        return None;
    }
    Some(IdxEntry {
        kind,
        hash,
        n,
        log_offset,
        next,
    })
}

// ---------------------------------------------------------------------------
// Positional file I/O
// ---------------------------------------------------------------------------

fn read_full_at(f: &File, buf: &mut [u8], mut off: u64) -> io::Result<bool> {
    let mut done = 0usize;
    while done < buf.len() {
        match f.read_at(&mut buf[done..], off) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                done += n;
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn write_full_at(f: &File, buf: &[u8], mut off: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        match f.write_at(&buf[done..], off) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ))
            }
            Ok(n) => {
                done += n;
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn bad_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Read and validate one framed log record.  Ok(None) means EOF or a short tail.
fn read_log_rec(f: &File, off: u64, file_len: u64) -> io::Result<Option<(Rec, u64)>> {
    let hdr_end = match off.checked_add(8) {
        Some(x) => x,
        None => return Ok(None),
    };
    if hdr_end > file_len {
        return Ok(None);
    }
    let mut hdr = [0u8; 8];
    if !read_full_at(f, &mut hdr, off)? {
        return Ok(None);
    }
    let len = rd_u32(&hdr[0..4]) as usize;
    let crc = rd_u32(&hdr[4..8]);
    if len > MAX_PAYLOAD {
        return Err(bad_data("record too large"));
    }
    let end = match hdr_end.checked_add(len as u64) {
        Some(x) => x,
        None => return Ok(None),
    };
    if end > file_len {
        return Ok(None);
    }
    let mut p = vec![0u8; len];
    if !read_full_at(f, &mut p, hdr_end)? {
        return Ok(None);
    }
    if crc32(&p) != crc {
        return Err(bad_data("record checksum mismatch"));
    }
    match parse_payload(&p) {
        Some(r) => Ok(Some((r, end))),
        None => Err(bad_data("malformed record")),
    }
}

fn read_idx(f: &File, off: u64, end: u64) -> io::Result<Option<IdxEntry>> {
    let hdr_end = match off.checked_add(8) {
        Some(x) => x,
        None => return Err(bad_data("bad index offset")),
    };
    if hdr_end > end {
        return Err(bad_data("bad index offset"));
    }
    let mut hdr = [0u8; 8];
    if !read_full_at(f, &mut hdr, off)? {
        return Err(bad_data("short index entry"));
    }
    let len = rd_u32(&hdr[0..4]) as usize;
    let crc = rd_u32(&hdr[4..8]);
    if len > MAX_IDX_PAYLOAD {
        return Err(bad_data("index entry too large"));
    }
    let e = match hdr_end.checked_add(len as u64) {
        Some(x) => x,
        None => return Err(bad_data("bad index entry")),
    };
    if e > end {
        return Err(bad_data("bad index entry"));
    }
    let mut p = vec![0u8; len];
    if !read_full_at(f, &mut p, hdr_end)? {
        return Err(bad_data("short index entry"));
    }
    if crc32(&p) != crc {
        return Err(bad_data("index checksum mismatch"));
    }
    parse_idx(&p)
        .map(Some)
        .ok_or_else(|| bad_data("malformed index entry"))
}

fn is_storage_full(e: &io::Error) -> bool {
    // ENOSPC, EFBIG, EDQUOT (macOS 69, Linux 122)
    matches!(e.raw_os_error(), Some(28) | Some(27) | Some(69) | Some(122))
}

fn read_exact_soft<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut done = 0usize;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Sequential (buffered) scan of the log, reusing one payload buffer.
/// Stops cleanly at a short or bad tail.  Returns true only if every byte up
/// to `file_len` was a complete, checksum-valid frame.
fn scan_frames<F>(path: &Path, file_len: u64, mut f: F) -> io::Result<bool>
where
    F: FnMut(u64, u64, &[u8]) -> io::Result<bool>,
{
    let file = File::open(path)?;
    let mut r = BufReader::with_capacity(1 << 20, file);
    let mut off = 0u64;
    let mut p: Vec<u8> = Vec::new();
    while off < file_len {
        let mut hdr = [0u8; 8];
        if !read_exact_soft(&mut r, &mut hdr)? {
            return Ok(false);
        }
        let len = rd_u32(&hdr[0..4]) as usize;
        let crc = rd_u32(&hdr[4..8]);
        if len > MAX_PAYLOAD {
            return Ok(false);
        }
        let end = match off
            .checked_add(8)
            .and_then(|x| x.checked_add(len as u64))
        {
            Some(x) => x,
            None => return Ok(false),
        };
        if end > file_len {
            return Ok(false);
        }
        p.resize(len, 0);
        if !read_exact_soft(&mut r, &mut p)? {
            return Ok(false);
        }
        if crc32(&p) != crc {
            return Ok(false);
        }
        if !f(off, end, &p)? {
            return Ok(false);
        }
        off = end;
    }
    Ok(true)
}

enum ScanRec {
    Data { n: u64 },
    Commit { committed_n: u64, index_end: u64 },
}

/// Validate a record without allocating its strings.
fn parse_scan(b: &[u8]) -> Option<ScanRec> {
    let mut c = Cur { b, i: 0 };
    match c.u8()? {
        DATA_REC => {
            let n = c.u64()?;
            let op = c.u8()?;
            if op > 1 {
                return None;
            }
            let il = c.u32()? as usize;
            c.bytes(il)?;
            let kl = c.u32()? as usize;
            c.bytes(kl)?;
            c.u64()?;
            let dl = c.u32()? as usize;
            c.bytes(dl)?;
            if c.i != b.len() {
                return None;
            }
            Some(ScanRec::Data { n })
        }
        COMMIT_REC => {
            let committed_n = c.u64()?;
            let index_end = c.u64()?;
            if c.i != b.len() {
                return None;
            }
            Some(ScanRec::Commit {
                committed_n,
                index_end,
            })
        }
        _ => None,
    }
}

/// Borrow the id and key out of a data record (no allocation).
fn parse_data_ref(b: &[u8]) -> Option<(u64, &str, &str)> {
    let mut c = Cur { b, i: 0 };
    if c.u8()? != DATA_REC {
        return None;
    }
    let n = c.u64()?;
    let op = c.u8()?;
    if op > 1 {
        return None;
    }
    let il = c.u32()? as usize;
    let id = c.str(il)?;
    let kl = c.u32()? as usize;
    let key = c.str(kl)?;
    c.u64()?;
    let dl = c.u32()? as usize;
    c.bytes(dl)?;
    if c.i != b.len() {
        return None;
    }
    Some((n, id, key))
}

struct LogScan {
    committed: u64,
    marker_end: u64,
    index_end: u64,
    checkpoints: Vec<u64>,
}

fn scan_log(path: &Path, file_len: u64) -> io::Result<LogScan> {
    let mut expected = 1u64;
    let mut marker_end = 0u64;
    let mut committed = 0u64;
    let mut index_end = 0u64;
    let mut checkpoints: Vec<u64> = Vec::new();
    scan_frames(path, file_len, |off, end, p| {
        match parse_scan(p) {
            Some(ScanRec::Data { n }) => {
                if n != expected {
                    return Ok(false);
                }
                if (n - 1) % CHECKPOINT_EVERY == 0 {
                    checkpoints.push(off);
                }
                expected += 1;
            }
            Some(ScanRec::Commit {
                committed_n,
                index_end: ie,
            }) => {
                if committed_n != expected - 1 {
                    return Ok(false);
                }
                marker_end = end;
                committed = committed_n;
                index_end = ie;
            }
            None => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(LogScan {
        committed,
        marker_end,
        index_end,
        checkpoints,
    })
}

fn scan_index_seq(path: &Path, end: u64, heads: &mut [u64]) -> io::Result<bool> {
    let file = File::open(path)?;
    let mut r = BufReader::with_capacity(1 << 20, file);
    let mut off = 0u64;
    let mut p: Vec<u8> = Vec::new();
    while off < end {
        let mut hdr = [0u8; 8];
        if !read_exact_soft(&mut r, &mut hdr)? {
            return Ok(false);
        }
        let len = rd_u32(&hdr[0..4]) as usize;
        let crc = rd_u32(&hdr[4..8]);
        if len > MAX_IDX_PAYLOAD {
            return Ok(false);
        }
        let e = match off.checked_add(8).and_then(|x| x.checked_add(len as u64)) {
            Some(x) => x,
            None => return Ok(false),
        };
        if e > end {
            return Ok(false);
        }
        p.resize(len, 0);
        if !read_exact_soft(&mut r, &mut p)? {
            return Ok(false);
        }
        if crc32(&p) != crc {
            return Ok(false);
        }
        let ent = match parse_idx(&p) {
            Some(x) => x,
            None => return Ok(false),
        };
        if ent.kind != KEY_KIND && ent.kind != ID_KIND {
            return Ok(false);
        }
        heads[(ent.hash as usize) & BUCKET_MASK] = off + 1;
        off = e;
    }
    Ok(off == end)
}

// ---------------------------------------------------------------------------
// Shared read-side state
// ---------------------------------------------------------------------------

pub struct FeedState {
    pub committed: u64,
    pub checkpoints: Vec<u64>,
}

pub struct Shared {
    pub state: Mutex<FeedState>,
    pub cv: Condvar,
}

impl Shared {
    fn new(committed: u64, checkpoints: Vec<u64>) -> Self {
        Shared {
            state: Mutex::new(FeedState {
                committed,
                checkpoints,
            }),
            cv: Condvar::new(),
        }
    }

    /// Wait until the feed is past `n`, or `wait_ms` elapses.
    /// Returns None when `n` is above the current head (caller answers 410).
    pub fn wait_snapshot(&self, n: u64, wait_ms: u64) -> Option<u64> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if n > st.committed {
            return None;
        }
        if st.committed > n || wait_ms == 0 {
            return Some(st.committed);
        }
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Some(st.committed);
            }
            let dur = deadline - now;
            match self.cv.wait_timeout(st, dur) {
                Ok((g, _)) => st = g,
                Err(e) => {
                    let (g, _) = e.into_inner();
                    st = g;
                }
            }
            if st.committed > n {
                return Some(st.committed);
            }
        }
    }

    /// (offset of the first record in the block, number of that record)
    pub fn checkpoint(&self, block: usize) -> Option<(u64, u64)> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.checkpoints
            .get(block)
            .map(|&off| (off, block as u64 * CHECKPOINT_EVERY + 1))
    }
}

pub struct Change {
    pub n: u64,
    pub op: u8,
    pub id: String,
    pub data: String,
}

/// Walk committed log records from `from_n` through `to_n`, calling `f` for each.
pub fn scan_from<F>(
    log: &File,
    start_off: u64,
    start_n: u64,
    from_n: u64,
    to_n: u64,
    mut f: F,
) -> io::Result<()>
where
    F: FnMut(Change) -> io::Result<()>,
{
    let mut off = start_off;
    let mut cur = start_n;
    while cur < from_n {
        let (rec, next) = match read_log_rec(log, off, u64::MAX)? {
            Some(x) => x,
            None => return Ok(()),
        };
        off = next;
        if let Rec::Data { n, .. } = rec {
            if n != cur {
                return Err(bad_data("non-contiguous feed"));
            }
            cur += 1;
        }
    }
    while cur <= to_n {
        let (rec, next) = match read_log_rec(log, off, u64::MAX)? {
            Some(x) => x,
            None => return Ok(()),
        };
        off = next;
        if let Rec::Data { n, op, id, data, .. } = rec {
            if n != cur {
                return Err(bad_data("non-contiguous feed"));
            }
            f(Change { n, op, id, data })?;
            cur += 1;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

pub enum Out {
    Ok(u64),
    Conflict,
    NotFound,
    Full,
    Error,
}

pub struct WriteReq {
    pub op: u8,
    pub id: String,
    pub key: String,
    pub data: String,
    pub resp: mpsc::SyncSender<Out>,
}

struct Pending {
    n: u64,
    idx: usize,
}

enum KeyLookup {
    Found(u64),
    Conflict,
    NotFound,
}

pub struct Store {
    log_write: File,
    log_read: File,
    index_write: File,
    index_read: File,
    log_file_end: u64,
    index_end: u64,
    committed_n: u64,
    heads: Vec<u64>,
}

fn rebuild_index(log_path: &Path, log_end: u64, idx: &File, heads: &mut [u64]) -> io::Result<u64> {
    idx.set_len(0)?;
    let mut out: Vec<u8> = Vec::new();
    let mut out_off = 0u64;
    let mut write_err: Option<io::Error> = None;
    let complete = scan_frames(log_path, log_end, |off, _next, payload| {
        match parse_data_ref(payload) {
            Some((n, id, key)) => {
                for &(kind, s) in &[(KEY_KIND, key), (ID_KIND, id)] {
                    let h = hash_str(s);
                    let b = (h as usize) & BUCKET_MASK;
                    let next_entry = heads[b];
                    let entry_off = out_off + out.len() as u64;
                    let ep = idx_payload(kind, h, n, off, next_entry);
                    append_framed(&mut out, &ep);
                    heads[b] = entry_off + 1;
                    if out.len() >= WRITE_CHUNK {
                        if let Err(e) = write_full_at(idx, &out, out_off) {
                            write_err = Some(e);
                            return Ok(false);
                        }
                        out_off += out.len() as u64;
                        out.clear();
                    }
                }
            }
            None => {
                if payload.first() != Some(&COMMIT_REC) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    })?;
    if let Some(e) = write_err {
        return Err(e);
    }
    if !complete {
        return Err(bad_data("short log during reindex"));
    }
    if !out.is_empty() {
        write_full_at(idx, &out, out_off)?;
        out_off += out.len() as u64;
    }
    idx.sync_all()?;
    Ok(out_off)
}

fn add_idx(
    idx_buf: &mut Vec<u8>,
    base_idx: u64,
    heads: &[u64],
    pending_heads: &mut HashMap<usize, u64>,
    kind: u8,
    s: &str,
    n: u64,
    log_off: u64,
) {
    let h = hash_str(s);
    let b = (h as usize) & BUCKET_MASK;
    let next = match pending_heads.get(&b) {
        Some(&v) => v,
        None => heads[b],
    };
    let entry_off = base_idx + idx_buf.len() as u64;
    let p = idx_payload(kind, h, n, log_off, next);
    append_framed(idx_buf, &p);
    pending_heads.insert(b, entry_off + 1);
}

impl Store {
    /// Open (or recover) the store.  Returns the store, a shared read handle for
    /// the log, and the shared publication state.
    pub fn open(dir: &Path) -> io::Result<(Store, Arc<File>, Arc<Shared>)> {
        let log_path = dir.join("feed.log");
        let idx_path = dir.join("index.dat");
        let log_write = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&log_path)?;
        let index_write = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&idx_path)?;
        let log_read = log_write.try_clone()?;
        let index_read = index_write.try_clone()?;
        // Make the file names themselves durable (a power cut right after
        // creating them must not lose an acknowledged change).
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        let log_len = log_write.metadata()?.len();

        // ---- scan the log: find the last complete, valid commit marker ----
        let scan = scan_log(&log_path, log_len)?;
        let marker_end = scan.marker_end;
        let committed = scan.committed;
        let index_end_expected = scan.index_end;
        let mut checkpoints = scan.checkpoints;
        let keep = if committed == 0 {
            0
        } else {
            ((committed + CHECKPOINT_EVERY - 1) / CHECKPOINT_EVERY) as usize
        };
        checkpoints.truncate(keep);

        // Drop an uncommitted tail (and any partial record).
        if log_len > marker_end {
            log_write.set_len(marker_end)?;
            log_write.sync_all()?;
        }
        let mut log_file_end = marker_end;

        // ---- validate or rebuild the index ----
        let mut heads = vec![0u64; BUCKETS];
        let mut idx_len = index_write.metadata()?.len();
        let mut index_end = 0u64;
        let mut rebuild = idx_len < index_end_expected;
        if !rebuild {
            match scan_index_seq(&idx_path, index_end_expected, &mut heads) {
                Ok(true) => index_end = index_end_expected,
                _ => rebuild = true,
            }
        }
        if rebuild {
            for h in heads.iter_mut() {
                *h = 0;
            }
            index_end = rebuild_index(&log_path, log_file_end, &index_write, &mut heads)?;
            idx_len = index_end;
            // Record the rebuilt index's extent in a fresh commit marker.
            // Best effort: the rebuilt index is already durable and has the
            // same extent the old marker records, so a full disk here must
            // not stop the restart.
            let p = commit_payload(committed, index_end);
            let mut buf = Vec::new();
            append_framed(&mut buf, &p);
            if write_full_at(&log_write, &buf, log_file_end).is_ok()
                && log_write.sync_all().is_ok()
            {
                log_file_end += buf.len() as u64;
            } else {
                let _ = log_write.set_len(log_file_end);
                let _ = log_write.sync_all();
            }
        }
        if idx_len > index_end {
            index_write.set_len(index_end)?;
            index_write.sync_all()?;
        }

        let shared = Arc::new(Shared::new(committed, checkpoints));
        let store = Store {
            log_write,
            log_read,
            index_write,
            index_read,
            log_file_end,
            index_end,
            committed_n: committed,
            heads,
        };
        let log_shared = Arc::new(store.log_read.try_clone()?);
        Ok((store, log_shared, shared))
    }

    fn lookup_key(
        &self,
        key: &str,
        fp: u64,
        op: u8,
        id: &str,
        data: &str,
    ) -> io::Result<KeyLookup> {
        let h = hash_str(key);
        let mut ptr = self.heads[(h as usize) & BUCKET_MASK];
        let mut guard: u64 = 0;
        while ptr != 0 {
            guard += 1;
            if guard > 10_000_000 {
                return Err(bad_data("index cycle"));
            }
            let e = match read_idx(&self.index_read, ptr - 1, self.index_end)? {
                Some(x) => x,
                None => return Err(bad_data("missing index entry")),
            };
            if e.kind == KEY_KIND && e.hash == h {
                match read_log_rec(&self.log_read, e.log_offset, self.log_file_end)? {
                    Some((
                        Rec::Data {
                            n,
                            op: rop,
                            id: rid,
                            key: rkey,
                            fp: rfp,
                            data: rdata,
                        },
                        _,
                    )) => {
                        if rkey.as_str() == key {
                            if rop == op
                                && rfp == fp
                                && rid.as_str() == id
                                && rdata.as_str() == data
                            {
                                return Ok(KeyLookup::Found(n));
                            }
                            return Ok(KeyLookup::Conflict);
                        }
                    }
                    _ => return Err(bad_data("index points at bad record")),
                }
            }
            ptr = e.next;
        }
        Ok(KeyLookup::NotFound)
    }

    fn id_exists(&self, id: &str) -> io::Result<bool> {
        let h = hash_str(id);
        let mut ptr = self.heads[(h as usize) & BUCKET_MASK];
        let mut guard: u64 = 0;
        while ptr != 0 {
            guard += 1;
            if guard > 10_000_000 {
                return Err(bad_data("index cycle"));
            }
            let e = match read_idx(&self.index_read, ptr - 1, self.index_end)? {
                Some(x) => x,
                None => return Err(bad_data("missing index entry")),
            };
            if e.kind == ID_KIND && e.hash == h {
                match read_log_rec(&self.log_read, e.log_offset, self.log_file_end)? {
                    Some((Rec::Data { op, id: rid, .. }, _)) => {
                        if rid.as_str() == id {
                            return Ok(op == 0);
                        }
                    }
                    _ => return Err(bad_data("index points at bad record")),
                }
            }
            ptr = e.next;
        }
        Ok(false)
    }

    fn commit(
        &mut self,
        log_buf: &[u8],
        idx_buf: &[u8],
        new_committed: u64,
        new_checkpoints: &[(u64, u64)],
        pending_heads: HashMap<usize, u64>,
        shared: &Shared,
    ) -> io::Result<()> {
        let base_log = self.log_file_end;
        let base_idx = self.index_end;
        let marker = commit_payload(new_committed, base_idx + idx_buf.len() as u64);
        let mut marker_buf = Vec::new();
        append_framed(&mut marker_buf, &marker);
        let marker_len = marker_buf.len() as u64;

        let log_write = &self.log_write;
        let index_write = &self.index_write;
        let result = (|| -> io::Result<()> {
            write_full_at(log_write, log_buf, base_log)?;
            write_full_at(index_write, idx_buf, base_idx)?;
            index_write.sync_all()?;
            write_full_at(log_write, &marker_buf, base_log + log_buf.len() as u64)?;
            log_write.sync_all()?;
            Ok(())
        })();

        match result {
            Ok(()) => {
                self.log_file_end = base_log + log_buf.len() as u64 + marker_len;
                self.index_end = base_idx + idx_buf.len() as u64;
                self.committed_n = new_committed;
                for (b, h) in pending_heads {
                    self.heads[b] = h;
                }
                let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                for &(r, off) in new_checkpoints {
                    let block = ((r - 1) / CHECKPOINT_EVERY) as usize;
                    if block == st.checkpoints.len() {
                        st.checkpoints.push(off);
                    }
                }
                st.committed = new_committed;
                drop(st);
                shared.cv.notify_all();
                Ok(())
            }
            Err(e) => {
                // Roll back anything this batch may have left behind.
                let _ = self.log_write.set_len(base_log);
                let _ = self.log_write.sync_all();
                let _ = self.index_write.set_len(base_idx);
                let _ = self.index_write.sync_all();
                Err(e)
            }
        }
    }

    fn process_batch(&mut self, batch: Vec<WriteReq>, shared: &Shared) {
        let mut log_buf: Vec<u8> = Vec::new();
        let mut idx_buf: Vec<u8> = Vec::new();
        let mut pending_keys: HashMap<String, Pending> = HashMap::new();
        let mut pending_ids: HashMap<String, u8> = HashMap::new();
        let mut pending_heads: HashMap<usize, u64> = HashMap::new();
        let mut new_checkpoints: Vec<(u64, u64)> = Vec::new();
        let base_log = self.log_file_end;
        let base_idx = self.index_end;
        let mut next = self.committed_n + 1;
        let mut outs: Vec<(Out, bool)> = Vec::with_capacity(batch.len());
        let mut any_new = false;

        for (idx, req) in batch.iter().enumerate() {
            let fp = fingerprint(req.op, &req.id, &req.data);

            if let Some(p) = pending_keys.get(&req.key) {
                let first = &batch[p.idx];
                if first.op == req.op && first.id == req.id && first.data == req.data {
                    // Same key and request earlier in this batch: the answer is
                    // the number that batch entry will get, if it commits.
                    outs.push((Out::Ok(p.n), true));
                } else {
                    outs.push((Out::Conflict, false));
                }
                continue;
            }

            match self.lookup_key(&req.key, fp, req.op, &req.id, &req.data) {
                Ok(KeyLookup::Found(n)) => {
                    outs.push((Out::Ok(n), false));
                    continue;
                }
                Ok(KeyLookup::Conflict) => {
                    outs.push((Out::Conflict, false));
                    continue;
                }
                Ok(KeyLookup::NotFound) => {}
                Err(_) => {
                    outs.push((Out::Error, false));
                    continue;
                }
            }

            if req.op == 1 {
                let exists = match pending_ids.get(&req.id) {
                    Some(op) => *op == 0,
                    None => match self.id_exists(&req.id) {
                        Ok(v) => v,
                        Err(_) => {
                            outs.push((Out::Error, false));
                            continue;
                        }
                    },
                };
                if !exists {
                    outs.push((Out::NotFound, false));
                    continue;
                }
            }

            let n = next;
            next += 1;
            let off = base_log + log_buf.len() as u64;
            let p = data_payload(n, req.op, &req.id, &req.key, fp, &req.data);
            append_framed(&mut log_buf, &p);
            add_idx(
                &mut idx_buf,
                base_idx,
                &self.heads,
                &mut pending_heads,
                KEY_KIND,
                &req.key,
                n,
                off,
            );
            add_idx(
                &mut idx_buf,
                base_idx,
                &self.heads,
                &mut pending_heads,
                ID_KIND,
                &req.id,
                n,
                off,
            );
            pending_keys.insert(req.key.clone(), Pending { n, idx });
            pending_ids.insert(req.id.clone(), req.op);
            if (n - 1) % CHECKPOINT_EVERY == 0 {
                new_checkpoints.push((n, off));
            }
            outs.push((Out::Ok(n), true));
            any_new = true;
        }

        if any_new {
            match self.commit(
                &log_buf,
                &idx_buf,
                next - 1,
                &new_checkpoints,
                pending_heads,
                shared,
            ) {
                Ok(()) => {}
                Err(e) => {
                    let full = is_storage_full(&e);
                    for o in outs.iter_mut() {
                        if o.1 && matches!(&o.0, Out::Ok(_)) {
                            o.0 = if full { Out::Full } else { Out::Error };
                        }
                    }
                }
            }
        }

        for (req, (out, _)) in batch.into_iter().zip(outs.into_iter()) {
            let _ = req.resp.send(out);
        }
    }
}

pub fn writer_loop(mut store: Store, rx: mpsc::Receiver<WriteReq>, shared: Arc<Shared>) {
    loop {
        let first = match rx.recv() {
            Ok(r) => r,
            Err(_) => return,
        };
        let mut batch = Vec::with_capacity(16);
        batch.push(first);
        while batch.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        store.process_batch(batch, &shared);
    }
}

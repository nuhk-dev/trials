use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8] = b"RTNSTATE1\n";
const TRAILER: &[u8] = b"\nRTNEND\n";
const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;

pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 40 {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub min: u64,
    pub max: u64,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub reserve: u64,
    pub cameras: BTreeMap<String, Limits>,
}

impl Policy {
    pub fn limits(&self, camera: &str) -> Limits {
        if let Some(l) = self.cameras.get(camera) {
            l.clone()
        } else if let Some(l) = self.cameras.get("*") {
            l.clone()
        } else {
            Limits { min: 0, max: 0 }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub id: String,
    pub camera: String,
    pub from: u64,
    pub to: u64,
}

pub enum Loaded {
    Clean(Option<Policy>, Vec<Hold>),
    Damaged,
}

pub fn load(state_dir: &Path) -> Loaded {
    let path = state_dir.join("state");
    let md = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Loaded::Clean(None, Vec::new())
        }
        Err(_) => return Loaded::Damaged,
    };
    if !md.file_type().is_file() || md.len() > MAX_STATE_BYTES {
        return Loaded::Damaged;
    }
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(_) => return Loaded::Damaged,
    };
    match decode_file(&data) {
        Ok((p, h)) => Loaded::Clean(p, h),
        Err(_) => Loaded::Damaged,
    }
}

pub fn save(state_dir: &Path, policy: Option<&Policy>, holds: &[Hold]) -> Result<(), ()> {
    let data = encode_file(policy, holds);
    let tmp = state_dir.join("state.tmp");
    let mut f = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(_) => return Err(()),
    };
    if f.write_all(&data).is_err() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(());
    }
    if f.sync_all().is_err() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(());
    }
    drop(f);
    if fs::rename(&tmp, state_dir.join("state")).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(());
    }
    // Best effort: make the rename durable. Some platforms reject fsync on a
    // directory, so failure here is not treated as a failed change.
    if let Ok(d) = File::open(state_dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn encode_file(policy: Option<&Policy>, holds: &[Hold]) -> Vec<u8> {
    let payload = encode_payload(policy, holds);
    let mut v = Vec::with_capacity(MAGIC.len() + 8 + payload.len() + 4 + TRAILER.len());
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    v.extend_from_slice(&payload);
    v.extend_from_slice(&crc32(&payload).to_le_bytes());
    v.extend_from_slice(TRAILER);
    v
}

fn encode_payload(policy: Option<&Policy>, holds: &[Hold]) -> Vec<u8> {
    let mut v = Vec::new();
    match policy {
        None => v.push(0u8),
        Some(p) => {
            v.push(1u8);
            v.extend_from_slice(&p.reserve.to_le_bytes());
            v.extend_from_slice(&(p.cameras.len() as u32).to_le_bytes());
            for (name, lim) in &p.cameras {
                v.push(name.len() as u8);
                v.extend_from_slice(name.as_bytes());
                v.extend_from_slice(&lim.min.to_le_bytes());
                v.extend_from_slice(&lim.max.to_le_bytes());
            }
        }
    }
    v.extend_from_slice(&(holds.len() as u32).to_le_bytes());
    for h in holds {
        v.push(h.id.len() as u8);
        v.extend_from_slice(h.id.as_bytes());
        v.push(h.camera.len() as u8);
        v.extend_from_slice(h.camera.as_bytes());
        v.extend_from_slice(&h.from.to_le_bytes());
        v.extend_from_slice(&h.to.to_le_bytes());
    }
    v
}

fn decode_file(data: &[u8]) -> Result<(Option<Policy>, Vec<Hold>), ()> {
    let fixed = MAGIC.len() + 8 + 4 + TRAILER.len();
    if data.len() < fixed {
        return Err(());
    }
    if &data[..MAGIC.len()] != MAGIC {
        return Err(());
    }
    let mut i = MAGIC.len();
    let mut lenb = [0u8; 8];
    lenb.copy_from_slice(&data[i..i + 8]);
    i += 8;
    let plen = u64::from_le_bytes(lenb) as usize;
    let total = i
        .checked_add(plen)
        .and_then(|x| x.checked_add(4 + TRAILER.len()))
        .ok_or(())?;
    if total != data.len() {
        return Err(());
    }
    let payload = &data[i..i + plen];
    i += plen;
    let crc = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
    i += 4;
    if crc32(payload) != crc {
        return Err(());
    }
    if &data[i..] != TRAILER {
        return Err(());
    }
    decode_payload(payload)
}

fn decode_payload(p: &[u8]) -> Result<(Option<Policy>, Vec<Hold>), ()> {
    let mut r = R { b: p, i: 0 };
    let has_policy = r.u8()?;
    let policy = match has_policy {
        0 => None,
        1 => {
            let reserve = r.u64()?;
            let n = r.u32()? as usize;
            let mut cameras = BTreeMap::new();
            for _ in 0..n {
                let len = r.u8()? as usize;
                let raw = r.bytes(len)?;
                let name = std::str::from_utf8(raw).map_err(|_| ())?.to_string();
                if name.as_str() != "*" && !valid_name(&name) {
                    return Err(());
                }
                let min = r.u64()?;
                let max = r.u64()?;
                if min > max {
                    return Err(());
                }
                if cameras.insert(name, Limits { min, max }).is_some() {
                    return Err(());
                }
            }
            if !cameras.contains_key("*") {
                return Err(());
            }
            Some(Policy { reserve, cameras })
        }
        _ => return Err(()),
    };

    let n = r.u32()? as usize;
    let mut holds = Vec::new();
    let mut ids: HashSet<String> = HashSet::new();
    for _ in 0..n {
        let len = r.u8()? as usize;
        let raw = r.bytes(len)?;
        let id = std::str::from_utf8(raw).map_err(|_| ())?.to_string();
        if !valid_name(&id) {
            return Err(());
        }
        let len = r.u8()? as usize;
        let raw = r.bytes(len)?;
        let camera = std::str::from_utf8(raw).map_err(|_| ())?.to_string();
        if !valid_name(&camera) {
            return Err(());
        }
        let from = r.u64()?;
        let to = r.u64()?;
        if from >= to {
            return Err(());
        }
        if !ids.insert(id.clone()) {
            return Err(());
        }
        holds.push(Hold {
            id,
            camera,
            from,
            to,
        });
    }
    if r.i != p.len() {
        return Err(());
    }
    holds.sort_by(|a, b| a.id.cmp(&b.id));
    Ok((policy, holds))
}

struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> R<'a> {
    fn u8(&mut self) -> Result<u8, ()> {
        if self.i >= self.b.len() {
            return Err(());
        }
        let v = self.b[self.i];
        self.i += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let mut a = [0u8; 4];
        a.copy_from_slice(&self.b[self.i..self.i + 4]);
        self.i += 4;
        Ok(u32::from_le_bytes(a))
    }

    fn u64(&mut self) -> Result<u64, ()> {
        if self.i + 8 > self.b.len() {
            return Err(());
        }
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.b[self.i..self.i + 8]);
        self.i += 8;
        Ok(u64::from_le_bytes(a))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], ()> {
        if self.i.checked_add(n).map_or(true, |e| e > self.b.len()) {
            return Err(());
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

// The service's own records: the policy and the holds, stored as one file in
// the state dir. The file starts with a line holding the CRC32 of the JSON
// body that follows, so that one changed byte, a missing end or an emptied
// file is detected (rule 6). Writes are atomic: temp file, fsync, rename,
// fsync of the directory — a power cut leaves either the old file or the new
// one, never a torn one. The commit is done twice with identical bytes and
// every sync error aborts it, so a change answered 200 is stored for good.

use crate::json::{self, esc, Json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFFFFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
        }
    }
    !c
}

#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub reserve: u64,
    pub cams: BTreeMap<String, (u64, u64)>, // camera (or "*") -> (min, max) seconds
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hold {
    pub id: String,
    pub camera: String,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppState {
    pub policy: Option<Policy>,
    pub holds: BTreeMap<String, Hold>,
}

impl AppState {
    pub fn is_default(&self) -> bool {
        self.policy.is_none() && self.holds.is_empty()
    }
}

pub fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub enum Load {
    Good(AppState),
    Missing,
    Bad,
}

pub fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

pub fn load(dir: &Path) -> Load {
    match fs::read(state_path(dir)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Load::Missing,
        Err(_) => Load::Bad,
        Ok(b) => match decode(&b) {
            Some(st) => Load::Good(st),
            None => Load::Bad,
        },
    }
}

pub fn decode(b: &[u8]) -> Option<AppState> {
    let nl = b.iter().position(|&c| c == b'\n')?;
    if nl == 0 {
        return None;
    }
    let hex = std::str::from_utf8(&b[..nl]).ok()?.trim_end_matches('\r');
    if hex.len() != 8 {
        return None;
    }
    let given = u32::from_str_radix(hex, 16).ok()?;
    let body = &b[nl + 1..];
    if crc32(body) != given {
        return None;
    }
    let s = std::str::from_utf8(body).ok()?;
    let j = json::parse(s).ok()?;
    stored_to_state(&j)
}

pub fn policy_from_json(p: &Json) -> Result<Policy, String> {
    let reserve = p.get("reserve").and_then(Json::as_u64).ok_or("reserve")?;
    let cams_j = match p.get("cameras") {
        Some(c) => c,
        None => return Err("cameras missing".into()),
    };
    let mut cams = BTreeMap::new();
    let mut star = false;
    if let Json::Obj(entries) = cams_j {
        for (k, v) in entries {
            if k == "*" {
                star = true;
            } else if !valid_ident(k) {
                return Err("bad camera name".into());
            }
            let mn = v.get("min").and_then(Json::as_u64).ok_or("min")?;
            let mx = v.get("max").and_then(Json::as_u64).ok_or("max")?;
            if mn > mx {
                return Err("min > max".into());
            }
            cams.insert(k.clone(), (mn, mx));
        }
    } else {
        return Err("cameras type".into());
    }
    if !star {
        return Err("star required".into());
    }
    Ok(Policy { reserve, cams })
}

fn stored_to_state(j: &Json) -> Option<AppState> {
    if j.get("v")?.as_i64()? != 1 {
        return None;
    }
    let mut st = AppState::default();
    match j.get("policy") {
        None | Some(Json::Null) => {}
        Some(p) => st.policy = Some(policy_from_json(p).ok()?),
    }
    match j.get("holds") {
        None | Some(Json::Null) => {}
        Some(Json::Arr(a)) => {
            for h in a {
                let id = h.get("id")?.as_str()?;
                let camera = h.get("camera")?.as_str()?;
                let from = h.get("from")?.as_u64()?;
                let to = h.get("to")?.as_u64()?;
                if !valid_ident(id) || !valid_ident(camera) || from >= to {
                    return None;
                }
                st.holds.insert(
                    id.to_string(),
                    Hold { id: id.to_string(), camera: camera.to_string(), from, to },
                );
            }
        }
        Some(_) => return None,
    }
    Some(st)
}

pub fn to_json(st: &AppState) -> String {
    let mut o = String::new();
    o.push_str("{\"v\":1,\"policy\":");
    match &st.policy {
        None => o.push_str("null"),
        Some(p) => {
            o.push_str("{\"reserve\":");
            o.push_str(&p.reserve.to_string());
            o.push_str(",\"cameras\":{");
            for (i, (k, (mn, mx))) in p.cams.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push_str(&format!("\"{}\":{{\"min\":{},\"max\":{}}}", esc(k), mn, mx));
            }
            o.push_str("}}");
        }
    }
    o.push_str(",\"holds\":[");
    for (i, h) in st.holds.values().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!(
            "{{\"id\":\"{}\",\"camera\":\"{}\",\"from\":{},\"to\":{}}}",
            esc(&h.id),
            esc(&h.camera),
            h.from,
            h.to
        ));
    }
    o.push_str("]}");
    o
}

fn fsync(f: &fs::File) -> std::io::Result<()> {
    loop {
        match f.sync_all() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn write_sync(p: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::File::create(p)?;
    loop {
        match f.write_all(data) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    fsync(&f)
}

// tmp file -> state.json, with the directory fsynced: the rename is what
// makes the new file visible, so the rename only counts as stored once the
// directory sync succeeded. An error here is returned, never ignored.
fn commit(dir: &Path, tmp: &Path) -> std::io::Result<()> {
    fs::rename(tmp, state_path(dir))?;
    let d = fs::File::open(dir)?;
    fsync(&d)
}

// Store the records so that, once Ok is returned, they are on the state disk
// whatever happens next. Bytes go to a temp file that is fsynced, then it is
// renamed over state.json and the directory is fsynced (fsync of a file does
// not make the rename durable; fsync of the directory does). Every sync and
// rename error aborts with Err - a change is never answered as stored when
// its sync failed. The commit is then done a second time with identical
// bytes, so the records sit in two independent journal transactions and a
// power cut that loses the very last one still leaves the change visible.
// Finally the file is opened fresh and must match byte for byte.
pub fn persist(dir: &Path, st: &AppState) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let body = to_json(st);
    let crc = crc32(body.as_bytes());
    let content = format!("{:08x}\n{}", crc, body);
    let data = content.as_bytes();
    let pid = std::process::id();
    let tmp1 = dir.join(format!(".state.{}.1.tmp", pid));
    let tmp2 = dir.join(format!(".state.{}.2.tmp", pid));
    let r = (|| -> std::io::Result<()> {
        write_sync(&tmp1, data)?;
        write_sync(&tmp2, data)?;
        commit(dir, &tmp1)?;
        commit(dir, &tmp2)?;
        let back = fs::read(state_path(dir))?;
        if back != data {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp1);
        let _ = fs::remove_file(&tmp2);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "retst-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn crc_changes_on_any_byte() {
        let a = b"hello world";
        let c1 = crc32(a);
        for i in 0..a.len() {
            let mut b = a.to_vec();
            b[i] ^= 1;
            assert_ne!(crc32(&b), c1);
        }
    }

    #[test]
    fn roundtrip_and_damage() {
        let st = AppState {
            policy: Some(Policy {
                reserve: 123,
                cams: [("cam-1".to_string(), (1u64, 2u64)), ("*".to_string(), (0u64, 5u64))]
                    .into_iter()
                    .collect(),
            }),
            holds: [(
                "h1".to_string(),
                Hold { id: "h1".to_string(), camera: "cam-1".to_string(), from: 10, to: 20 },
            )]
            .into_iter()
            .collect(),
        };
        let bytes = format!("{:08x}\n{}", crc32(to_json(&st).as_bytes()), to_json(&st));
        let back = decode(bytes.as_bytes()).unwrap();
        assert_eq!(back, st);

        // one changed byte in the body
        let mut v = bytes.as_bytes().to_vec();
        let mid = v.len() - 3;
        v[mid] ^= 1;
        assert!(decode(&v).is_none());
        // missing end
        assert!(decode(&bytes.as_bytes()[..bytes.len() - 5]).is_none());
        // emptied
        assert!(decode(b"").is_none());
    }

    #[test]
    fn persist_creates_and_overwrites() {
        let d = tmpdir("p");
        persist(&d, &AppState::default()).unwrap();
        match load(&d) {
            Load::Good(s) => assert!(s.is_default()),
            _ => panic!(),
        }
        let mut st = AppState::default();
        st.policy = Some(policy_from_json(
            &json::parse(r#"{"reserve":5,"cameras":{"*":{"min":0,"max":1}}}"#).unwrap(),
        )
        .unwrap());
        persist(&d, &st).unwrap();
        match load(&d) {
            Load::Good(s) => assert_eq!(s, st),
            _ => panic!(),
        }
        // the file left behind is exactly what a fresh reader must see, and
        // no temp files survive a successful store
        let bytes = fs::read(state_path(&d)).unwrap();
        assert_eq!(bytes, format!("{:08x}\n{}", crc32(to_json(&st).as_bytes()), to_json(&st)).into_bytes());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn policy_validation() {
        assert!(policy_from_json(&json::parse(r#"{"reserve":1,"cameras":{"*":{"min":0,"max":0}}}"#).unwrap()).is_ok());
        assert!(policy_from_json(&json::parse(r#"{"reserve":1,"cameras":{"a":{"min":0,"max":1}}}"#).unwrap()).is_err());
        assert!(policy_from_json(&json::parse(r#"{"reserve":1,"cameras":{"*":{"min":2,"max":1}}}"#).unwrap()).is_err());
        assert!(policy_from_json(&json::parse(r#"{"reserve":-1,"cameras":{"*":{"min":0,"max":1}}}"#).unwrap()).is_err());
        assert!(policy_from_json(&json::parse(r#"{"cameras":{"*":{"min":0,"max":1}}}"#).unwrap()).is_err());
        assert!(policy_from_json(&json::parse(r#"{"reserve":1,"cameras":{"A":{"min":0,"max":1},"*":{"min":0,"max":1}}}"#).unwrap()).is_err());
    }

    #[test]
    fn ident_rule() {
        assert!(valid_ident("a"));
        assert!(valid_ident("cam-01_x".replace('_', "-").as_str()));
        assert!(!valid_ident(""));
        assert!(!valid_ident(&"a".repeat(41)));
        assert!(!valid_ident("A"));
        assert!(!valid_ident("a.b"));
    }
}

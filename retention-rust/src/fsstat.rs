// Bytes an ordinary (unprivileged) user can still write on a filesystem,
// via statvfs: f_bavail (blocks free for unprivileged users) * f_frsize.

use std::ffi::CString;
use std::path::Path;

pub fn free_bytes(path: &Path) -> Option<u64> {
    let c = CString::new(path.to_str()?).ok()?;
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut buf) };
    if r != 0 {
        return None;
    }
    let mut frsize = buf.f_frsize as u64;
    if frsize == 0 {
        frsize = buf.f_bsize as u64;
    }
    if frsize == 0 {
        return None;
    }
    Some((buf.f_bavail as u64).saturating_mul(frsize))
}

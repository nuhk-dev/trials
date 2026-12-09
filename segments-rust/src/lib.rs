pub mod conn;
pub mod mp4;
pub mod protocol;
pub mod seg;

use std::io;
use std::net::TcpListener;
use std::path::Path;

/// Validate crash leftovers once, then serve cameras forever. Returns the
/// bound port (use 0 to pick one).
pub fn start(port: u16, vdir: &Path) -> io::Result<u16> {
    std::fs::create_dir_all(vdir)?;
    seg::recover(vdir);
    let ls = TcpListener::bind(("127.0.0.1", port))?;
    let port = ls.local_addr()?.port();
    let reg: conn::Reg = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let vd = vdir.to_path_buf();
    std::thread::spawn(move || {
        for s in ls.incoming().flatten() {
            let reg = reg.clone();
            let vd = vd.clone();
            let ok = std::thread::Builder::new()
                .stack_size(1 << 20)
                .spawn(move || conn::handle(s, reg, vd))
                .is_ok();
            if !ok {
                // cannot spawn: drop this connection, keep serving
                continue;
            }
        }
    });
    Ok(port)
}

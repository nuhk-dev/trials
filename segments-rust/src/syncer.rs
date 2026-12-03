//! Background durability: every open file being written is forced to the disk
//! at least every 200 ms, and renames that failed (disk full) are retried.

use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::segment::publish;

pub struct Tracked {
    pub file: File,
    pub dirty: AtomicBool,
    pub closed: AtomicBool,
}

impl Tracked {
    pub fn new(file: File) -> Tracked {
        Tracked {
            file,
            dirty: AtomicBool::new(true),
            closed: AtomicBool::new(false),
        }
    }
}

pub struct Syncer {
    files: Mutex<Vec<Arc<Tracked>>>,
    renames: Mutex<Vec<(PathBuf, PathBuf, PathBuf)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Syncer {
    pub fn new() -> Arc<Syncer> {
        Arc::new(Syncer {
            files: Mutex::new(Vec::new()),
            renames: Mutex::new(Vec::new()),
        })
    }

    pub fn add(&self, t: Arc<Tracked>) {
        lock(&self.files).push(t);
    }

    /// Remember a temporary file whose rename to `fin` failed; retried every tick.
    pub fn retry(&self, tmp: PathBuf, fin: PathBuf, dir: PathBuf) {
        lock(&self.renames).push((tmp, fin, dir));
    }

    pub fn run(&self) {
        loop {
            thread::sleep(Duration::from_millis(200));
            self.tick();
        }
    }

    fn tick(&self) {
        let list: Vec<Arc<Tracked>> = {
            let mut g = lock(&self.files);
            g.retain(|t| !t.closed.load(Ordering::SeqCst));
            g.clone()
        };
        for t in &list {
            if t.dirty.swap(false, Ordering::SeqCst) {
                let _ = t.file.sync_data();
            }
        }
        drop(list);

        let pending = std::mem::take(&mut *lock(&self.renames));
        if pending.is_empty() {
            return;
        }
        let mut keep = Vec::new();
        for (tmp, fin, dir) in pending {
            if !publish(&tmp, &fin, &dir) {
                keep.push((tmp, fin, dir));
            }
        }
        if !keep.is_empty() {
            lock(&self.renames).extend(keep);
        }
    }
}

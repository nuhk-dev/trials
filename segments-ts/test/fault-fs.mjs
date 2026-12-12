// A stand-in for node:fs/promises that simulates a full ext4 filesystem with
// delayed allocation, for tests only. Active when the environment variables
// FAULT_PREFIX and FAULT_CTL are set; only files under FAULT_PREFIX are
// affected, and behaviour is read fresh from the control file on every call.
//
// Control file contents:
//   off          - pass everything through
//   write        - write() fails with ENOSPC (like ext4 once reservations fail)
//   fsync        - write() "succeeds" into the page cache; fsync() fails with
//                  ENOSPC and the bytes written since the last fsync are lost
//                  (delalloc pages dropped)
//   write,fsync  - both
import fs from 'node:fs';
import path from 'node:path';

export const constants = fs.constants;
export { access, readdir, stat, mkdir, rmdir, rm, readFile, writeFile, appendFile } from 'node:fs/promises';

const prefix = process.env.FAULT_PREFIX || '';
const ctlPath = process.env.FAULT_CTL || '';

function mode() {
  if (!ctlPath) return 'off';
  try { return fs.readFileSync(ctlPath, 'utf8').trim(); } catch { return 'off'; }
}

function faultOn(p) {
  return prefix !== '' && ctlPath !== '' && path.resolve(p).startsWith(path.resolve(prefix));
}

function enospc(op) {
  const e = new Error(`ENOSPC: no space left on device, ${op}`);
  e.code = 'ENOSPC';
  e.errno = -28;
  e.syscall = op;
  return e;
}

class FaultHandle {
  constructor(real, p) {
    this.real = real;
    this.p = p;
    this.durable = 0; // file size confirmed by a successful fsync
    this.touched = false; // writes happened since last successful fsync
  }

  async write(b, off, len, position) {
    if (faultOn(this.p) && mode().includes('write')) {
      throw enospc('write');
    }
    const r = await this.real.write(b, off, len, position);
    if (faultOn(this.p)) this.touched = true;
    return r;
  }

  async sync() {
    if (faultOn(this.p) && mode().includes('fsync')) {
      // the bytes added since the last successful fsync are dropped, exactly
      // like ext4 failing to allocate delalloc blocks at writeback time
      const st = await this.real.stat();
      if (st.size > this.durable) {
        await this.real.truncate(this.durable);
        this.touched = false;
      }
      throw enospc('fsync');
    }
    const r = await this.real.sync();
    if (faultOn(this.p)) {
      const st = await this.real.stat();
      this.durable = st.size;
      this.touched = false;
    }
    return r;
  }

  close() { return this.real.close(); }
  stat() { return this.real.stat(); }
  truncate(n) { return this.real.truncate(n); }
  read(b, o, l, p) { return this.real.read(b, o, l, p); }
}

export function open(p, flags, ...rest) {
  if (!faultOn(String(p))) return fs.promises.open(p, flags, ...rest);
  const wasFull = mode();
  return fs.promises.open(p, flags, ...rest).then((h) => {
    const fh = new FaultHandle(h, String(p));
    if (wasFull !== 'off') {
      // opening for write on a full disk: creating the inode itself fails,
      // and a filesystem that fails creation leaves no file behind
      const fl = typeof flags === 'number' ? flags : 0;
      if ((fl & (fs.constants.O_CREAT ?? 0)) !== 0) {
        return h.close().then(() => {
          try { fs.unlinkSync(String(p)); } catch { /* ignore */ }
          throw enospc('open');
        });
      }
    }
    return fh;
  });
}

export function rename(from, to) { return fs.promises.rename(from, to); }

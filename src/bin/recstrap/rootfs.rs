//! Parallel native EROFS rootfs extraction.

use install_tools::error::{Error, Result};
use install_tools::output::{to_json_line, StrapEvent, STRAP_SCHEMA_VERSION};
use install_tools::session::Session;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How often `--json` reports progress.
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
/// Per-worker copy buffer size (1 MiB).
const COPY_BUF_SIZE: usize = 1024 * 1024;
/// Maximum parallel copy workers (EROFS decompression + ext4 writes).
const MAX_WORKERS: usize = 8;

/// Set by a signal that asks the copy to stop.
static STOP: AtomicBool = AtomicBool::new(false);
/// Set if the kernel lacks copy_file_range(2) (ENOSYS).
static CFR_ENOSYS: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn check_stop() -> Result<()> {
    if STOP.load(Ordering::Relaxed) {
        return Err(Error::extraction_failed("interrupted; the target holds only part of the system"));
    }
    Ok(())
}

struct DirMeta {
    rel: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
}

struct FileWork {
    rel: PathBuf,
    hardlinks: Vec<PathBuf>,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
}

struct SymlinkWork {
    rel: PathBuf,
    target: PathBuf,
    uid: u32,
    gid: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
}

struct SpecialWork {
    rel: PathBuf,
    mode: u32,
    rdev: u64,
    uid: u32,
    gid: u32,
    atime: (i64, i64),
    mtime: (i64, i64),
}

struct Manifest {
    root_meta: DirMeta,
    dirs: Vec<DirMeta>,
    files: Vec<FileWork>,
    symlinks: Vec<SymlinkWork>,
    specials: Vec<SpecialWork>,
    total_entries: u64,
    total_bytes: u64,
}

/// Extract an EROFS image: mount it read-only in a private directory and copy
/// everything in-process across parallel workers, preserving permissions,
/// ownership, timestamps, hardlinks, symlinks, special nodes, and xattrs.
/// Explicit xattr preservation makes missing capability/xattr support an error
/// instead of silently losing privilege metadata. The session unmounts and
/// removes the mount directory on every exit path, interrupts included.
pub fn extract_erofs(rootfs: &Path, target: &Path, events: bool) -> Result<(u64, u64)> {
    let mut session = Session::begin("recstrap")?;
    // The session ignores these so that a child stops and it can clean up. The
    // copy runs in this process: they stop it here, and `close` restores them.
    for sig in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(sig, stop as *const () as libc::sighandler_t) };
    }
    let mount_point = session.private_dir("recstrap-erofs")?;

    session.mount_image(rootfs, "erofs", &mount_point)?;

    let used_at_start = used_bytes(target)?;
    // Walk the mounted EROFS once to gather the exact entry/byte totals and
    // build the work list (deduplicating hardlinks by inode).
    let mut manifest = walk_erofs(&mount_point)?;
    let needed = manifest.total_bytes + manifest.total_bytes / 10 + 64 * 1024 * 1024;
    let available = crate::guards::free_bytes(target)?;
    if available < needed {
        return Err(Error::insufficient_space(
            needed / (1024 * 1024),
            available / (1024 * 1024),
        ));
    }
    forget_setup_progress(target)?;
    if events {
        println!(
            "{}",
            to_json_line(&StrapEvent::Start {
                schema_version: STRAP_SCHEMA_VERSION,
                target: target.to_string_lossy().into_owned(),
                rootfs: rootfs.to_string_lossy().into_owned(),
                total_entries: manifest.total_entries,
                total_bytes: manifest.total_bytes,
            })
        );
    }

    // Create all directories top-down with writable permissions first so
    // workers can create files in read-only directories; final mode, ownership,
    // xattrs, and timestamps are applied bottom-up after all files land.
    let done_entries = AtomicU64::new(0);
    let done_bytes = AtomicU64::new(0);

    for dir in &manifest.dirs {
        check_stop()?;
        let dst = target.join(&dir.rel);
        create_dir_writable(&dst)?;
        done_entries.fetch_add(1, Ordering::Relaxed);
    }

    // Create symlinks and special nodes before or alongside file copies.
    for sym in &manifest.symlinks {
        check_stop()?;
        create_symlink(&mount_point.join(&sym.rel), &target.join(&sym.rel), sym)?;
        done_entries.fetch_add(1, Ordering::Relaxed);
    }
    for sp in &manifest.specials {
        check_stop()?;
        create_special(&mount_point.join(&sp.rel), &target.join(&sp.rel), sp)?;
        done_entries.fetch_add(1, Ordering::Relaxed);
    }

    // LPT scheduling: largest files first eliminates worker tail latency.
    manifest.files.sort_unstable_by_key(|a| std::cmp::Reverse(a.size));

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, MAX_WORKERS)
        .min(manifest.files.len().max(1));

    let next_idx = AtomicUsize::new(0);
    let active_workers = AtomicUsize::new(workers);
    let failed = AtomicBool::new(false);
    let first_error: Mutex<Option<Error>> = Mutex::new(None);
    let files = &manifest.files;
    let src_root = &mount_point;

    std::thread::scope(|s| {
        for _ in 0..workers {
            let next_idx = &next_idx;
            let active_workers = &active_workers;
            let done_entries = &done_entries;
            let done_bytes = &done_bytes;
            let failed = &failed;
            let first_error = &first_error;
            s.spawn(move || {
                struct WorkerGuard<'a>(&'a AtomicUsize);
                impl Drop for WorkerGuard<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Release);
                    }
                }
                let _guard = WorkerGuard(active_workers);
                let mut copy_buf = Vec::new();
                let mut xattr_names = vec![0u8; 4096];
                let mut xattr_val = vec![0u8; 4096];
                while !failed.load(Ordering::Relaxed) && !STOP.load(Ordering::Relaxed) {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= files.len() {
                        break;
                    }
                    let item = &files[idx];
                    if let Err(err) = copy_file_work(
                        src_root,
                        target,
                        item,
                        &mut copy_buf,
                        &mut xattr_names,
                        &mut xattr_val,
                        done_bytes,
                        failed,
                    ) {
                        failed.store(true, Ordering::Relaxed);
                        let mut guard = first_error.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none() {
                            *guard = Some(err);
                        }
                        break;
                    }
                    done_entries.fetch_add(1 + item.hardlinks.len() as u64, Ordering::Relaxed);
                }
            });
        }

        if events {
            let mut last = Instant::now();
            while active_workers.load(Ordering::Acquire) > 0 {
                std::thread::sleep(Duration::from_millis(50));
                if last.elapsed() >= PROGRESS_EVERY {
                    last = Instant::now();
                    let entries = done_entries.load(Ordering::Relaxed);
                    let bytes = done_bytes.load(Ordering::Relaxed);
                    println!("{}", to_json_line(&StrapEvent::Progress { entries, bytes }));
                }
            }
        }
    });

    if let Some(err) = first_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    check_stop()?;

    // Restore directory metadata bottom-up so child writes do not clobber mtime.
    // Folders on the other filesystems mounted in the target (A/B's /var, a
    // /home partition) get theirs too; only a FAT one (the ESP) cannot hold it.
    let mut xattr_names = vec![0u8; 4096];
    let mut xattr_val = vec![0u8; 4096];
    for dir in manifest.dirs.iter().rev() {
        let dst = target.join(&dir.rel);
        if !on_fat(&dst)? {
            apply_dir_meta(
                &mount_point.join(&dir.rel),
                &dst,
                dir,
                &mut xattr_names,
                &mut xattr_val,
            )?;
        }
    }
    apply_dir_meta(
        &mount_point,
        target,
        &manifest.root_meta,
        &mut xattr_names,
        &mut xattr_val,
    )?;

    let entries = done_entries.load(Ordering::Relaxed);
    let bytes = used_bytes(target)?.saturating_sub(used_at_start);
    if events {
        let bytes = done_bytes.load(Ordering::Relaxed);
        println!("{}", to_json_line(&StrapEvent::Progress { entries, bytes }));
    }

    session.close()?;
    Ok((entries, bytes))
}

/// The copy puts the image's settings back over the ones recsetup made, so its
/// list of finished steps goes: a later apply runs every step again. A list
/// behind a link is not the target's and stays.
fn forget_setup_progress(target: &Path) -> Result<()> {
    let mut path = target.to_path_buf();
    for name in ["var", "lib", "recsetup"] {
        path.push(name);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
    }
    path.push("apply.json");
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::remove_failed(&path, e)),
        _ => Ok(()),
    }
}

fn walk_erofs(root: &Path) -> Result<Manifest> {
    let root_m = fs::symlink_metadata(root)
        .map_err(|e| Error::path_unresolvable(&root.to_string_lossy(), e))?;
    let root_meta = DirMeta {
        rel: PathBuf::new(),
        mode: root_m.mode(),
        uid: root_m.uid(),
        gid: root_m.gid(),
        atime: (root_m.atime(), root_m.atime_nsec()),
        mtime: (root_m.mtime(), root_m.mtime_nsec()),
    };

    let mut dirs = Vec::new();
    let mut files: Vec<FileWork> = Vec::new();
    let mut symlinks = Vec::new();
    let mut specials = Vec::new();
    let mut hardlink_index: HashMap<(u64, u64), usize> = HashMap::new();
    let mut total_entries = 0u64;
    let mut total_bytes = 0u64;

    // Iterative top-down walk (BFS-like via stack in parent-before-child order).
    let mut pending = vec![PathBuf::new()];
    while let Some(rel_dir) = pending.pop() {
        let abs_dir = if rel_dir.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&rel_dir)
        };
        let listing = fs::read_dir(&abs_dir)
            .map_err(|e| Error::path_unresolvable(&abs_dir.to_string_lossy(), e))?;
        for entry in listing {
            let entry =
                entry.map_err(|e| Error::path_unresolvable(&abs_dir.to_string_lossy(), e))?;
            let rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(entry.file_name())
            } else {
                rel_dir.join(entry.file_name())
            };
            let abs = entry.path();
            let meta = fs::symlink_metadata(&abs)
                .map_err(|e| Error::path_unresolvable(&abs.to_string_lossy(), e))?;
            total_entries += 1;

            let mode = meta.mode();
            let ftype = mode & libc::S_IFMT;
            let atime = (meta.atime(), meta.atime_nsec());
            let mtime = (meta.mtime(), meta.mtime_nsec());

            match ftype {
                libc::S_IFDIR => {
                    dirs.push(DirMeta {
                        rel: rel.clone(),
                        mode,
                        uid: meta.uid(),
                        gid: meta.gid(),
                        atime,
                        mtime,
                    });
                    pending.push(rel);
                }
                libc::S_IFREG => {
                    if meta.nlink() > 1 {
                        let key = (meta.dev(), meta.ino());
                        if let Some(&idx) = hardlink_index.get(&key) {
                            files[idx].hardlinks.push(rel);
                            continue;
                        }
                        hardlink_index.insert(key, files.len());
                    }
                    let size = meta.len();
                    total_bytes += size;
                    files.push(FileWork {
                        rel,
                        hardlinks: Vec::new(),
                        size,
                        mode,
                        uid: meta.uid(),
                        gid: meta.gid(),
                        atime,
                        mtime,
                    });
                }
                libc::S_IFLNK => {
                    let link_target = fs::read_link(&abs)
                        .map_err(|e| Error::path_unresolvable(&abs.to_string_lossy(), e))?;
                    symlinks.push(SymlinkWork {
                        rel,
                        target: link_target,
                        uid: meta.uid(),
                        gid: meta.gid(),
                        atime,
                        mtime,
                    });
                }
                _ => {
                    specials.push(SpecialWork {
                        rel,
                        mode,
                        rdev: meta.rdev(),
                        uid: meta.uid(),
                        gid: meta.gid(),
                        atime,
                        mtime,
                    });
                }
            }
        }
    }

    Ok(Manifest {
        root_meta,
        dirs,
        files,
        symlinks,
        specials,
        total_entries,
        total_bytes,
    })
}

/// Removes a link the target has at `path`, so that what the image holds there
/// is made in the target itself and not wherever the link leads.
fn remove_link(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::remove_file(path).map_err(|e| Error::remove_failed(path, e))?;
    }
    Ok(())
}

fn create_dir_writable(dst: &Path) -> Result<()> {
    remove_link(dst)?;
    match fs::create_dir(dst) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(Error::extraction_failed(format!(
            "creating directory {}: {e}",
            dst.display()
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_file_work(
    src_root: &Path,
    dst_root: &Path,
    item: &FileWork,
    buf: &mut Vec<u8>,
    xattr_names: &mut Vec<u8>,
    xattr_val: &mut Vec<u8>,
    done_bytes: &AtomicU64,
    failed: &AtomicBool,
) -> Result<()> {
    let src_path = src_root.join(&item.rel);
    let dst_path = dst_root.join(&item.rel);

    let mut src = File::open(&src_path)
        .map_err(|e| Error::extraction_failed(format!("opening {}: {e}", src_path.display())))?;
    remove_link(&dst_path)?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&dst_path)
        .map_err(|e| Error::extraction_failed(format!("creating {}: {e}", dst_path.display())))?;

    let mut done = item.size == 0;
    let mut cfr_copied = 0u64;
    if !done && !CFR_ENOSYS.load(Ordering::Relaxed) {
        loop {
            if failed.load(Ordering::Relaxed) || STOP.load(Ordering::Relaxed) {
                return Ok(());
            }
            // SAFETY: valid open file descriptors; null offsets advance each fd offset.
            let n = unsafe {
                libc::copy_file_range(
                    src.as_raw_fd(),
                    std::ptr::null_mut(),
                    dst.as_raw_fd(),
                    std::ptr::null_mut(),
                    COPY_BUF_SIZE,
                    0,
                )
            };
            if n > 0 {
                let n = n as u64;
                cfr_copied += n;
                done_bytes.fetch_add(n, Ordering::Relaxed);
            } else if n == 0 {
                // Guard against filesystems that return 0 before EOF.
                done = cfr_copied >= item.size;
                break;
            } else {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ENOSYS) => {
                        CFR_ENOSYS.store(true, Ordering::Relaxed);
                        break;
                    }
                    Some(libc::EXDEV | libc::EINVAL | libc::EOPNOTSUPP) => break,
                    _ => {
                        return Err(Error::extraction_failed(format!(
                            "copying {} to {}: {err}",
                            src_path.display(),
                            dst_path.display()
                        )));
                    }
                }
            }
        }
    }

    if !done {
        if cfr_copied > 0 {
            done_bytes.fetch_sub(cfr_copied, Ordering::Relaxed);
            if unsafe { libc::lseek(src.as_raw_fd(), 0, libc::SEEK_SET) } < 0
                || unsafe { libc::lseek(dst.as_raw_fd(), 0, libc::SEEK_SET) } < 0
                || unsafe { libc::ftruncate(dst.as_raw_fd(), 0) } != 0
            {
                return Err(Error::extraction_failed(format!(
                    "resetting {} after copy_file_range fallback: {}",
                    dst_path.display(),
                    io::Error::last_os_error()
                )));
            }
        }
        if buf.is_empty() {
            buf.resize(COPY_BUF_SIZE, 0);
        }
        loop {
            if failed.load(Ordering::Relaxed) || STOP.load(Ordering::Relaxed) {
                return Ok(());
            }
            let n = src
                .read(buf)
                .map_err(|e| Error::extraction_failed(format!("reading {}: {e}", src_path.display())))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .map_err(|e| Error::extraction_failed(format!("writing {}: {e}", dst_path.display())))?;
            done_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    let fd = dst.as_raw_fd();
    // Order matters on Linux: fchown clears setuid/setgid and security.capability,
    // so apply fchown -> fchmod -> fsetxattr -> futimens.
    if unsafe { libc::fchown(fd, item.uid, item.gid) } != 0 {
        return Err(Error::extraction_failed(format!(
            "fchown {}: {}",
            dst_path.display(),
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fchmod(fd, (item.mode & 0o7777) as libc::mode_t) } != 0 {
        return Err(Error::extraction_failed(format!(
            "fchmod {}: {}",
            dst_path.display(),
            io::Error::last_os_error()
        )));
    }
    copy_xattrs_to_fd(&src_path, fd, &dst_path, xattr_names, xattr_val)?;
    set_fd_times(fd, item.atime, item.mtime, &dst_path)?;
    drop(dst);

    for link_rel in &item.hardlinks {
        let link_dst = dst_root.join(link_rel);
        if link_dst.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&link_dst);
        }
        fs::hard_link(&dst_path, &link_dst).map_err(|e| {
            Error::extraction_failed(format!(
                "hardlink {} -> {}: {e}",
                link_dst.display(),
                dst_path.display()
            ))
        })?;
    }
    Ok(())
}

fn create_symlink(_src: &Path, dst: &Path, sym: &SymlinkWork) -> Result<()> {
    if dst.symlink_metadata().is_ok() {
        let _ = fs::remove_file(dst);
    }
    std::os::unix::fs::symlink(&sym.target, dst).map_err(|e| {
        Error::extraction_failed(format!(
            "symlink {} -> {}: {e}",
            dst.display(),
            sym.target.display()
        ))
    })?;
    let c_dst = c_path(dst)?;
    if unsafe { libc::lchown(c_dst.as_ptr(), sym.uid, sym.gid) } != 0 {
        return Err(Error::extraction_failed(format!(
            "lchown {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    set_path_times(&c_dst, sym.atime, sym.mtime, dst)?;
    Ok(())
}

fn create_special(src: &Path, dst: &Path, sp: &SpecialWork) -> Result<()> {
    if dst.symlink_metadata().is_ok() {
        let _ = fs::remove_file(dst);
    }
    let c_dst = c_path(dst)?;
    if unsafe { libc::mknod(c_dst.as_ptr(), sp.mode as libc::mode_t, sp.rdev as libc::dev_t) } != 0
    {
        return Err(Error::extraction_failed(format!(
            "mknod {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::lchown(c_dst.as_ptr(), sp.uid, sp.gid) } != 0 {
        return Err(Error::extraction_failed(format!(
            "lchown {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::chmod(c_dst.as_ptr(), (sp.mode & 0o7777) as libc::mode_t) } != 0 {
        return Err(Error::extraction_failed(format!(
            "chmod {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    let mut xattr_names = vec![0u8; 4096];
    let mut xattr_val = vec![0u8; 4096];
    copy_xattrs_to_path(src, &c_dst, dst, &mut xattr_names, &mut xattr_val)?;
    set_path_times(&c_dst, sp.atime, sp.mtime, dst)?;
    Ok(())
}

/// Whether `path` is on a FAT filesystem, which keeps no owners or modes.
fn on_fat(path: &Path) -> Result<bool> {
    let c_path = c_path(path)?;
    // SAFETY: zeroed statfs is a valid out-parameter; `c_path` is NUL-terminated.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(Error::extraction_failed(format!(
            "statfs {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    #[allow(clippy::unnecessary_cast)] // field types vary by platform
    Ok(stat.f_type as i64 == libc::MSDOS_SUPER_MAGIC as i64)
}

fn apply_dir_meta(
    src: &Path,
    dst: &Path,
    dir: &DirMeta,
    xattr_names: &mut Vec<u8>,
    xattr_val: &mut Vec<u8>,
) -> Result<()> {
    let c_dst = c_path(dst)?;
    let dfd = unsafe {
        libc::open(
            c_dst.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dfd < 0 {
        return Err(Error::extraction_failed(format!(
            "opening directory {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    let res = (|| -> Result<()> {
        if unsafe { libc::fchown(dfd, dir.uid, dir.gid) } != 0 {
            return Err(Error::extraction_failed(format!(
                "fchown {}: {}",
                dst.display(),
                io::Error::last_os_error()
            )));
        }
        if unsafe { libc::fchmod(dfd, (dir.mode & 0o7777) as libc::mode_t) } != 0 {
            return Err(Error::extraction_failed(format!(
                "fchmod {}: {}",
                dst.display(),
                io::Error::last_os_error()
            )));
        }
        copy_xattrs_to_fd(src, dfd, dst, xattr_names, xattr_val)?;
        set_fd_times(dfd, dir.atime, dir.mtime, dst)?;
        Ok(())
    })();
    unsafe { libc::close(dfd) };
    res
}

fn list_xattrs(c_src: &CString, src: &Path, buf: &mut Vec<u8>) -> Result<usize> {
    loop {
        let rc = unsafe {
            libc::llistxattr(c_src.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len())
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ERANGE) => {
                let needed = unsafe { libc::llistxattr(c_src.as_ptr(), std::ptr::null_mut(), 0) };
                if needed <= 0 {
                    return Ok(0);
                }
                buf.resize(needed as usize, 0);
            }
            Some(libc::ENOTSUP | libc::ENOSYS) => return Ok(0),
            _ => {
                return Err(Error::extraction_failed(format!(
                    "llistxattr {}: {err}",
                    src.display()
                )));
            }
        }
    }
}

fn read_xattr(c_src: &CString, name: *const libc::c_char, src: &Path, buf: &mut Vec<u8>) -> Result<Option<usize>> {
    loop {
        let rc = unsafe {
            libc::lgetxattr(
                c_src.as_ptr(),
                name,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if rc >= 0 {
            return Ok(Some(rc as usize));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ERANGE) => {
                let needed = unsafe { libc::lgetxattr(c_src.as_ptr(), name, std::ptr::null_mut(), 0) };
                if needed < 0 {
                    return Ok(None);
                }
                buf.resize(needed as usize, 0);
            }
            Some(libc::ENODATA | libc::ENOTSUP) => return Ok(None),
            _ => {
                return Err(Error::extraction_failed(format!(
                    "lgetxattr {}: {err}",
                    src.display()
                )));
            }
        }
    }
}

fn copy_xattrs_to_fd(
    src: &Path,
    dst_fd: libc::c_int,
    dst: &Path,
    names_buf: &mut Vec<u8>,
    val_buf: &mut Vec<u8>,
) -> Result<()> {
    let c_src = c_path(src)?;
    let total = list_xattrs(&c_src, src, names_buf)?;
    if total == 0 {
        return Ok(());
    }
    let mut offset = 0;
    while offset < total {
        let rel_end = names_buf[offset..total]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(total - offset);
        let name_end = offset + rel_end;
        if name_end > offset {
            let name_ptr = names_buf[offset..].as_ptr() as *const libc::c_char;
            if let Some(val_len) = read_xattr(&c_src, name_ptr, src, val_buf)? {
                let rc = unsafe {
                    libc::fsetxattr(
                        dst_fd,
                        name_ptr,
                        val_buf.as_ptr() as *const libc::c_void,
                        val_len,
                        0,
                    )
                };
                if rc != 0 {
                    return Err(Error::extraction_failed(format!(
                        "fsetxattr {}: {}",
                        dst.display(),
                        io::Error::last_os_error()
                    )));
                }
            }
        }
        offset = name_end + 1;
    }
    Ok(())
}

fn copy_xattrs_to_path(
    src: &Path,
    c_dst: &CString,
    dst: &Path,
    names_buf: &mut Vec<u8>,
    val_buf: &mut Vec<u8>,
) -> Result<()> {
    let c_src = c_path(src)?;
    let total = list_xattrs(&c_src, src, names_buf)?;
    if total == 0 {
        return Ok(());
    }
    let mut offset = 0;
    while offset < total {
        let rel_end = names_buf[offset..total]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(total - offset);
        let name_end = offset + rel_end;
        if name_end > offset {
            let name_ptr = names_buf[offset..].as_ptr() as *const libc::c_char;
            if let Some(val_len) = read_xattr(&c_src, name_ptr, src, val_buf)? {
                let rc = unsafe {
                    libc::lsetxattr(
                        c_dst.as_ptr(),
                        name_ptr,
                        val_buf.as_ptr() as *const libc::c_void,
                        val_len,
                        0,
                    )
                };
                if rc != 0 {
                    return Err(Error::extraction_failed(format!(
                        "lsetxattr {}: {}",
                        dst.display(),
                        io::Error::last_os_error()
                    )));
                }
            }
        }
        offset = name_end + 1;
    }
    Ok(())
}

fn set_fd_times(fd: libc::c_int, atime: (i64, i64), mtime: (i64, i64), dst: &Path) -> Result<()> {
    let times = [
        libc::timespec { tv_sec: atime.0, tv_nsec: atime.1 },
        libc::timespec { tv_sec: mtime.0, tv_nsec: mtime.1 },
    ];
    if unsafe { libc::futimens(fd, times.as_ptr()) } != 0 {
        return Err(Error::extraction_failed(format!(
            "futimens {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn set_path_times(
    c_dst: &CString,
    atime: (i64, i64),
    mtime: (i64, i64),
    dst: &Path,
) -> Result<()> {
    let times = [
        libc::timespec { tv_sec: atime.0, tv_nsec: atime.1 },
        libc::timespec { tv_sec: mtime.0, tv_nsec: mtime.1 },
    ];
    if unsafe { libc::utimensat(libc::AT_FDCWD, c_dst.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(Error::extraction_failed(format!(
            "utimensat {}: {}",
            dst.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| Error::extraction_failed(format!("invalid path {}: {e}", path.display())))
}

/// Space in use on the filesystem holding `path`.
fn used_bytes(path: &Path) -> Result<u64> {
    let unresolvable = |e| Error::path_unresolvable(&path.to_string_lossy(), e);
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| unresolvable(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
    // SAFETY: zeroed statvfs is a valid out-parameter; `c_path` is NUL-terminated.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(unresolvable(io::Error::last_os_error()));
    }
    #[allow(clippy::unnecessary_cast)] // field types vary by platform
    Ok((stat.f_blocks as u64).saturating_sub(stat.f_bfree as u64) * stat.f_frsize as u64)
}

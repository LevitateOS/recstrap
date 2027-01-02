//! Apply: run a plan's steps in order and stop at the first that fails.
//! The result records every step (done, failed, or not run), so a front end
//! can show how far it got.

use crate::plan::{Action, Plan, Step};
use crate::target::{Root, Target};
use install_tools::error::{Code, Error, Result};
use target_root::is_root;
use install_tools::output::ErrorPayload;
use install_tools::session::Session;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

pub const APPLY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Dry run: shown, not run.
    Planned,
    Done,
    Failed,
    /// An earlier step failed.
    NotRun,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepRecord {
    #[serde(flatten)]
    pub step: Step,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    pub schema_version: u32,
    pub dry_run: bool,
    pub target: Target,
    pub steps: Vec<StepRecord>,
    pub warnings: Vec<String>,
    /// Steps left out because the target already has what they do.
    pub notes: Vec<String>,
    /// The failure that stopped apply; `None` when every step ran.
    pub error: Option<ErrorPayload>,
}

pub struct ApplyOptions {
    pub dry_run: bool,
    pub passwords_stdin: bool,
}

/// A password with fewer characters is set, with a warning that it is weak (the
/// install app `system-setup` asks once more below the same length).
const SHORT_PASSWORD: usize = 8;

/// Maximum bytes read from `--passwords-stdin`.
const MAX_PASSWORDS_BYTES: u64 = 1024 * 1024;

/// A line of a step's stdout that the result repeats as a warning.
pub const STEP_WARNING: &str = "recsetup: warning: ";

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct SecretString(String);

impl SecretString {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: zeroing valid UTF-8 bytes with `0u8` leaves valid UTF-8.
        unsafe { zeroize_bytes(self.0.as_bytes_mut()) };
    }
}

struct SecretVec(Vec<u8>);

impl Drop for SecretVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Run the plan. On failure the result still lists every step, and the
/// error is returned beside it.
pub fn apply(plan: Plan, opts: &ApplyOptions) -> (ApplyResult, Option<Error>) {
    let mut warnings = plan.warnings.clone();
    let mut progress=if opts.dry_run {None}else {
        if !is_root() {let e=Error::not_root();return(result(&plan,opts,warnings,plan_records(&plan,Status::NotRun),Some(&e)),Some(e));}
        match crate::progress::Progress::open(&plan) {
            Ok((p, more))=>{warnings.extend(more);Some(p)},Err(e)=>return(result(&plan,opts,warnings,plan_records(&plan,Status::NotRun),Some(&e)),Some(e)),
        }
    };
    let needs_passwords=plan.steps.iter().any(|step|!progress.as_ref().is_some_and(|p|p.done(step)) && matches!(&step.action,Action::Chroot{passwords:true,..}));
    let preflight = || -> Result<Option<SecretString>> {
        if !is_root() {
            return Err(Error::not_root().fix("run recsetup apply as root on the live system"));
        }
        if !needs_passwords {
            return Ok(None);
        }
        if !opts.passwords_stdin {
            return Err(Error::new(
                Code::PasswordInput,
                format!("the plan sets the password of {}, but --passwords-stdin was not given", plan.password_users.join(", ")),
            )
            .fix("pipe one name:password line per account into recsetup apply --passwords-stdin"));
        }
        read_passwords(&plan.password_users).map(Some)
    };
    let passwords = if opts.dry_run {
        if let Err(e) = preflight_dry(&plan, opts) {
            warnings.push(e.to_string());
        }
        match crate::progress::Progress::preview(&plan) {
            Ok(more) => warnings.extend(more),
            Err(e) => warnings.push(e.to_string()),
        }
        None
    } else {
        match preflight() {
            Ok(p) => p,
            Err(e) => return (result(&plan, opts, warnings, plan_records(&plan, Status::NotRun), Some(&e)), Some(e)),
        }
    };

    for (user, password) in passwords.iter().flat_map(|p| p.as_str().lines()).filter_map(|l| l.split_once(':')) {
        if password.chars().count() < SHORT_PASSWORD {
            warnings.push(format!("the password of {user} is weak: it has fewer than {SHORT_PASSWORD} characters"));
        }
    }

    if opts.dry_run {
        return (result(&plan, opts, warnings, plan_records(&plan, Status::Planned), None), None);
    }

    let mut records = Vec::with_capacity(plan.steps.len());
    let mut failure = None;
    let mut slot_b_checked = false;
    for step in &plan.steps {
        if failure.is_some() {
            records.push(record(step, Status::NotRun, None));
            continue;
        }
        // Root B is checked again right before the boot step writes anything: the
        // disk may have changed since the plan.
        if step.section == crate::plan::Section::Boot && !slot_b_checked {
            slot_b_checked = true;
            if let Some(boot) = plan.request.boot.as_ref().filter(|b| b.mode == recpart::types::InstallMode::Ab) {
                if let (Some(a), Some(b)) = (&boot.slot_a, &boot.slot_b) {
                    if let Err(e) = crate::plan::check_slot_b(a, b, boot.slot_b_erase.as_deref()) {
                        records.push(record(step, Status::Failed, None));
                        failure = Some(e);
                        continue;
                    }
                }
            }
        }
        if progress.as_ref().is_some_and(|p|p.done(step)) {
            records.push(record(step,Status::Done,Some((0,"Completed by this installation's earlier attempt".into(),String::new()))));
            continue;
        }
        // One line on stderr as each step starts, in every output mode, so a long step
        // (copying root A to root B) is not silent; stdout stays the result alone.
        eprintln!("recsetup: step {}/{}: {} ...", step.index, plan.steps.len(), step.description);
        match run(&plan.root, step, passwords.as_ref().map(SecretString::as_str), plan.target.profile.has_desktop()) {
            Ok(out) => {
                // A step that succeeded can still have something to tell.
                if let Some((_, stdout, _)) = &out {
                    warnings.extend(stdout.lines().filter_map(|l| l.strip_prefix(STEP_WARNING)).map(str::to_string));
                }
                match progress.as_mut().unwrap().completed(step) {
                    Ok(())=>records.push(record(step,Status::Done,out)),
                    Err(e)=>{records.push(record(step,Status::Failed,out));failure=Some(e);},
                }
            },
            Err((err, out)) => {
                records.push(record(step, Status::Failed, out));
                failure = Some(err);
            }
        }
    }
    if failure.is_none() {
        if let Err(e)=progress.as_mut().unwrap().finish(){failure=Some(e);}
    }
    (result(&plan, opts, warnings, records, failure.as_ref()), failure)
}

/// What a real apply would refuse, reported by a dry run as a warning.
fn preflight_dry(plan: &Plan, opts: &ApplyOptions) -> Result<()> {
    if !is_root() {
        return Err(Error::not_root().fix("run recsetup apply as root on the live system"));
    }
    if !plan.password_users.is_empty() && !opts.passwords_stdin {
        return Err(Error::new(Code::PasswordInput, "apply will need --passwords-stdin for this plan"));
    }
    Ok(())
}

fn result(plan: &Plan, opts: &ApplyOptions, warnings: Vec<String>, steps: Vec<StepRecord>, err: Option<&Error>) -> ApplyResult {
    ApplyResult {
        schema_version: APPLY_SCHEMA_VERSION,
        dry_run: opts.dry_run,
        target: plan.target.clone(),
        steps,
        warnings,
        notes: plan.notes.clone(),
        error: err.map(ErrorPayload::of),
    }
}

fn plan_records(plan: &Plan, status: Status) -> Vec<StepRecord> {
    plan.steps.iter().map(|s| record(s, status, None)).collect()
}

/// A finished command's exit status, stdout and stderr.
type Output = Option<(i32, String, String)>;

fn record(step: &Step, status: Status, out: Output) -> StepRecord {
    let (exit_status, stdout, stderr) = match out {
        Some((code, stdout, stderr)) => (Some(code), Some(stdout), Some(stderr)),
        None => (None, None, None),
    };
    StepRecord { step: step.clone(), status, exit_status, stdout, stderr }
}

/// `name:password` lines from stdin, one for each planned account, as the
/// chpasswd input in plan order.
fn read_passwords(users: &[String]) -> Result<SecretString> {
    let bad = |message: String| {
        Error::new(Code::PasswordInput, message)
            .fix(format!("pipe exactly one name:password line for each of: {}", users.join(", ")))
    };
    let mut raw = SecretVec(Vec::new());
    std::io::stdin()
        .take(MAX_PASSWORDS_BYTES + 1)
        .read_to_end(&mut raw.0)
        .map_err(|e| bad(format!("cannot read the passwords from stdin: {e}")))?;
    if raw.0.len() as u64 > MAX_PASSWORDS_BYTES {
        return Err(bad("password input on stdin exceeds the 1 MiB limit".into()));
    }
    let input = SecretString(match String::from_utf8(std::mem::take(&mut raw.0)) {
        Ok(s) => s,
        Err(e) => {
            let mut bad_bytes = e.into_bytes();
            zeroize_bytes(&mut bad_bytes);
            return Err(bad("cannot read the passwords from stdin: invalid UTF-8".into()));
        }
    });
    let mut given: BTreeMap<String, SecretString> = BTreeMap::new();
    for line in input.as_str().lines().filter(|l| !l.is_empty()) {
        let Some((name, password)) = line.split_once(':') else {
            return Err(bad("a stdin line has no ':' between the name and the password".into()));
        };
        if password.is_empty() {
            return Err(bad(format!("the password for '{name}' is empty")));
        }
        if !users.iter().any(|u| u == name) {
            return Err(bad(format!("stdin has a password for '{name}', which the plan does not set")));
        }
        if given.insert(name.to_string(), SecretString(password.to_string())).is_some() {
            return Err(bad(format!("stdin has two passwords for '{name}'")));
        }
    }
    let mut out = SecretString(String::new());
    for user in users {
        let password = given.get(user).ok_or_else(|| bad(format!("stdin has no password for '{user}'")))?;
        out.0.push_str(user);
        out.0.push(':');
        out.0.push_str(password.as_str());
        out.0.push('\n');
    }
    Ok(out)
}

/// Runs `argv` in the target through recchroot, as a plan's chroot step does
/// (`recsetup x11-keyboard` runs the setup program this way).
pub fn chroot(root: &Root, argv: Vec<String>) -> Result<()> {
    let mut session = Session::begin("recsetup")?;
    session.prepare_chroot(root.path())?;
    let program = argv[0].clone();
    let result = exec(session.chroot_command(root.path(), &argv), &program, None);
    session.close()?;
    match result {
        Ok(_) => Ok(()),
        Err((err, _)) => Err(err),
    }
}

/// `wifi` says whether the system has WiFi: the server variant is wired only.
fn run(root: &Root, step: &Step, passwords: Option<&str>, wifi: bool) -> std::result::Result<Output, (Error, Output)> {
    match &step.action {
        Action::Chroot { argv, passwords: wants } => {
            // The chroot recchroot enters: the host's /proc, /sys, /dev, /run
            // and DNS, and the target's own PATH.
            let mut session = Session::begin("recsetup").map_err(|e| (e, None))?;
            session.prepare_chroot(root.path()).map_err(|e| (e, None))?;
            let stdin = if *wants { passwords } else { None };
            let result = exec(session.chroot_command(root.path(), argv), &argv[0], stdin);
            match (session.close(), result) {
                (Err(e), Ok(out)) => Err((e, out)),
                (Err(e), Err(failed)) => {
                    eprintln!("recsetup: {e}");
                    Err(failed)
                }
                (Ok(()), result) => result,
            }
        }
        Action::Host { argv } => {
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]);
            exec(command, &argv[0], None)
        }
        Action::FetchParts { argv, env } => fetch_parts(argv, env, wifi),
        Action::HostScratch { argv, env, scratch } => {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::DirBuilderExt;
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]).envs(env.iter().map(|(k, v)| (k, v)));
            // Recipe requires its scratch pool to be private (0700).
            let made = (|| -> std::io::Result<()> {
                if let Some(parent) = std::path::Path::new(scratch).parent() {
                    std::fs::create_dir_all(parent)?;
                }
                match std::fs::DirBuilder::new().mode(0o700).create(scratch) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(scratch)?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(std::io::Error::other(
                                "scratch path exists and is not a non-symlink directory",
                            ));
                        }
                        let c_path = CString::new(std::path::Path::new(scratch).as_os_str().as_bytes())
                            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
                        let dfd = unsafe {
                            libc::open(
                                c_path.as_ptr(),
                                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                            )
                        };
                        if dfd < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(dfd, &mut st) } != 0 {
                            let err = std::io::Error::last_os_error();
                            unsafe { libc::close(dfd) };
                            return Err(err);
                        }
                        if st.st_uid != 0 {
                            unsafe { libc::close(dfd) };
                            return Err(std::io::Error::other(format!(
                                "scratch directory exists and is owned by uid {}, not root",
                                st.st_uid
                            )));
                        }
                        let rc = unsafe { libc::fchmod(dfd, 0o700) };
                        let err = std::io::Error::last_os_error();
                        unsafe { libc::close(dfd) };
                        if rc != 0 {
                            return Err(err);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            })()
            .map_err(|e| (Error::path_unresolvable(scratch, e), None));
            let result = match made {
                Ok(()) => exec(command, &argv[0], None),
                Err(failed) => Err(failed),
            };
            // Gone whether the command succeeded or failed.
            if let Err(e) = std::fs::remove_dir_all(scratch) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("recsetup: could not delete {scratch}: {e}; the folder can be deleted");
                }
            }
            result
        }
    }
}

/// `recupdate fetch-parts`. On failure it asks `fetch-parts --list` which parts are still
/// missing, and the error says so with the way forward (the network, or `--parts-from`).
fn fetch_parts(argv: &[String], env: &[(String, String)], wifi: bool) -> std::result::Result<Output, (Error, Output)> {
    let command = |list: bool| {
        let mut command = Command::new(&argv[0]);
        command.arg(&argv[1]);
        if list {
            command.arg("--list");
        }
        command.args(&argv[2..]).envs(env.iter().map(|(k, v)| (k, v)));
        command
    };
    // recupdate's last stderr line is its reason (`recupdate: <reason>`).
    let reason_of = |stderr: &str| {
        stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().trim_start_matches("recupdate: ").to_string())
    };
    let (err, out) = match exec(command(false), &argv[0], None) {
        Ok(out) => return Ok(out),
        Err(failed) => failed,
    };
    let reason = out
        .as_ref()
        .and_then(|(_, _, stderr)| reason_of(stderr))
        .unwrap_or_else(|| err.message.clone());
    let missing = match command(true).output() {
        Ok(o) if o.status.success() => missing_parts(&String::from_utf8_lossy(&o.stdout)),
        Ok(o) => Err(reason_of(&String::from_utf8_lossy(&o.stderr)).unwrap_or_else(|| "it failed".into())),
        Err(e) => Err(e.to_string()),
    };
    let mut text = match missing {
        Ok(list) if !list.is_empty() => format!("Parts still to fetch: {}.", list.join(", ")),
        Ok(_) => "Every part is fetched already.".to_string(),
        Err(why) => format!("The list of parts could not be read either: {why}."),
    };
    let wifi = if wifi {
        ", or for WiFi run 'nmcli device wifi list' and then 'nmcli --ask device wifi connect NETWORK'"
    } else {
        ""
    };
    text.push_str(&format!(
        " Way forward: connect this live session to the network (NetworkManager is running: plug in a \
         network cable{wifi}), or give the folder that holds the release's parts (release.json, \
         release.json.sig and the parts-*.tar.zst files) with --parts-from DIR, then run the same command \
         again. Parts already fetched are kept.",
    ));
    let error = Error::tool_failed(&argv[0], &reason).fix(text.clone());
    let (code, stdout, _) = out.unwrap_or((-1, String::new(), String::new()));
    Err((error, Some((code, stdout, format!("{reason}\n{text}\n")))))
}

/// The parts `fetch-parts --list` reports as not present, as `name (size)`.
fn missing_parts(listing: &str) -> std::result::Result<Vec<String>, String> {
    let value: serde_json::Value = serde_json::from_str(listing).map_err(|e| format!("its list is not JSON ({e})"))?;
    let parts = value["parts"].as_array().ok_or("its list has no parts array")?;
    Ok(parts
        .iter()
        .filter(|p| p["present"] != true)
        .map(|p| format!("{} ({})", p["name"].as_str().unwrap_or("?"), human_size(p["size"].as_u64().unwrap_or(0))))
        .collect())
}

fn human_size(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    let mib = bytes as f64 / MIB;
    if mib >= 1024.0 {
        format!("{:.1} GiB", mib / 1024.0)
    } else {
        format!("{:.0} MiB", mib)
    }
}

fn exec(mut command: Command, name: &str, stdin: Option<&str>) -> std::result::Result<Output, (Error, Output)> {
    command
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| (Error::command_failed(name, e), None))?;
    let stdin_pipe = child.stdin.take();
    // Write stdin on a scoped thread while draining stdout and stderr, so a
    // child producing >64 KiB of output before reading stdin EOF cannot deadlock.
    // Dropping the pipe closes it, so the child sees the end of its input.
    let err_pipe = child.stderr.take();
    let (written, output, stderr) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> std::io::Result<()> {
            if let (Some(input), Some(mut pipe)) = (stdin, stdin_pipe) {
                pipe.write_all(input.as_bytes())?;
            }
            Ok(())
        });
        let passed_on = s.spawn(|| err_pipe.map_or_else(Vec::new, pass_on));
        let output = child.wait_with_output();
        let stderr = passed_on.join().unwrap_or_default();
        let written = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer thread panicked")));
        (written, output, stderr)
    });
    let output = output.map_err(|e| (Error::command_failed(name, e), None))?;
    // A signal death has no exit code: -1 in the record.
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    let failed = if !output.status.success() {
        Some(Error::tool_failed(name, &format!("{} ({})", stderr.trim(), target_root::status_text(output.status))))
    } else if let Err(e) = written {
        Some(Error::tool_failed(name, &format!("it did not read its input: {e}")))
    } else {
        None
    };
    match failed {
        None => Ok(Some((code, stdout, stderr))),
        Some(err) => Err((
            err.fix("fix the cause shown in the step's output, then run the plan again; completed steps are reused from installation progress"),
            Some((code, stdout, stderr)),
        )),
    }
}

/// Copies `from` to stderr until it ends and returns what it carried. A stderr
/// that cannot be written to does not stop the step.
fn pass_on(mut from: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = std::io::stderr().write_all(&buf[..n]);
                kept.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    // What follows, the error document included, starts on a line of its own.
    if kept.last().is_some_and(|&b| b != b'\n') {
        let _ = std::io::stderr().write_all(b"\n");
    }
    kept
}

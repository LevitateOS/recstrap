//! Durable progress for one personalization request. Secrets are never stored.
//!
//! `apply.json` under the target's `/var/lib/recsetup` holds the request being
//! applied and the commands of its steps that finished. A new request is
//! weighed against it by these rules, in order; the first that matches decides:
//!
//! 1. The file belongs to another filesystem or format: refused.
//! 2. The same request (boot device paths aside): resumed, also after `recab
//!    init` saved its record, which is the retry recab asks for.
//! 3. A different request (or `--restart`) once `recab init` ran: refused; root
//!    B is a copy of root A from then on.
//! 4. Nothing saved, or the saved request finished: started.
//! 5. A boot request over an unfinished configuration request: refused unless
//!    `--boot-unfinished`.
//! 6. A different request with configuration in it that leaves behind what the
//!    earlier one did (autologin, the guest session, a root password, a user it
//!    drops or changes):
//!    refused unless `--keep-earlier`, also with `--restart`, which undoes
//!    nothing. A boot-only request is not compared.
//! 7. Otherwise the new request replaces the saved one; the finished commands
//!    are kept, so identical steps are skipped and changed ones run.
//!    `--restart` forgets them instead.
//!
//! The passwords step always runs: its command never changes (the secrets come
//! from stdin), so it cannot be matched as done.
use crate::plan::{shell_quote, Action, Plan, Step, SETUP_PROGRAM};
use crate::request::SetupRequest;
use crate::target::{account_names, Root};
use distro_profile::PackageBackend;
use install_tools::error::{Code, Error, Result};
use serde::{Deserialize, Serialize};
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
};

const PROGRESS_DIR: &str = "var/lib/recsetup";
const INSTALLATION_RECORD: &str = "/var/lib/recab/installation.json";

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    filesystem: String,
    request: serde_json::Value,
    completed: Vec<String>,
    finished: bool,
}
pub struct Progress {
    file: PathBuf,
    saved: Saved,
    _lock: File,
}
fn fail(message: impl Into<String>) -> Error {
    Error::new(Code::UnsafeTargetPath, message).fix(format!(
        "check the target's /{PROGRESS_DIR}: it must be a root-owned directory that only root can write"
    ))
}
// Media/device paths may change when resuming the same target, and the boot
// overrides (--slot-b-erase, --esp-type-any, --take-fallback) are added after a
// refusal. Recab owns validation of the actual partition identities and frozen
// artifact hashes.
fn identity(mut request: serde_json::Value) -> serde_json::Value {
    if let Some(boot) = request.get_mut("boot").and_then(|b| b.as_object_mut()) {
        for path in [
            "kernel",
            "initrd",
            "slot_a",
            "slot_b",
            "root_device",
            "slot_b_erase",
            "esp_type_any",
            "take_fallback",
        ] {
            boot.remove(path);
        }
    }
    request
}

/// The passwords step: `chpasswd` fed from stdin.
fn is_passwords(step: &Step) -> bool {
    matches!(&step.action, Action::Chroot { passwords: true, .. })
}

/// The setting a command writes, for those where the last value replaces the
/// one before.
fn setting(command: &str) -> Option<&str> {
    if command.starts_with("recsetup x11-keyboard ") {
        return Some("x11-keyboard");
    }
    let mut words = command.split_once(" -- ")?.1.split_whitespace();
    if words.next() != Some(SETUP_PROGRAM) {
        return None;
    }
    words.next().filter(|name| ["timezone", "locale", "formats", "keymap", "hostname", "autologin"].contains(name))
}

/// What the finished commands of the saved request did, read from the commands
/// themselves (`recchroot <root> -- <program> <args>`).
#[derive(Default)]
struct Finished {
    autologin: Option<String>,
    guest: bool,
    users: Vec<String>,
    passwords: bool,
}

fn finished_of(completed: &[String]) -> Finished {
    let mut done = Finished::default();
    for command in completed {
        let Some((_, inner)) = command.split_once(" -- ") else { continue };
        let words: Vec<&str> = inner.split_whitespace().collect();
        match words.as_slice() {
            ["chpasswd", ..] => done.passwords = true,
            [program, "autologin", user, ..] if *program == SETUP_PROGRAM => done.autologin = Some(user.to_string()),
            [program, "user", name, ..] if *program == SETUP_PROGRAM => done.users.push(name.to_string()),
            [program, "guest", "on"] if *program == SETUP_PROGRAM => done.guest = true,
            _ => {}
        }
    }
    done
}

/// The value the login screen's settings give `key`, if any.
fn login_setting<'a>(settings: &'a str, key: &str) -> Option<&'a str> {
    settings
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, value)| value.trim())
}

/// Forgets the finished account commands whose result the target no longer has
/// (the user removed, automatic login or the guest session turned off by hand):
/// they are neither left over nor done.
fn forget_undone(root: &Root, completed: &mut Vec<String>) -> Result<()> {
    let users = account_names(root, "etc/passwd")?;
    let login = root.read("etc/reclogin.conf")?.unwrap_or_default();
    let autologin = login_setting(&login, "autologin").is_some_and(|user| !user.is_empty());
    let guest = login_setting(&login, "guest") == Some("on");
    completed.retain(|command| {
        let done = finished_of(std::slice::from_ref(command));
        done.users.iter().all(|user| users.contains(user))
            && (done.autologin.is_none() || autologin)
            && (!done.guest || guest)
    });
    Ok(())
}

/// Whether root's password is locked (or empty) in the target.
fn root_locked(root: &Root) -> bool {
    let shadow = root.read("etc/shadow").ok().flatten().unwrap_or_default();
    shadow
        .lines()
        .find_map(|line| line.strip_prefix("root:"))
        .map(|rest| rest.split(':').next().unwrap_or_default())
        .is_some_and(|hash| hash.is_empty() || hash.starts_with(['!', '*']))
}

impl Progress {
    /// Opens (and locks) the target's progress for `plan` and decides how the
    /// request goes on; the warnings are for the result.
    pub fn open(plan: &Plan) -> Result<(Self, Vec<String>)> {
        // Do not follow image-supplied directory links into the live host.
        let mut dir = plan.root.path().to_path_buf();
        for name in ["var", "lib", "recsetup"] {
            dir.push(name);
            match fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&dir)?;
                    fs::set_permissions(
                        &dir,
                        fs::Permissions::from_mode(if name == "recsetup" { 0o700 } else { 0o755 }),
                    )?;
                }
                Ok(m) if m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 => {}
                Ok(_) => {
                    return Err(fail(
                        "installation progress needs real root-owned state directories",
                    ))
                }
                Err(e) => return Err(e.into()),
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("apply.lock"))?;
        let meta = lock.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 {
            return Err(fail("unsafe installation progress lock"));
        }
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::new(Code::UnsafeTargetPath, "another recsetup apply owns this installation")
                .fix("wait for the other recsetup apply on this target to end, then run the command again"));
        }
        let file = dir.join("apply.json");
        let saved = read_saved(&file)?;
        let (saved, warnings) = decide(plan, saved, filesystem_of(plan)?)?;
        let progress = Self {
            file,
            saved,
            _lock: lock,
        };
        progress.save()?;
        Ok((progress, warnings))
    }

    /// What `open` would decide, without writing or locking anything: `recsetup
    /// plan` shows the refusal (or the warnings) before anything runs. Nothing
    /// is checked when the saved progress cannot be read (not root).
    pub fn preview(plan: &Plan) -> Result<Vec<String>> {
        let file = plan.root.path().join(PROGRESS_DIR).join("apply.json");
        let saved = match read_saved(&file) {
            Ok(saved) => saved,
            Err(_) if !target_root::is_root() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let filesystem = match filesystem_of(plan) {
            Ok(fs) => fs,
            Err(_) if !target_root::is_root() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        decide(plan, saved, filesystem).map(|(_, warnings)| warnings)
    }

    pub fn done(&self, step: &Step) -> bool {
        // Even after a lost success response, recab must revalidate both roots
        // and entries before the installer can claim it is ready to reboot.
        if matches!(&step.action,crate::plan::Action::Host{argv} if argv.first().is_some_and(|p|p=="recab") && argv.get(1).is_some_and(|p|p=="init"))
        {
            return false;
        }
        // The passwords step's command is the same for any password, so a
        // corrected one would be skipped as done: it always runs.
        if is_passwords(step) {
            return false;
        }
        self.saved.completed.contains(&step.command)
    }
    pub fn completed(&mut self, step: &Step) -> Result<()> {
        if !self.saved.completed.contains(&step.command) {
            // An earlier value of the same setting is no longer in the target:
            // asking for it again has to run again.
            if let Some(name) = setting(&step.command) {
                self.saved.completed.retain(|command| setting(command) != Some(name));
            }
            self.saved.completed.push(step.command.clone());
            self.save()?;
        }
        Ok(())
    }
    pub fn finish(&mut self) -> Result<()> {
        self.saved.finished = true;
        self.save()
    }
    fn save(&self) -> Result<()> {
        let data = serde_json::to_vec(&self.saved).map_err(|e| fail(e.to_string()))?;
        target_root::write_durable(&self.file, &data, Some(0o600))?;
        Ok(())
    }
}

/// The target filesystem's identity, as the progress file records it.
fn filesystem_of(plan: &Plan) -> Result<String> {
    let table = target_root::mount_table()?;
    let mount = target_root::mount_holding(&table, plan.root.path())?
        .ok_or_else(|| fail("installation target has no filesystem"))?;
    Ok(match target_root::blkid_tag(Path::new(&mount.source), "UUID")? {
        Some(uuid) => format!("UUID={uuid}:{}", mount.root.display()),
        None => format!("{}:{}", mount.source, plan.root.path().display()),
    })
}

fn read_saved(file: &Path) -> Result<Option<Saved>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(input) => {
            let m = input.metadata()?;
            if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.len() > 4 * 1024 * 1024 {
                return Err(fail(format!(
                    "'{}' is not a root-only file of at most 4 MiB",
                    file.display()
                )));
            }
            let mut text = String::new();
            input.take(4 * 1024 * 1024 + 1).read_to_string(&mut text)?;
            serde_json::from_str::<Saved>(&text).map(Some).map_err(|e| {
                Error::new(Code::UnsafeTargetPath, format!("'{}' cannot be read: {e}", file.display()))
                    .fix("remove that file and run the command again; every step then runs")
            })
        }
    }
}

/// The rules (see the module docs): the progress to go on with, and warnings.
fn decide(plan: &Plan, saved: Option<Saved>, filesystem: String) -> Result<(Saved, Vec<String>)> {
    let root = plan.root.path();
    let r = root.display().to_string();
    let file = root.join(PROGRESS_DIR).join("apply.json");
    let overrides = plan.request.overrides;
    let request = serde_json::to_value(&plan.request).map_err(|e| fail(e.to_string()))?;

    // 1. Another filesystem or format.
    if let Some(s) = &saved {
        if s.version != 1 {
            return Err(Error::new(
                Code::UnsafeTargetPath,
                format!(
                    "'{}' has format version {}, and this recsetup reads version 1 only: it was written by another recsetup",
                    file.display(),
                    s.version
                ),
            )
            .fix("finish that attempt with the recsetup that wrote it, or remove that file and run the command again (every step then runs)"));
        }
        if s.filesystem != filesystem {
            let theirs = s.filesystem.split(':').next().unwrap_or(&s.filesystem);
            let ours = filesystem.split(':').next().unwrap_or(&filesystem);
            return Err(Error::new(
                Code::UnsafeTargetPath,
                format!("'{}' was written for filesystem {theirs} but '{r}' is {ours}", file.display()),
            )
            .fix("if you re-created the filesystems, remove that file and run the command again"));
        }
    }
    // 2. The same request resumes.
    if let Some(mut s) = saved {
        forget_undone(&plan.root, &mut s.completed)?;
        if !overrides.restart && identity(s.request.clone()) == identity(request.clone()) {
            s.request = request;
            s.finished = false;
            return Ok((s, Vec::new()));
        }
        return decide_changed(plan, s, request, filesystem);
    }
    // 3. A different request once recab init ran.
    if plan.root.read(INSTALLATION_RECORD)?.is_some() {
        return Err(initialized(&r));
    }
    // 4. Nothing saved.
    Ok((Saved { version: 1, filesystem, request, completed: vec![], finished: false }, Vec::new()))
}

fn initialized(r: &str) -> Error {
    Error::new(
        Code::UnsafeTargetPath,
        format!(
            "'{r}' already has an A/B installation ('{r}{INSTALLATION_RECORD}'): root B is a copy of root A, so changing root A now would make them differ"
        ),
    )
    .fix("run the same command again to retry it, make this change on the installed system after it boots, or start the install again from the disk step")
}

/// Rows 3 to 7: a saved request that differs from the new one (or `--restart`).
fn decide_changed(
    plan: &Plan,
    mut s: Saved,
    request: serde_json::Value,
    filesystem: String,
) -> Result<(Saved, Vec<String>)> {
    let root = plan.root.path();
    let r = root.display().to_string();
    let overrides = plan.request.overrides;
    let mut warnings = Vec::new();
    // 3.
    if plan.root.read(INSTALLATION_RECORD)?.is_some() {
        return Err(initialized(&r));
    }
    // 4.
    if s.finished {
        return Ok((Saved { version: 1, filesystem, request, completed: vec![], finished: false }, warnings));
    }
    let earlier: Option<SetupRequest> = serde_json::from_value(s.request.clone()).ok();
    // 5. A boot request over an unfinished configuration request.
    let saved_boot = s.request.get("boot").is_some_and(|b| !b.is_null());
    let boot_over_config = !saved_boot && plan.request.boot.is_some();
    if boot_over_config {
        if !overrides.boot_unfinished {
            return Err(unfinished_configuration(plan, &s, earlier.as_ref()));
        }
        warnings.push(
            "the configuration request did not finish and --boot-unfinished was given: finish the configuration on the booted system"
                .to_string(),
        );
    }
    // 6. What the earlier attempt did that this request does not undo. A
    // boot-only request names no configuration, so it undoes nothing and is not
    // compared. --restart repeats steps but undoes nothing, so it is compared.
    if !boot_over_config && !boot_only(&plan.request) {
        let residue = residue(plan, &s, earlier.as_ref());
        if !residue.is_empty() && !overrides.keep_earlier {
            let mut text = String::from(
                "refused: the earlier, unfinished attempt changed things this request does not undo:\n",
            );
            for item in &residue {
                text.push_str(&format!("  {item}\n"));
            }
            return Err(Error::new(Code::InvalidRequest, text.trim_end().to_string()).fix(
                "undo these and run the command again, or keep them with --keep-earlier (--restart runs every step again but undoes none of these)",
            ));
        }
        for item in residue {
            warnings.push(format!("kept from the earlier attempt (--keep-earlier): {}", item.replace('\n', " ")));
        }
    }
    // 7. Replace (or restart).
    if overrides.restart {
        s.completed.clear();
        warnings.push(
            "the earlier, unfinished request was replaced and every step of this request runs (--restart)".to_string(),
        );
    } else {
        warnings.push(
            "the earlier, unfinished request was replaced; steps it finished that this request repeats are not run again"
                .to_string(),
        );
    }
    s.request = request;
    s.finished = false;
    Ok((s, warnings))
}

/// A request with no configuration in it: the boot step alone, with the machine id
/// and services that go with it.
fn boot_only(request: &SetupRequest) -> bool {
    request.boot.is_some()
        && request.timezone.is_none()
        && request.locale.is_none()
        && request.formats.is_none()
        && request.keymap.is_none()
        && request.hostname.is_none()
        && !request.root_password
        && request.users.is_empty()
        && request.autologin.is_none()
        && !request.guest
}

/// The refusal of a boot request while the configuration request is unfinished,
/// with the steps that did not run (the saved request's plan, rebuilt read-only).
fn unfinished_configuration(plan: &Plan, s: &Saved, earlier: Option<&SetupRequest>) -> Error {
    let r = plan.root.path().display().to_string();
    let not_run = earlier
        .and_then(|request| crate::plan::build(plan.root.clone(), plan.target.clone(), request.clone()).ok())
        .map(|earlier_plan| {
            earlier_plan
                .steps
                .iter()
                .filter(|step| is_passwords(step) || !s.completed.contains(&step.command))
                .map(|step| step.description.clone())
                .collect::<Vec<_>>()
        });
    let list = match not_run {
        Some(steps) if !steps.is_empty() => steps.join(", "),
        Some(_) => "(none; it stopped before it could record that it finished)".to_string(),
        None => "(the list cannot be rebuilt from the saved request)".to_string(),
    };
    Error::new(
        Code::InvalidRequest,
        format!(
            "refused: the configuration request in '{r}/{PROGRESS_DIR}/apply.json' did not finish:\n  these steps did not run: {list}\nThe boot step copies root A to root B; after it, configuration can only change on the booted system."
        ),
    )
    .fix("finish the configuration first: run system-setup and choose Run again, or run the same recsetup apply command again. To install the boot loader anyway and configure the booted system later, pass --boot-unfinished")
}

/// What the earlier, unfinished attempt left that `new` neither repeats nor
/// undoes, each with the command that undoes it.
fn residue(plan: &Plan, s: &Saved, earlier: Option<&SetupRequest>) -> Vec<String> {
    let new = &plan.request;
    let done = finished_of(&s.completed);
    let root = shell_quote(&plan.root.path().display().to_string());
    let remove_user = match plan.target.profile.packages {
        PackageBackend::Apk => "deluser --remove-home",
        PackageBackend::Rpm => "userdel -r",
    };
    let mut items = Vec::new();
    if let (Some(user), None) = (&done.autologin, &new.autologin) {
        items.push(format!(
            "it turned on autologin for '{user}'; to turn it off:\n    recchroot {root} -- sed -i '/^[[:space:]]*autologin/d' /etc/reclogin.conf"
        ));
    }
    if done.guest && !new.guest {
        items.push(format!(
            "it turned on the guest session; to turn it off:\n    recchroot {root} -- {SETUP_PROGRAM} guest off"
        ));
    }
    for name in &done.users {
        let before = earlier.and_then(|e| e.users.iter().find(|u| &u.name == name));
        let after = new.users.iter().find(|u| &u.name == name);
        let describe = |u: &crate::request::UserRequest| {
            let mut parts = Vec::new();
            parts.push(if u.admin { "with admin rights".to_string() } else { "without admin rights".to_string() });
            if !u.groups.is_empty() {
                parts.push(format!("in groups {}", u.groups.join(",")));
            }
            if let Some(shell) = &u.shell {
                parts.push(format!("with shell {shell}"));
            }
            parts.join(", ")
        };
        match (before, after) {
            (_, None) => items.push(format!(
                "it created user '{name}'; this request does not name '{name}'. To remove it:\n    recchroot {root} -- {remove_user} {name}"
            )),
            (Some(b), Some(a)) if b.admin != a.admin || b.groups != a.groups || b.shell != a.shell => items.push(format!(
                "it created user '{name}' {}; this request names '{name}' {}. An existing user is left as it is. To create it again:\n    recchroot {root} -- {remove_user} {name}",
                describe(b),
                describe(a)
            )),
            _ => {}
        }
    }
    let root_password_before = earlier.is_some_and(|e| e.root_password);
    if done.passwords && root_password_before && !new.root_password && !root_locked(&plan.root) {
        items.push(format!(
            "it set a password for root; this request does not. To lock root again:\n    recchroot {root} -- passwd -l root"
        ));
    }
    items
}

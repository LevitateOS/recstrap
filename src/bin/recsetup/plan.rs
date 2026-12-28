//! The plan: a request, checked against the target, as the ordered steps
//! apply runs. Each step carries the exact command it stands for, so the
//! plan is also the manual install for anyone who would rather type it.

use crate::request::{check_hostname, check_username, invalid, SetupRequest};
use crate::target::{self, Root, Target};
use install_tools::error::{Code, Error, Result};
use install_tools::output::ErrorPayload;
use target_root::mount_table;
use recinit::live::{
    INITRAMFS_INSTALLED_ISO_PATH, INITRAMFS_LIVE_ISO_PATH, KERNEL_ISO_PATH, LIVE_MEDIA_DIR,
};
use recpart::slot::{self, PartitionFacts, SlotCheck};
use recpart::types::InstallMode;
use distro_profile::{Desktop, Libc, DESKTOP_SESSION_GROUPS};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const PLAN_SCHEMA_VERSION: u32 = 2;
pub const SETUP_PROGRAM: &str = "/usr/libexec/recipe-system-setup";
/// Recipe's mark in a root whose effects are still to run.
const EFFECTS_DUE: &str = "usr/lib/recipe/effects-due";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// The default software set, installed through Recipe.
    Software,
    Timezone,
    Locale,
    /// The locale of dates, numbers, currency and paper sizes.
    Formats,
    Keymap,
    Hostname,
    Users,
    Passwords,
    /// A desktop system's display manager logging a user in by itself.
    Autologin,
    /// The login screen offering a guest session without a password.
    Guest,
    /// systemd-boot, the boot entries and the installed kernel (recab init).
    Boot,
    MachineId,
    Services,
}

/// What a step does.
#[derive(Debug, Clone)]
pub enum Action {
    /// Run in the target through recchroot; `passwords` feeds it the
    /// `name:password` lines read from stdin.
    Chroot { argv: Vec<String>, passwords: bool },
    /// Run on the live system.
    Host { argv: Vec<String> },
    /// Run on the live system with `env` set, then delete the folder
    /// `scratch` whether the command succeeded or failed.
    HostScratch { argv: Vec<String>, env: Vec<(String, String)>, scratch: String },
    /// Run `recupdate fetch-parts` on the live system with `env` set. When it fails, the
    /// step's error lists the parts still missing and the way forward.
    FetchParts { argv: Vec<String>, env: Vec<(String, String)> },
}

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub index: usize,
    pub section: Section,
    pub description: String,
    /// The shell command this step is.
    pub command: String,
    #[serde(skip)]
    pub action: Action,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub schema_version: u32,
    pub target: Target,
    pub request: SetupRequest,
    pub steps: Vec<Step>,
    /// Things that do not stop the plan but are worth a look first.
    pub warnings: Vec<String>,
    /// Steps left out because the target already has what they do.
    pub notes: Vec<String>,
    /// The accounts whose passwords apply reads from stdin, in order.
    pub password_users: Vec<String>,
    /// A boot request: what the roots are, and the root B check (A/B).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_check: Option<BootCheck>,
    /// What `apply` would refuse about this request against an earlier, unfinished
    /// one kept in the target (an unfinished configuration under a boot request,
    /// what the earlier one left): the refusal, with its fix. `plan` reports it
    /// instead of failing, so a front end can still read the steps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<ErrorPayload>,
    #[serde(skip)]
    pub root: Root,
}

/// The boot step's devices as blkid and sysfs see them, and, on A/B, the structural
/// root B check (`recpart::slot`). `recab init` runs the full check again (content
/// included) and stays the authority.
#[derive(Debug, Clone, Serialize)]
pub struct BootCheck {
    /// Root A then root B (A/B), or the one root (mutable).
    pub roots: Vec<PartitionFacts>,
    /// Why root B is not root B of this install; empty when it passes.
    pub problems: Vec<String>,
    /// The partitions on root A's disk that pass the check.
    pub candidates: Vec<PartitionFacts>,
    pub passed: bool,
    /// `--slot-b-erase` names root B's PARTUUID: a refused root B is erased anyway.
    pub erase: bool,
}

/// The root B check, as the plan and apply (right before the boot step) run it:
/// refused unless it passes or `erase` is root B's exact PARTUUID.
pub fn check_slot_b(a: &Path, b: &Path, erase: Option<&str>) -> Result<SlotCheck> {
    let check = slot::slot_b_structure(a, b);
    if let Some(erase) = erase {
        return match &check.slot_b.partuuid {
            Some(uuid) if uuid.eq_ignore_ascii_case(erase.trim()) => Ok(check),
            Some(uuid) => Err(Error::new(
                Code::BootDeviceMismatch,
                format!(
                    "{} '{erase}' is not the PARTUUID of --slot-b '{}' (its PARTUUID is {uuid})",
                    slot::ERASE_FLAG,
                    b.display()
                ),
            )
            .fix(format!(
                "copy the PARTUUID from the root B refusal, or leave {} out to have root B checked",
                slot::ERASE_FLAG
            ))),
            None => Err(Error::new(
                Code::BootDeviceMismatch,
                format!("the PARTUUID of --slot-b '{}' cannot be read, so {} cannot be checked against it", b.display(), slot::ERASE_FLAG),
            )
            .fix("pass a partition of a GPT disk as --slot-b, and run as root")),
        };
    }
    if check.passed {
        return Ok(check);
    }
    Err(Error::new(Code::BootDeviceMismatch, format!("refused: {}", slot::refusal_text(&check, &check.problems)))
        .fix("pass the empty root B partition recpart made (listed above) as --slot-b"))
}

/// The console keymap the configuration step wrote into the target, if any:
/// systemd's `KEYMAP=` in `etc/vconsole.conf`, OpenRC's `keymap="..."` in
/// `etc/conf.d/loadkeys`.
fn target_keymap(root: &Root, init: distro_profile::InitSystem) -> Option<String> {
    use distro_profile::InitSystem;
    let (file, key) = match init {
        InitSystem::Systemd => ("etc/vconsole.conf", "KEYMAP"),
        _ => ("etc/conf.d/loadkeys", "keymap"),
    };
    let text = root.read(file).ok()??;
    for line in text.lines() {
        let line = line.trim();
        let Some(value) = line.strip_prefix(key) else {
            continue;
        };
        let value = value.trim_start_matches([' ', '\t', '=']).trim();
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        let value = value.trim();
        if !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Some(value.to_string());
        }
    }
    None
}

/// Quote one word for a POSIX shell, leaving plain words bare.
pub fn shell_quote(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}

fn shell_line(argv: &[String]) -> String {
    argv.iter()
        .map(|w| shell_quote(w))
        .collect::<Vec<_>>()
        .join(" ")
}

struct Builder<'a> {
    root: &'a Root,
    steps: Vec<Step>,
}

impl Builder<'_> {
    fn push(&mut self, section: Section, description: impl Into<String>, action: Action) {
        let root = self.root;
        let command = match &action {
            Action::Chroot { argv, .. } => format!(
                "recchroot {} -- {}",
                shell_quote(&root.path().to_string_lossy()),
                shell_line(argv)
            ),
            Action::Host { argv } => shell_line(argv),
            Action::HostScratch { argv, env, scratch } => {
                let env: String = env.iter().map(|(k, v)| format!("{k}={} ", shell_quote(v))).collect();
                format!("{env}{}; rm -rf {}", shell_line(argv), shell_quote(scratch))
            }
            Action::FetchParts { argv, env } => {
                let env: String = env.iter().map(|(k, v)| format!("{k}={} ", shell_quote(v))).collect();
                format!("{env}{}", shell_line(argv))
            }
        };
        self.steps.push(Step {
            index: self.steps.len() + 1,
            section,
            description: description.into(),
            command,
            action,
        });
    }

    fn setup(&mut self, section: Section, description: impl Into<String>, args: &[&str]) {
        let mut argv = vec![SETUP_PROGRAM.to_string()];
        argv.extend(args.iter().map(|arg| arg.to_string()));
        self.push(
            section,
            description,
            Action::Chroot {
                argv,
                passwords: false,
            },
        );
    }
}

fn unavailable(message: impl Into<String>, fix: impl Into<String>) -> Error {
    Error::new(Code::ChoiceUnavailable, message).fix(fix)
}

pub fn build(root: Root, target: Target, request: SetupRequest) -> Result<Plan> {
    let mut b = Builder {
        root: &root,
        steps: Vec::new(),
    };
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    let r = root.path().display().to_string();
    let inspect_hint =
        |what: &str| format!("choose one that `recsetup inspect --root {r}` lists under {what}");
    // Homes live in /var/home (the image's /home links there). An A/B
    // install mounts a fresh STATE partition at /var, which lacks it.
    b.push(
        Section::Users,
        "Create /var/home, where /home points",
        Action::Host {
            argv: vec![
                "install".into(),
                "-d".into(),
                "-m".into(),
                "0755".into(),
                "--".into(),
                format!("{r}/var/home"),
            ],
        },
    );
    // The software step: the default set the live medium carries, installed
    // into the target through Recipe before anything is personalized, so the
    // users made below join the groups its packages bring, and the keyboard
    // and login steps find its display server and display manager. One
    // system change: Recipe writes every group with a receipt, then runs the
    // target's effects recipe (/usr/lib/recipe/effects.rhai) once, at the end.
    // On A/B it lands in root A before the boot step copies root A to root B.
    let missing: Vec<&String> = match installed_names(&r) {
        Some(held) => target.default_set.iter().filter(|name| !held.contains(*name)).collect(),
        None => target.default_set.iter().collect(),
    };
    // Recipe keeps this mark while the lists it rebuilds after a change (icons,
    // fonts, file types) lack one: its effects failed or were cut off. The same
    // install then does only that.
    let effects_due = root.is_file(EFFECTS_DUE);
    if !target.default_set.is_empty() && missing.is_empty() && !effects_due {
        notes.push(format!(
            "The default software set ({} recipes) is already installed in the target; its step is not run again",
            target.default_set.len()
        ));
        // An install cut off after the programs were written leaves these.
        for dir in [install_tools::FETCHED_PARTS_DIR, "/.recipe-install", "/var/lib/recipe-install"] {
            if root.is_dir(dir.trim_start_matches('/')) {
                b.push(
                    Section::Software,
                    format!("Remove what an earlier software step left in {r}{dir}"),
                    Action::Host { argv: vec!["rm".into(), "-rf".into(), "--one-file-system".into(), "--".into(), format!("{r}{dir}")] },
                );
            }
        }
    } else if !target.default_set.is_empty() {
        let recipes = format!("{}/recipes", install_tools::DEFAULT_SET_DIR);
        // The live medium's /var and home are in memory, too small for the
        // desktop set: scratch, producer state, logs and published outputs go
        // to the target disk (/var is mounted under the target by now, on A/B
        // too: the step above writes /var/home into it), and nothing is kept.
        // Under /var/lib, not /var/tmp: Ginux's helper only enters a state
        // root whose every level is root-owned without group/other write, and
        // /var/tmp is 1777. The Ginux image cache and each run's 16 GiB work
        // layer live here too, so the live / (RAM tmpfs) cannot clamp the work
        // space and fail the inject; HostScratch deletes the folder afterwards.
        // Root reaches the helper directly (no guard pin to
        // /var/lib/recipe/ginux): for root the guard allows any image, and the
        // helper already applies images as root.
        // Place scratch on ROOT_A for a small set when it has >= 5 GiB free so
        // Recipe's journal::stage() renames files into ROOT_A in O(1) instead
        // of copying across partitions from /var (STATE). A desktop default
        // set builds many overlapping dependency outputs and fills a 12 GiB
        // ROOT_A, so it uses STATE like a tight ROOT_A does.
        const MIN_ROOT_SCRATCH_BYTES: u64 = 5 * 1024 * 1024 * 1024;
        let scratch = if !target.desktop
            && free_bytes_at(root.path()).unwrap_or(0) >= MIN_ROOT_SCRATCH_BYTES
        {
            format!("{r}/.recipe-install")
        } else {
            format!("{r}/var/lib/recipe-install")
        };
        // The release medium carries no package cache: the parts of the default set's downloads
        // are fetched first (`recupdate fetch-parts`, from the network or from
        // `--parts-from`). The live medium's memory cannot hold them, so their download folder
        // and the unpacked package cache are on the target disk, removed after the install.
        let parts = format!("{r}{}", install_tools::FETCHED_PARTS_DIR);
        let mut fetch: Vec<String> = vec!["recupdate".into(), "fetch-parts".into()];
        if let Some(dir) = &request.parts_from {
            fetch.push("--from".into());
            fetch.push(dir.to_string_lossy().into_owned());
        }
        b.push(
            Section::Software,
            "Fetch the default software set's package parts (from the network, or the folder given with --parts-from) into the target disk",
            Action::FetchParts {
                argv: fetch,
                env: vec![
                    ("RECUPDATE_CACHE_DIR".to_string(), format!("{parts}/download")),
                    ("RECUPDATE_RECIPE_CACHE_DIR".to_string(), format!("{parts}/cache")),
                ],
            },
        );
        let mut argv: Vec<String> = [
            "recipe",
            "--system",
            "--root",
            &r,
            "--recipes-path",
            &recipes,
            "--state-dir",
            &format!("{scratch}/state"),
            "--build-dir",
            &format!("{scratch}/build"),
            "--no-persist-state",
            "install",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        argv.extend(target.default_set.iter().cloned());
        b.push(
            Section::Software,
            format!(
                "Install the default software set through Recipe ({} recipes), from the fetched package parts, working in {scratch}",
                target.default_set.len()
            ),
            Action::HostScratch {
                argv,
                env: vec![
                    ("RECIPE_SCRATCH_DIR".to_string(), scratch.clone()),
                    ("RECIPE_CACHE_DIR".to_string(), format!("{parts}/cache")),
                    (
                        "RECIPE_GINUX_STATE_ROOT".to_string(),
                        format!("{scratch}/ginx-state"),
                    ),
                    (
                        "RECIPE_GINUX_RUN_ROOT".to_string(),
                        format!("{scratch}/ginx-run"),
                    ),
                    (
                        "GINUX_INSTANCE_HELPER".to_string(),
                        "/usr/libexec/ginux/ginux-helper".to_string(),
                    ),
                ],
                scratch,
            },
        );
        b.push(
            Section::Software,
            "Remove the fetched package parts from the target disk",
            Action::Host { argv: vec!["rm".into(), "-rf".into(), "--one-file-system".into(), "--".into(), parts] },
        );
    }
    let machine_id = request.machine_id || request.boot.as_ref().is_some_and(|b| b.mode==InstallMode::Ab);
    let personalization = request.timezone.is_some()
        || request.locale.is_some()
        || request.formats.is_some()
        || request.keymap.is_some()
        || request.hostname.is_some()
        || !request.users.is_empty()
        || machine_id
        || request.autologin.is_some()
        || request.guest
        || !request.services.is_empty();
    if personalization && !root.is_file(SETUP_PROGRAM) {
        return Err(unavailable(
            "the target lacks Recipe's system setup program",
            "deploy a complete system produced by its current system recipe",
        ));
    }
    if let Some(tz) = &request.timezone {
        if !target::has_timezone(&root, tz) {
            return Err(unavailable(
                format!("time zone '{tz}' is not in the target's zoneinfo"),
                inspect_hint("timezones"),
            ));
        }
        b.setup(
            Section::Timezone,
            format!("Set the time zone to {tz}"),
            &["timezone", tz],
        );
    }
    if request.locale.is_some() || request.formats.is_some() {
        let available = target::locales(&root, target.profile.libc)?;
        for locale in request.locale.iter().chain(&request.formats) {
            if available.iter().any(|c| &c.name == locale) {
                continue;
            }
            // musl needs no locale data to take a name; glibc does.
            if target.profile.libc != Libc::Musl || !target::is_language_locale(locale) {
                return Err(unavailable(
                    format!("locale '{locale}' is not available in the target"),
                    inspect_hint("locales"),
                ));
            }
            let warning = format!(
                "musl has no locale data for {locale}: programs translate their own messages, dates and numbers use the C form"
            );
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
    }
    if let Some(locale) = &request.locale {
        b.setup(
            Section::Locale,
            format!("Set the system locale to {locale}"),
            &["locale", locale],
        );
    }
    if let Some(formats) = &request.formats {
        b.setup(
            Section::Formats,
            format!("Write dates, numbers and currency the way of {formats}"),
            &["formats", formats],
        );
    }
    if let Some(keymap) = &request.keymap {
        let init = target.profile.init;
        if !target::has_keymap(&root, init, keymap) {
            return Err(unavailable(
                format!("keymap '{keymap}' is not in the target"),
                inspect_hint("keymaps"),
            ));
        }
        let loader = target::keymap_loader(init);
        if !root.is_file(loader) {
            warnings.push(format!(
                "the target has no /{loader}, so nothing loads the keymap at boot"
            ));
        }
        b.setup(
            Section::Keymap,
            format!("Set the console keymap to {keymap}"),
            &["keymap", keymap],
        );
        // A desktop's display server, login screen and session take the X11
        // layout of the same keyboard. The layout is looked up in the target
        // when the step runs (`recsetup x11-keyboard`): the software step
        // before it brings the keyboard data.
        if target.desktop {
            b.push(
                Section::Keymap,
                format!("Set the desktop's keyboard layout to the one matching {keymap}"),
                Action::Host {
                    argv: ["recsetup", "x11-keyboard", "--root", &r, keymap.as_str()].iter().map(|s| s.to_string()).collect(),
                },
            );
        }
    }
    if let Some(hostname) = &request.hostname {
        check_hostname(hostname)?;
        b.setup(
            Section::Hostname,
            format!("Set the hostname and hosts mapping to {hostname}"),
            &["hostname", hostname],
        );
    }

    let mut password_users = Vec::new();
    if request.root_password {
        password_users.push("root".to_string());
    }
    if !request.users.is_empty() {
        let groups = target::account_names(&root, "etc/group")?;
        let existing_users = target::account_names(&root, "etc/passwd")?;
        let mut seen = Vec::new();
        for user in &request.users {
            check_username(&user.name)?;
            if seen.contains(&user.name) {
                return Err(invalid(
                    format!("user '{}' is listed twice", user.name),
                    "list each user once",
                ));
            }
            seen.push(user.name.clone());
            let shell = user
                .shell
                .clone()
                .unwrap_or_else(|| target.default_shell.clone());
            if !shell.starts_with('/') || !root.is_file(&shell) {
                return Err(unavailable(
                    format!("shell '{shell}' is not in the target"),
                    inspect_hint("shells"),
                ));
            }
            let mut user_groups = Vec::new();
            if user.admin {
                let admin = &target.admin;
                user_groups.push(admin.group.clone());
                if !root.has_program(admin.tool.as_str()) {
                    warnings.push(format!(
                        "the target's profile names {}, which it does not ship; the admin group cannot become root",
                        admin.tool
                    ));
                } else if !admin.rule_present {
                    return Err(unavailable(
                        format!(
                            "the target lacks its recipe-owned administrator rule ('{}' in {})",
                            admin.tool.admin_rule(),
                            admin.rule_file
                        ),
                        "fix the system recipe; recsetup does not supply missing package policy",
                    ));
                }
            }
            for g in &user.groups {
                if !user_groups.contains(g) {
                    user_groups.push(g.clone());
                }
            }
            // A desktop session uses the devices and services these groups
            // own; the user joins those the system has when the step runs (the
            // software step before it makes the groups its packages need).
            let session_groups: Vec<&str> = if target.desktop {
                DESKTOP_SESSION_GROUPS.iter().copied().filter(|g| !user_groups.iter().any(|have| have == g)).collect()
            } else {
                Vec::new()
            };
            for g in &user_groups {
                if !groups.contains(g) {
                    return Err(unavailable(
                        format!("group '{g}' does not exist in the target"),
                        inspect_hint("groups"),
                    ));
                }
            }
            if user.password {
                password_users.push(user.name.clone());
            }
            if existing_users.contains(&user.name) {
                warnings.push(format!(
                    "user '{}' already exists in the target; it is left as it is",
                    user.name
                ));
                continue;
            }
            let session_groups = session_groups.join(",");
            let mut args = vec!["user", user.name.as_str(), shell.as_str()];
            let joined = user_groups.join(",");
            args.push(&joined);
            if !session_groups.is_empty() {
                args.push(&session_groups);
            }
            b.setup(Section::Users, format!("Create user {}", user.name), &args);
        }
    }
    if !password_users.is_empty() {
        if !root.has_program("chpasswd") {
            return Err(unavailable(
                "the target has no chpasswd",
                "deploy a complete system first",
            ));
        }
        b.push(
            Section::Passwords,
            format!(
                "Set the password of {} (read from stdin)",
                password_users.join(", ")
            ),
            Action::Chroot {
                argv: vec!["chpasswd".into()],
                passwords: true,
            },
        );
    }

    if let Some(user) = &request.autologin {
        if !target.desktop {
            return Err(unavailable(
                "only a system with a desktop logs a user in by itself",
                "leave --autologin out on the base system, or install from the release medium, which installs the default software set",
            ));
        }
        let created = request.users.iter().any(|u| &u.name == user);
        if user == "root" || !(created || target::account_names(&root, "etc/passwd")?.contains(user)) {
            return Err(invalid(
                format!("'{user}' is not a user of this system"),
                "name a user the request creates (--user) or one the system has, not root",
            ));
        }
        // The default set brings the display manager when the software step
        // runs; a target that already has its desktop must have it now: the
        // login screen reclogin, whose settings the setup program writes.
        if target.default_set.is_empty() && !root.has_program("reclogind") {
            return Err(unavailable(
                "the target has no login screen (reclogin), whose automatic login this sets",
                "install the default software set (recipe --system --root <target> install ...) first",
            ));
        }
        let Some(session) = target.profile.desktop.session() else {
            return Err(unavailable(
                "this system has no desktop session for automatic login",
                "leave --autologin out on a headless server system",
            ));
        };
        b.setup(
            Section::Autologin,
            format!("Log {user} in to the desktop at every boot without asking"),
            &["autologin", user, session],
        );
    }

    if request.guest {
        if !target.desktop {
            return Err(unavailable(
                "only a system with a desktop has a login screen that offers a guest session",
                "leave --guest out on the base system, or install from the release medium, which installs the default software set",
            ));
        }
        // As for automatic login: the default set brings the login screen;
        // a target that already has its desktop must have it now.
        if target.default_set.is_empty() && !root.has_program("reclogind") {
            return Err(unavailable(
                "the target has no login screen (reclogin), whose guest session this turns on",
                "install the default software set (recipe --system --root <target> install ...) first",
            ));
        }
        b.setup(
            Section::Guest,
            "Offer a guest session without a password on the login screen",
            &["guest", "on"],
        );
    }

    if machine_id {
        b.setup(
            Section::MachineId,
            "Initialize this machine's identity",
            &["machine-id"],
        );
    }
    if !request.services.is_empty() {
        let available = target::services(&root, target.profile.init)?;
        for name in &request.services {
            if !available.iter().any(|s| &s.name == name) {
                return Err(unavailable(
                    format!("service '{name}' is not in the target"),
                    inspect_hint("services"),
                ));
            }
            b.setup(
                Section::Services,
                format!("Start {name} at boot"),
                &["service", name],
            );
        }
    }

    if request.boot.as_ref().is_some_and(|boot|boot.mode==InstallMode::Ab) {
        b.setup(Section::MachineId,"Seed enabled SSH host keys before copying either system",&["host-keys"]);
    }
    // The boot step comes last: for A/B, root B is copied from root A only
    // after machine identity and services are seeded.
    let mut boot_check = None;
    if let Some(boot) = &request.boot {
        let live = |path: &str| PathBuf::from(format!("{LIVE_MEDIA_DIR}/{path}"));
        let kernel = boot.kernel.clone().unwrap_or_else(|| live(KERNEL_ISO_PATH));
        // The live medium's own initramfs (boot/initramfs.img) only finds the live
        // medium; the installed system boots through the one built from its rootfs,
        // which the ISO carries beside it.
        let live_initramfs = live(INITRAMFS_LIVE_ISO_PATH);
        let initrd = match &boot.initrd {
            Some(path) if path.as_os_str().is_empty() => None,
            Some(path) => Some(path.clone()),
            None => Some(live(INITRAMFS_INSTALLED_ISO_PATH)),
        };
        if let Some(initrd) = &initrd {
            // A path that does not exist is compared as it is written.
            let canonical = |path: &Path| match path.canonicalize() {
                Ok(path) => Ok(path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
                Err(e) => Err(Error::path_unresolvable(&path.to_string_lossy(), e)),
            };
            if canonical(initrd)? == canonical(&live_initramfs)? {
                return Err(invalid(
                    format!(
                        "'{}' is the live medium's initramfs, which looks for the live medium and ignores root=: the installed system would not boot from its disk",
                        initrd.display()
                    ),
                    format!(
                        "pass the installed system's initramfs ({}), or leave --initrd out to use it",
                        live(INITRAMFS_INSTALLED_ISO_PATH).display()
                    ),
                ));
            }
        }
        // `flag` is the request field's CLI flag (`BootArgs`).
        let missing = |what: &str, flag: &str, path: &Path| {
            Error::new(
                Code::BootFileMissing,
                format!("{what} '{}' does not exist", path.display()),
            )
            .fix(format!("pass the {what}'s path with {flag}"))
        };
        if !kernel.is_file() {
            return Err(missing("kernel", "--kernel", &kernel));
        }
        if let Some(initrd) = &initrd {
            if !initrd.is_file() {
                return Err(if boot.initrd.is_none() {
                    Error::new(
                        Code::BootFileMissing,
                        format!(
                            "this live medium has no installed-system initramfs ('{}')",
                            initrd.display()
                        ),
                    )
                    .fix(format!("boot a live ISO that carries {INITRAMFS_INSTALLED_ISO_PATH}, or pass the installed system's initramfs with --initrd"))
                } else {
                    missing("initrd", "--initrd", initrd)
                });
            }
        }
        if !root.is_dir("boot") {
            return Err(Error::new(
                Code::BootFileMissing,
                format!("'{}' does not exist", root.display("/boot")),
            )
            .fix("mount the EFI system partition at the target's /boot"));
        }
        if !target.boot_is_mountpoint {
            return Err(Error::new(
                Code::NotMountPoint,
                format!(
                    "'{}' is not a mount point; mount the EFI system partition there",
                    root.display("/boot")
                ),
            )
            .fix("mount the EFI system partition (vfat) at the target's /boot, then plan again"));
        }
        // The install-level ESP check `recab init` runs too: vfat, and the
        // partition type of an EFI system partition unless --esp-type-any.
        let esp = recboot::esp::check(&root.resolve("boot")?, recboot::esp::Level::Install, boot.esp_type_any)
            .map_err(|e| {
                if recboot::is_refused(&e) {
                    Error::new(Code::NotEsp, format!("{e:#}")).fix(format!(
                        "mount the EFI system partition at the target's /boot; for firmware that boots a plain FAT partition, pass {}",
                        recboot::ESP_TYPE_ANY_FLAG
                    ))
                } else {
                    Error::new(
                        Code::NotEsp,
                        format!("cannot check the EFI system partition at '{}': {e:#}", root.display("/boot")),
                    )
                    .fix("run recsetup as root on the live medium, with the target's /boot mounted, then plan again")
                }
            })?;
        warnings.extend(esp.warnings);

        let options = boot.options.clone().unwrap_or_default();
        let mut argv: Vec<String> =
            ["recab", "init", "--root", &r, "--mode", &boot.mode.to_string()].iter().map(|s| s.to_string()).collect();
        match boot.mode {
            InstallMode::Ab => {
                if boot.root_device.is_some() {
                    return Err(invalid(
                        "root_device is for the mutable layout",
                        "give slot_a and slot_b for --boot ab",
                    ));
                }
                let (Some(a), Some(b_dev)) = (&boot.slot_a, &boot.slot_b) else {
                    return Err(invalid(
                        "the A/B layout needs both slot devices",
                        "pass --slot-a and --slot-b (recpart apply reports them)",
                    ));
                };
                if a == b_dev {
                    return Err(invalid(
                        "root A and root B are the same device",
                        "pass two different partitions",
                    ));
                }
                let mounted = RootMount::of(root.path())?;
                mounted.require("--slot-a", a)?;
                if mounted.holds(block_device("--slot-b", b_dev)?) {
                    return Err(Error::new(
                        Code::BootDeviceMismatch,
                        format!(
                            "--slot-b '{}' is the partition mounted at '{r}'; that is root A",
                            b_dev.display()
                        ),
                    )
                    .fix("pass the other slot's partition as --slot-b (recpart apply reports both)"));
                }
                let check = check_slot_b(a, b_dev, boot.slot_b_erase.as_deref())?;
                // What recab init refuses, said before any step runs.
                if initrd.is_none() {
                    return Err(invalid(
                        "an A/B installation boots through its installed initramfs (--initrd)",
                        "leave --no-initrd out",
                    ));
                }
                if check.slot_a.filesystem.as_deref() == Some("crypto_LUKS") && boot.disk_key.is_none() {
                    let fix = match &check.slot_a.disk {
                        Some(disk) => {
                            format!("pass `--disk-key {}`", recpart::passphrase::disk_key_path(disk))
                        }
                        None => "pass the key_file `recpart apply` reported as --disk-key".to_string(),
                    };
                    return Err(invalid(
                        "root A is encrypted, so recab needs the disk key recpart made",
                        fix,
                    ));
                }
                if boot.slot_b_erase.is_some() {
                    let mut why = check.problems.clone();
                    if why.is_empty() {
                        why.push("it passes the root B check".to_string());
                    }
                    warnings.push(format!(
                        "{} given: recab init erases '{}' ({}) and makes it root B; {}",
                        slot::ERASE_FLAG,
                        b_dev.display(),
                        slot::content_words(&check.slot_b),
                        why.join("; ")
                    ));
                }
                boot_check = Some(BootCheck {
                    roots: vec![check.slot_a, check.slot_b],
                    problems: check.problems,
                    candidates: check.candidates,
                    passed: check.passed,
                    erase: boot.slot_b_erase.is_some(),
                });
                argv.extend(["--slot-a".into(), a.display().to_string()]);
                argv.extend(["--slot-b".into(), b_dev.display().to_string()]);
                if let Some(uuid) = &boot.slot_b_erase {
                    argv.extend([slot::ERASE_FLAG.into(), uuid.trim().to_ascii_lowercase()]);
                }
                // An encrypted A/B install: recab init needs the disk key
                // recpart made, written into root A before it is copied.
                if let Some(key) = &boot.disk_key {
                    argv.extend(["--disk-key".into(), key.display().to_string()]);
                }
                // recab is in the base of every system, so root A already has
                // it. What only an A/B system gets: the recab app's launcher and icon (on
                // the release medium), from the live medium's A/B-only tree, and
                // the recab-started service below, before root A is copied to
                // root B.
                if Path::new(install_tools::AB_ONLY_TREE).is_dir() {
                    b.push(
                        Section::Boot,
                        "Copy what only an A/B system gets from the live medium (the recab app's launcher and icon)",
                        Action::Host {
                            argv: vec![
                                "cp".into(),
                                "-a".into(),
                                "--".into(),
                                format!("{}/.", install_tools::AB_ONLY_TREE),
                                format!("{r}/"),
                            ],
                        },
                    );
                }
                b.push(
                    Section::Boot,
                    "Install and enable recab's recab-started service in the A/B system",
                    Action::Host {
                        argv: ["recab", "install-unit", "--root", &r, "--init", target.profile.init.as_str()]
                            .iter()
                            .map(|s| s.to_string())
                            .collect(),
                    },
                );
            }
            InstallMode::Mutable => {
                if boot.slot_a.is_some() || boot.slot_b.is_some() {
                    return Err(invalid(
                        "slot devices are for the A/B layout",
                        "give root_device for --boot mutable",
                    ));
                }
                let Some(device) = &boot.root_device else {
                    return Err(invalid(
                        "the mutable layout needs the root partition",
                        "pass --root-device",
                    ));
                };
                if boot.slot_b_erase.is_some() {
                    return Err(invalid(
                        "--slot-b-erase is for the A/B layout",
                        "leave --slot-b-erase out for --boot mutable",
                    ));
                }
                RootMount::of(root.path())?.require("--root-device", device)?;
                partuuid(device)?;
                boot_check = Some(BootCheck {
                    roots: vec![slot::partition_facts(device)],
                    problems: Vec::new(),
                    candidates: Vec::new(),
                    passed: true,
                    erase: false,
                });
                argv.extend(["--root-device".into(), device.display().to_string()]);
                // What only a mutable system gets (the Updater app's launcher and icon, on the
                // release medium), from the live medium's mutable-only tree.
                if Path::new(install_tools::MUTABLE_ONLY_TREE).is_dir() {
                    b.push(
                        Section::Boot,
                        "Copy what only a mutable system gets from the live medium (the Updater app's launcher and icon)",
                        Action::Host {
                            argv: vec![
                                "cp".into(),
                                "-a".into(),
                                "--".into(),
                                format!("{}/.", install_tools::MUTABLE_ONLY_TREE),
                                format!("{r}/"),
                            ],
                        },
                    );
                }
            }
        }
        if boot.esp_type_any {
            argv.push(recboot::ESP_TYPE_ANY_FLAG.into());
        }
        if boot.take_fallback {
            argv.push(recboot::TAKE_FALLBACK_FLAG.into());
            warnings.push(format!(
                "{} given: if EFI/BOOT/BOOTX64.EFI on the ESP belongs to another system, recab init moves it aside (renamed, not deleted) and puts this system's loader there",
                recboot::TAKE_FALLBACK_FLAG
            ));
        }
        argv.extend(["--kernel".into(), kernel.display().to_string()]);
        if let Some(initrd) = &initrd {
            argv.extend(["--initrd".into(), initrd.display().to_string()]);
        }
        // The install's console keymap rides to the boot entries, so the
        // installed initramfs loads it for the passphrase prompt: the
        // request's, else the one the configuration step wrote into the
        // target.
        let mut extra = options.trim().to_string();
        // Enable kernel auditing from boot, before userspace starts, unless the
        // caller explicitly turned it off.
        if !extra.split_whitespace().any(|word| word == "audit=1" || word == "audit=0") {
            if !extra.is_empty() {
                extra.push(' ');
            }
            extra.push_str("audit=1");
        }
        // A headless server starts in integrity lockdown by default: unsigned
        // modules and kexec are refused, hibernation is off. A caller can still
        // replace it with lockdown=none or lockdown=confidentiality.
        if target.profile.desktop == Desktop::None
            && !extra.split_whitespace().any(|word| {
                word == "lockdown=integrity" || word == "lockdown=confidentiality" || word == "lockdown=none"
            })
        {
            if !extra.is_empty() {
                extra.push(' ');
            }
            extra.push_str("lockdown=integrity");
        }
        if let Some(keymap) = request
            .keymap
            .clone()
            .or_else(|| target_keymap(&root, target.profile.init))
        {
            if !extra.is_empty() {
                extra.push(' ');
            }
            extra.push_str(&format!("recinit.keymap={keymap}"));
        }
        if !extra.trim().is_empty() {
            argv.extend(["--options".into(), extra.trim().to_string()]);
        }
        let what = match boot.mode {
            InstallMode::Ab => "Copy root A to root B, write both boot entries and make root A the boot default",
            InstallMode::Mutable => "Install systemd-boot, the kernel and the boot entry",
        };
        b.push(Section::Boot, what, Action::Host { argv });
    }

    let steps = b.steps;
    Ok(Plan {
        schema_version: PLAN_SCHEMA_VERSION,
        target,
        request,
        steps,
        warnings,
        notes,
        password_users,
        boot_check,
        progress: None,
        root,
    })
}

/// The recipe names the target's Recipe receipt holds, asked of Recipe with
/// its read-only `installed --json`; `None` when Recipe cannot say (the
/// software step then runs, and Recipe skips what it finds present).
fn installed_names(root: &str) -> Option<BTreeSet<String>> {
    let out = std::process::Command::new("recipe")
        .args(["--system", "--root", root, "installed", "--json"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    Some(
        value
            .get("packages")?
            .as_array()?
            .iter()
            .filter_map(|p| p.get("name")?.as_str().map(str::to_string))
            .collect(),
    )
}

/// The partition's PARTUUID, which names the root in the boot entry.
fn partuuid(device: &Path) -> Result<String> {
    target_root::partuuid(device)
        .map_err(|e| Error::new(Code::IdentifierUnavailable, e.to_string()))?
        .ok_or_else(|| {
            Error::identifier_unavailable(&device.display().to_string(), "PARTUUID").fix(
                "pass the root partition of a GPT disk (recpart apply reports it), and run as root",
            )
        })
}

/// The filesystem mounted exactly at the root, which the boot entries must
/// name: an entry for any other partition boots another disk's system.
struct RootMount {
    root: PathBuf,
    /// mountinfo's device number for it.
    dev: (u32, u32),
    /// The device its mount source names, when the device number is an
    /// anonymous one (major 0, as btrfs reports) rather than the partition's.
    source_dev: Option<(u32, u32)>,
    /// The device of the mount source's backing partition (an open LUKS
    /// mapping's source is the mapping, while the flags name partitions).
    source_backing: Option<(u32, u32)>,
    source: String,
}

impl RootMount {
    fn of(root: &Path) -> Result<Self> {
        let table = mount_table()?;
        // The last mount on a point is the visible one.
        let Some(mount) = table.iter().rev().find(|m| m.mount_point == root) else {
            return Err(Error::new(
                Code::NotMountPoint,
                format!(
                    "'{}' is not a mount point, so the boot devices cannot be checked against the installed system",
                    root.display()
                ),
            )
            .fix("mount the installed system's root partition at --root"));
        };
        // A source that is no block device (a btrfs mounted by UUID) names none.
        let source_dev = match mount.dev.0 == 0 {
            true => match target_root::block_rdev(Path::new(&mount.source)) {
                Ok(rdev) => Some((libc::major(rdev), libc::minor(rdev))),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput) => None,
                Err(e) => return Err(Error::io(e)),
            },
            false => None,
        };
        // An encrypted root is mounted from its mapping; the flags name the
        // partition behind it.
        let source_backing = target_root::backing_partition(Path::new(&mount.source))
            .ok()
            .and_then(|backing| target_root::block_rdev(&backing).ok())
            .map(|rdev| (libc::major(rdev), libc::minor(rdev)));
        Ok(Self {
            root: root.to_path_buf(),
            dev: mount.dev,
            source_dev,
            source_backing,
            source: mount.source.clone(),
        })
    }

    fn holds(&self, dev: (u32, u32)) -> bool {
        self.dev == dev || self.source_dev == Some(dev) || self.source_backing == Some(dev)
    }

    /// Refuse a `flag` device that is not the partition mounted at the root.
    fn require(&self, flag: &str, device: &Path) -> Result<()> {
        if self.holds(block_device(flag, device)?) {
            return Ok(());
        }
        Err(Error::new(
            Code::BootDeviceMismatch,
            format!(
                "{flag} '{}' is not the partition mounted at '{}' ({})",
                device.display(),
                self.root.display(),
                self.source
            ),
        )
        .fix(format!(
            "pass the partition mounted at --root as {flag}, or mount the installed system's root partition at --root"
        )))
    }
}

/// A block device's number, through symlinks such as /dev/disk/by-uuid names.
fn block_device(flag: &str, device: &Path) -> Result<(u32, u32)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let shown = device.display().to_string();
    let meta = device
        .canonicalize()
        .and_then(std::fs::metadata)
        .map_err(|e| Error::path_unresolvable(&shown, e))?;
    if !meta.file_type().is_block_device() {
        return Err(invalid(
            format!("{flag} '{shown}' is not a block device"),
            "pass the partition's device, such as /dev/vda2 (recpart apply reports it)",
        ));
    }
    let rdev = meta.rdev();
    Ok((libc::major(rdev), libc::minor(rdev)))
}

/// Available bytes on the filesystem containing `path`.
fn free_bytes_at(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

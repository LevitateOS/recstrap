//! What the target root is and what it offers: its distro profile (read from
//! its os-release, never guessed from the files it ships), its admin setup,
//! and the time zones, locales, keymaps, shells, groups and services there are
//! to choose from. Everything is read from files under the root, so `/mnt` and
//! a scratch directory are inspected the same way, and nothing here changes
//! the target.

use distro_profile::{os_release_value, InitSystem, Libc, PrivilegeTool, Profile, ADMIN_GROUP};
use install_tools::error::{Code, Error, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Symlinks followed while resolving one path before it counts as a loop.
const MAX_LINK_HOPS: u32 = 40;

/// The target root. Paths in the target ("/etc/hostname") are resolved the
/// way the target sees them after a chroot: a symlink, absolute or
/// relative, never leads outside the root.
#[derive(Debug, Clone)]
pub struct Root {
    path: PathBuf,
}

impl Root {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// How a target path shows on the host, for the printed commands.
    pub fn display(&self, target_path: &str) -> String {
        format!("{}/{}", self.path.display(), target_path.trim_start_matches('/'))
    }

    /// The host path of `target_path`, all symlinks resolved inside the root.
    pub fn resolve(&self, target_path: &str) -> Result<PathBuf> {
        self.walk(target_path)
    }

    fn walk(&self, target_path: &str) -> Result<PathBuf> {
        let mut queue: VecDeque<OsString> = components(Path::new(target_path));
        let mut current: Vec<OsString> = Vec::new();
        let mut hops = 0;
        while let Some(part) = queue.pop_front() {
            if part == ".." {
                current.pop();
                continue;
            }
            let mut candidate = self.path.clone();
            candidate.extend(&current);
            candidate.push(&part);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_LINK_HOPS {
                        return Err(Error::new(
                            Code::UnsafeTargetPath,
                            format!("'{}' has a symlink loop", self.display(target_path)),
                        )
                        .fix("remove or repair the looping symlink in the target"));
                    }
                    let link = fs::read_link(&candidate)
                        .map_err(|e| Error::path_unresolvable(&candidate.to_string_lossy(), e))?;
                    if link.is_absolute() {
                        current.clear();
                    }
                    for (i, piece) in components(&link).into_iter().enumerate() {
                        queue.insert(i, piece);
                    }
                }
                _ => current.push(part),
            }
        }
        let mut out = self.path.clone();
        out.extend(&current);
        Ok(out)
    }

    pub fn is_file(&self, target_path: &str) -> bool {
        self.resolve(target_path).is_ok_and(|p| p.is_file())
    }

    pub fn is_dir(&self, target_path: &str) -> bool {
        self.resolve(target_path).is_ok_and(|p| p.is_dir())
    }

    /// The file's text; `None` only when it does not exist.
    pub fn read(&self, target_path: &str) -> Result<Option<String>> {
        Ok(target_root::read_optional(&self.resolve(target_path)?)?)
    }

    /// The names in a directory of the target, sorted; empty only when it is missing.
    pub fn list(&self, target_path: &str) -> Result<Vec<String>> {
        Ok(target_root::dir_names(&self.resolve(target_path)?)?
            .into_iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect())
    }

    /// A program the target can run, looked up in its usual bin directories.
    pub fn has_program(&self, name: &str) -> bool {
        ["usr/bin", "usr/sbin", "bin", "sbin"]
            .iter()
            .any(|dir| self.is_file(&format!("{dir}/{name}")))
    }
}

fn components(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect()
}

/// The administrator setup: members of `group` get root through `tool`.
#[derive(Debug, Clone, Serialize)]
pub struct Admin {
    pub group: String,
    pub tool: PrivilegeTool,
    /// The file the system recipe writes the admin rule into.
    pub rule_file: String,
    /// The rule is there, so nothing needs writing.
    pub rule_present: bool,
}

/// The facts about the target that decide which commands set it up.
#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub root: String,
    pub os_id: String,
    pub os_name: String,
    /// The distro profile from the target's os-release.
    pub profile: Profile,
    /// The default software set the live medium carries
    /// (`install_tools::DEFAULT_SET_DIR`), which recsetup's software step
    /// installs into the target through Recipe; empty on a medium without one
    /// (the target stays the base system).
    pub default_set: Vec<String>,
    /// The system has a desktop, or gets one from the default set: its users
    /// get the desktop session's groups and an X11 keyboard layout, and can be
    /// logged in by its display manager by themselves.
    pub desktop: bool,
    pub admin: Admin,
    /// The time zone database is installed.
    pub has_zoneinfo: bool,
    /// The shell of new users: root's login shell in the target.
    pub default_shell: String,
    /// The ESP is mounted at the target's `/boot`.
    pub boot_is_mountpoint: bool,
}

const ZONEINFO: &str = "usr/share/zoneinfo";

/// The default software set this live medium carries: the recipe names in
/// `install_tools::DEFAULT_SET_DIR/list`, in order; none without that file.
fn default_set() -> Result<Vec<String>> {
    let list = Path::new(install_tools::DEFAULT_SET_DIR).join("list");
    match fs::read_to_string(&list) {
        Ok(text) => Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::path_unresolvable(&list.to_string_lossy(), e)),
    }
}

pub fn detect(root: &Root) -> Result<Target> {
    let no_profile = |detail: String| {
        Error::new(Code::NoProfile, format!("'{}': {detail}", root.path().display())).fix(
            "extract a system built by the current builder (its /etc/os-release carries the REC_* fields), and point --root at its top directory",
        )
    };
    let os_release = target_root::os_release(root.path())?
        .ok_or_else(|| no_profile("no etc/os-release or usr/lib/os-release".to_string()))?;
    let profile = Profile::from_os_release(&os_release).map_err(|e| no_profile(e.to_string()))?;
    let os_id = os_release_value(&os_release, "ID")
        .unwrap_or_else(|| "linux".to_string())
        .to_ascii_lowercase();
    let os_name = os_release_value(&os_release, "NAME").unwrap_or_else(|| os_id.clone());

    let tool = profile.privilege;
    let rule = tool.admin_rule();
    let admin = Admin {
        group: ADMIN_GROUP.to_string(),
        tool,
        rule_file: format!("/{}", tool.admin_rule_file()),
        rule_present: root
            .read(tool.admin_rule_file())?
            .is_some_and(|text| text.lines().any(|line| line.trim() == rule)),
    };

    let default_shell = target_root::root_shell(&root.read("etc/passwd")?.unwrap_or_default());

    let top = fs::metadata(root.path()).map_err(|e| Error::path_unresolvable(&root.path().to_string_lossy(), e))?;
    let boot = root.resolve("boot")?;
    let boot_is_mountpoint = match fs::metadata(&boot) {
        Ok(boot) => top.dev() != boot.dev(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(Error::path_unresolvable(&boot.to_string_lossy(), e)),
    };

    let default_set = default_set()?;
    // A desktop session is data (docs/reclogin.md): a session file of an
    // installed desktop, whichever it is.
    let has_session = ["usr/share/wayland-sessions", "usr/share/xsessions"]
        .iter()
        .map(|dir| root.list(dir))
        .collect::<Result<Vec<_>>>()?
        .iter()
        .flatten()
        .any(|name| name.ends_with(".desktop"));
    let desktop = has_session || (profile.has_desktop() && !default_set.is_empty());
    Ok(Target {
        root: root.path().display().to_string(),
        os_id,
        os_name,
        profile,
        desktop,
        default_set,
        admin,
        has_zoneinfo: root.is_dir(ZONEINFO),
        default_shell,
        boot_is_mountpoint,
    })
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimezoneChoice {
    pub name: String,
    /// The part before the first `/` ("Europe"); empty for top-level zones such as UTC.
    pub region: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocaleChoice {
    /// The `LANG` value, such as `en_US.UTF-8`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceChoice {
    pub name: String,
    /// The runlevels (OpenRC) or `.wants` targets (systemd) that already start it.
    pub enabled_in: Vec<String>,
}

/// Everything the target offers to choose from.
#[derive(Debug, Clone, Serialize)]
pub struct Choices {
    pub timezones: Vec<TimezoneChoice>,
    /// Usable as they are: recsetup compiles no locales.
    pub locales: Vec<LocaleChoice>,
    pub keymaps: Vec<String>,
    pub shells: Vec<String>,
    pub groups: Vec<String>,
    pub users: Vec<String>,
    pub services: Vec<ServiceChoice>,
}

pub fn choices(root: &Root, target: &Target) -> Result<Choices> {
    Ok(Choices {
        timezones: timezones(root),
        locales: locales(root, target.profile.libc)?,
        keymaps: keymaps(root, target.profile.init),
        shells: shells(root, target)?,
        groups: account_names(root, "etc/group")?,
        users: account_names(root, "etc/passwd")?,
        services: offered_services(root, target.profile.init)?,
    })
}

/// Start-up scripts that come with OpenRC and udev and are not services to
/// choose: other scripts pull them in, or the system does without them.
const OPENRC_INTERNAL: &[&str] = &[
    "binfmt", "cgroups", "firstboot", "fsck", "hwdrivers", "localmount", "machine-id", "modloop",
    "mtab", "net-online", "osclock", "procfs", "root", "save-termencoding", "sysfs", "sysfsconf",
    "sysv-initctl", "termencoding", "udev-postmount", "user",
];

/// The services listed to choose from: all of them, except that OpenRC's
/// internal scripts are left out unless a runlevel already starts them. A
/// request may still name any of [`services`].
fn offered_services(root: &Root, init: InitSystem) -> Result<Vec<ServiceChoice>> {
    let mut services = services(root, init)?;
    if init == InitSystem::Openrc {
        services.retain(|s| !s.enabled_in.is_empty() || !OPENRC_INTERNAL.contains(&s.name.as_str()));
    }
    Ok(services)
}

pub fn timezones(root: &Root) -> Vec<TimezoneChoice> {
    let mut zones = BTreeSet::new();
    if let Ok(base) = root.resolve(ZONEINFO) {
        collect_zones(&base, "", &mut zones);
    }
    zones.into_iter().collect()
}

fn collect_zones(dir: &Path, prefix: &str, out: &mut BTreeSet<TimezoneChoice>) {
    // The `posix/` and `right/` trees repeat every zone; `Factory` is no place.
    const SKIP: &[&str] = &["posix", "right", "posixrules", "localtime", "Factory"];
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if prefix.is_empty() && SKIP.contains(&name.as_str()) {
            continue;
        }
        let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let path = entry.path();
        // Zones inside zoneinfo are files or links to other zones in it;
        // a link that leaves the tree is skipped rather than followed.
        let Ok(meta) = fs::metadata(&path) else { continue };
        if meta.is_dir() {
            if !entry.file_type().is_ok_and(|t| t.is_symlink()) {
                collect_zones(&path, &rel, out);
            }
        } else if meta.is_file() && is_tzif(&path) {
            let region = rel.split_once('/').map(|(r, _)| r.to_string()).unwrap_or_default();
            out.insert(TimezoneChoice { name: rel, region });
        }
    }
}

fn is_tzif(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && &magic == b"TZif"
}

/// `en_US.utf8` (glibc's directory name) as the usual `LANG` spelling.
fn normalize_locale(name: &str) -> String {
    match name.split_once('.') {
        Some((base, codeset)) => {
            let (codeset, modifier) = match codeset.split_once('@') {
                Some((c, m)) => (c, format!("@{m}")),
                None => (codeset, String::new()),
            };
            let codeset = match codeset.to_ascii_lowercase().as_str() {
                "utf8" | "utf-8" => "UTF-8".to_string(),
                _ => codeset.to_string(),
            };
            format!("{base}.{codeset}{modifier}")
        }
        None => name.to_string(),
    }
}

/// A compiled locale name offered as a system language: UTF-8 only.
/// Legacy charsets add no value to a new install.
fn utf8_locale(name: &str) -> Option<String> {
    let normalized = normalize_locale(name);
    let codeset = normalized.split('.').nth(1)?.split('@').next()?;
    if codeset == "UTF-8" { Some(normalized) } else { None }
}

/// The glibc locale archive's own magic (`locale/locarchive.h`).
const LOCALE_ARCHIVE_MAGIC: u32 = 0xde020109;

/// A locale name is short; a longer run to the next NUL means a bad archive.
const LOCALE_NAME_MAX: usize = 256;

/// Every name in glibc's locale archive (`usr/lib/locale/locale-archive`):
/// its own name table (the magic above, then the name hash), the read-only
/// part of what `localedef` consults. recsetup inspects target files and
/// never runs target programs, so there is no `localedef`. Empty when the
/// file is missing or not an archive; the compiled directories still count.
/// Fast single-timezone check without scanning the entire zoneinfo tree.
pub fn has_timezone(root: &Root, name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains("..") {
        return false;
    }
    let rel = format!("usr/share/zoneinfo/{name}");
    root.resolve(&rel)
        .is_ok_and(|p| p.is_file() && is_tzif(&p))
}

/// Fast single-keymap check with early exit instead of collecting all keymaps.
pub fn has_keymap(root: &Root, init: InitSystem, wanted: &str) -> bool {
    if wanted.is_empty() || wanted.contains('/') || wanted.contains('\0') {
        return false;
    }
    for dir in keymap_dirs(init) {
        if let Ok(base) = root.resolve(dir) {
            if find_keymap(&base, wanted) {
                return true;
            }
        }
    }
    false
}

fn find_keymap(dir: &Path, wanted: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if name != "include" && find_keymap(&entry.path(), wanted) {
                return true;
            }
        } else if name
            .strip_suffix(".map.gz")
            .or_else(|| name.strip_suffix(".map"))
            == Some(wanted)
        {
            return true;
        }
    }
    false
}

fn archive_locales(root: &Root) -> Vec<String> {
    use std::os::unix::fs::FileExt;

    let path = match root.resolve("usr/lib/locale/locale-archive") {
        Ok(path) => path,
        Err(_) => return Vec::new(),
    };
    let Ok(file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    if file_len < 20 {
        return Vec::new();
    }
    let mut header = [0u8; 20];
    if file.read_exact_at(&mut header, 0).is_err() {
        return Vec::new();
    }
    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    if magic != LOCALE_ARCHIVE_MAGIC {
        return Vec::new();
    }
    let table_offset = u32::from_le_bytes(header[8..12].try_into().unwrap()) as u64;
    let table_size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let Some(table_bytes_len) = table_size.checked_mul(12) else {
        return Vec::new();
    };
    if table_bytes_len == 0
        || table_bytes_len > 64 * 1024 * 1024
        || table_offset.saturating_add(table_bytes_len as u64) > file_len
    {
        return Vec::new();
    }
    let mut table = vec![0u8; table_bytes_len];
    if file.read_exact_at(&mut table, table_offset).is_err() {
        return Vec::new();
    }
    let mut offsets = Vec::new();
    let mut min_off = u64::MAX;
    let mut max_off = 0u64;
    for slot in 0..table_size {
        let at = slot * 12 + 4;
        let name_at = u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) as u64;
        if name_at == 0 || name_at >= file_len {
            continue;
        }
        offsets.push(name_at);
        min_off = min_off.min(name_at);
        max_off = max_off.max(name_at);
    }
    if offsets.is_empty() {
        return Vec::new();
    }
    let end_off = max_off
        .saturating_add(LOCALE_NAME_MAX as u64)
        .min(file_len);
    let span = end_off.saturating_sub(min_off);
    if span > 64 * 1024 * 1024 {
        return Vec::new();
    }
    let mut strings = vec![0u8; span as usize];
    if file.read_exact_at(&mut strings, min_off).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name_at in offsets {
        let rel = (name_at - min_off) as usize;
        let Some(slice) = strings.get(rel..) else {
            continue;
        };
        let Some(end) = slice.iter().take(LOCALE_NAME_MAX).position(|&b| b == 0) else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(&slice[..end]) else {
            continue;
        };
        if !is_locale_name(name) {
            continue;
        }
        if let Some(name) = utf8_locale(name) {
            out.push(name);
        }
    }
    out
}

fn is_locale_name(name: &str) -> bool {
    let base = name.split(['.', '@']).next().unwrap_or("");
    !base.is_empty()
        && base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && (base == "C" || base.contains('_') || base.len() <= 3)
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

/// `ll_CC.UTF-8` (`pl_PL.UTF-8`): a UTF-8 locale of a language in a country.
pub fn is_language_locale(name: &str) -> bool {
    name.strip_suffix(".UTF-8")
        .and_then(|name| name.split_once('_'))
        .is_some_and(|(language, country)| {
            (2..=3).contains(&language.len())
                && language.bytes().all(|b| b.is_ascii_lowercase())
                && country.len() == 2
                && country.bytes().all(|b| b.is_ascii_uppercase())
        })
}

/// Every locale the target can use as it is: glibc's compiled locales (its
/// directories, and every UTF-8 name in its locale archive), or musl's
/// (musl compiles nothing; its locale files only translate messages).
pub fn locales(root: &Root, libc: Libc) -> Result<Vec<LocaleChoice>> {
    let mut found = BTreeSet::new();
    match libc {
        Libc::Musl => {
            found.insert("C.UTF-8".to_string());
            for name in root.list("usr/share/i18n/locales/musl")? {
                if is_locale_name(&name) {
                    found.insert(name);
                }
            }
        }
        Libc::Glibc => {
            for name in root.list("usr/lib/locale")? {
                if root.is_file(&format!("usr/lib/locale/{name}/LC_CTYPE")) {
                    if let Some(name) = utf8_locale(&name) {
                        found.insert(name);
                    }
                }
            }
            // glibc-all-langpacks ships no directories, only the archive.
            for name in archive_locales(root) {
                found.insert(name);
            }
        }
    }
    Ok(found.into_iter().map(|name| LocaleChoice { name }).collect())
}

/// Where the init system's keymap loader takes its keymaps from: systemd's
/// vconsole setup and OpenRC's `loadkeys` service both load kbd's. The system
/// setup program configures the same loader.
fn keymap_dirs(init: InitSystem) -> &'static [&'static str] {
    match init {
        InitSystem::Systemd => &["usr/lib/kbd/keymaps", "usr/share/kbd/keymaps"],
        InitSystem::Openrc => &["usr/share/keymaps"],
    }
}

/// The program that loads the configured keymap at boot, relative to the root.
pub fn keymap_loader(init: InitSystem) -> &'static str {
    match init {
        InitSystem::Systemd => "usr/lib/systemd/systemd-vconsole-setup",
        InitSystem::Openrc => "etc/init.d/loadkeys",
    }
}

pub fn keymaps(root: &Root, init: InitSystem) -> Vec<String> {
    let mut names = BTreeSet::new();
    for dir in keymap_dirs(init) {
        if let Ok(base) = root.resolve(dir) {
            collect_keymaps(&base, &mut names);
        }
    }
    names.into_iter().collect()
}

fn collect_keymaps(dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if name != "include" {
                collect_keymaps(&entry.path(), out);
            }
        } else if let Some(stem) = name
            .strip_suffix(".map.gz")
            .or_else(|| name.strip_suffix(".map"))
        {
            out.insert(stem.to_string());
        }
    }
}

pub fn shells(root: &Root, target: &Target) -> Result<Vec<String>> {
    let mut shells: BTreeSet<String> = root
        .read("etc/shells")?
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/') && root.is_file(l))
        .map(str::to_string)
        .collect();
    shells.insert(target.default_shell.clone());
    Ok(shells.into_iter().collect())
}

pub fn account_names(root: &Root, file: &str) -> Result<Vec<String>> {
    Ok(target_root::account_names(&root.read(file)?.unwrap_or_default()))
}

/// The services that can be started at boot, by their bare names (`sshd`, not
/// `sshd.service`) on every init system. systemd offers the units it can
/// enable (an `[Install]` section, no templates), OpenRC every init script.
pub fn services(root: &Root, init: InitSystem) -> Result<Vec<ServiceChoice>> {
    let mut services: BTreeMap<String, Vec<String>> = BTreeMap::new();
    match init {
        InitSystem::Systemd => {
            for dir in ["usr/lib/systemd/system", "etc/systemd/system"] {
                for unit in root.list(dir)? {
                    let Some(name) = unit.strip_suffix(".service") else { continue };
                    if name.ends_with('@') {
                        continue;
                    }
                    let text = root.read(&format!("{dir}/{unit}"))?.unwrap_or_default();
                    if text.lines().any(|l| l.trim() == "[Install]") {
                        services.entry(name.to_string()).or_default();
                    }
                }
            }
            for wants in root.list("etc/systemd/system")? {
                let Some(target) = wants.strip_suffix(".wants") else { continue };
                for unit in root.list(&format!("etc/systemd/system/{wants}"))? {
                    let name = unit.strip_suffix(".service").unwrap_or(&unit);
                    if let Some(enabled) = services.get_mut(name) {
                        enabled.push(target.to_string());
                    }
                }
            }
            // The desktop system starts its display manager through the
            // display-manager.service alias, which the default target wants.
            let link = |path: &str| {
                fs::read_link(root.path().join(path)).ok().and_then(|to| to.file_name().map(|n| n.to_string_lossy().into_owned()))
            };
            if let Some(unit) = link("etc/systemd/system/display-manager.service") {
                let default = link("etc/systemd/system/default.target").unwrap_or_else(|| "graphical.target".to_string());
                if let Some(enabled) = unit.strip_suffix(".service").and_then(|name| services.get_mut(name)) {
                    enabled.push(default);
                }
            }
        }
        InitSystem::Openrc => {
            for name in root.list("etc/init.d")? {
                if root.is_file(&format!("etc/init.d/{name}")) && !name.starts_with('.') && name != "functions.sh" {
                    services.entry(name).or_default();
                }
            }
            for level in root.list("etc/runlevels")? {
                for name in root.list(&format!("etc/runlevels/{level}"))? {
                    if let Some(enabled) = services.get_mut(&name) {
                        enabled.push(level.clone());
                    }
                }
            }
        }
    }
    Ok(services
        .into_iter()
        .map(|(name, enabled_in)| ServiceChoice { name, enabled_in })
        .collect())
}

/// systemd's table of console keymaps and their X11 keyboards, for a target
/// without systemd.
const KBD_MODEL_MAP: &str = include_str!("kbd-model-map");

/// An X11 layout (or comma list of them), its variant, and the options that
/// switch between several layouts.
pub type X11Layout = (String, Option<String>, Option<String>);

/// The X11 keyboard layout that matches the console keymap `keymap` in the
/// target, for a desktop system's display server, login screen and session;
/// `None` when none matches. systemd's own table of them (`kbd-model-map`,
/// the target's or else the copy here) decides; for a name it lacks, the
/// keymap's name, colemak's rename and its base before the first `-`,
/// whichever is a layout of the target's XKB rules.
pub fn x11_layout(root: &Root, keymap: &str) -> Result<Option<X11Layout>> {
    let map = root.read("usr/share/systemd/kbd-model-map")?;
    for line in map.as_deref().unwrap_or(KBD_MODEL_MAP).lines().filter(|line| !line.trim_start().starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[0] == keymap {
            let variant = (fields[3] != "-").then(|| fields[3].to_string());
            let switch: Vec<&str> = fields.get(4).map_or("", |o| o).split(',').filter(|o| o.starts_with("grp")).collect();
            let switch = (!switch.is_empty()).then(|| switch.join(","));
            return Ok(Some((fields[1].to_string(), variant, switch)));
        }
    }
    let mut rules = None;
    for path in ["usr/share/X11/xkb/rules/base.lst", "usr/share/xkeyboard-config-2/rules/base.lst"] {
        if rules.is_none() {
            rules = root.read(path)?;
        }
    }
    let Some(rules) = rules else { return Ok(None) };
    let mut section = "";
    let mut layouts = Vec::new();
    let mut variants = Vec::new();
    for line in rules.lines() {
        if let Some(name) = line.strip_prefix("! ") {
            section = name.trim();
            continue;
        }
        let mut words = line.split_whitespace();
        match (section, words.next(), words.next()) {
            ("layout", Some(layout), _) => layouts.push(layout.to_string()),
            ("variant", Some(variant), Some(layout)) => {
                variants.push((layout.trim_end_matches(':').to_string(), variant.to_string()))
            }
            _ => {}
        }
    }
    let mut candidates: Vec<(String, Option<String>)> = Vec::new();
    if keymap == "colemak" {
        candidates.push(("us".to_string(), Some("colemak".to_string())));
    }
    candidates.push((keymap.to_string(), None));
    if let Some((base, _)) = keymap.split_once('-') {
        candidates.push((base.to_string(), None));
    }
    let Some((layout, mut variant)) = candidates.into_iter().find(|(layout, _)| layouts.contains(layout)) else {
        return Ok(None);
    };
    if variant.is_none() && keymap.contains("nodeadkeys") && variants.contains(&(layout.clone(), "nodeadkeys".to_string())) {
        variant = Some("nodeadkeys".to_string());
    }
    Ok(Some((layout, variant, None)))
}

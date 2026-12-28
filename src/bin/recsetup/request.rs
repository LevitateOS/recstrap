//! What to set up: a JSON request (`--request`), the flags that fill or
//! override it, and the checks a request must pass before anything is
//! planned. Every section is optional; a request with only `boot` and
//! `services` is the boot step, one with the rest is the configuration step.
//!
//! Passwords are never part of the request: apply reads them from stdin.

use install_tools::error::{Code, Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    /// A zone from the target's zoneinfo, such as `Europe/Amsterdam` or `UTC`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// The system `LANG`, such as `en_US.UTF-8`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// The locale whose dates, numbers, currency and paper sizes the system
    /// uses, such as `nl_NL.UTF-8`. Unset: those of `locale`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formats: Option<String>,
    /// The console keymap, such as `de` or `us`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keymap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Set root's password (read from stdin at apply).
    #[serde(default)]
    pub root_password: bool,
    #[serde(default)]
    pub users: Vec<UserRequest>,
    /// On a desktop system: the user its display manager logs in without
    /// asking at every boot. Unset (the default): the login screen asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autologin: Option<String>,
    /// On a desktop system: the login screen offers a guest session without a
    /// password (`guest = on` in `/etc/reclogin.conf`). Unset (the default):
    /// no Guest entry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<BootRequest>,
    /// Give the system its machine id.
    #[serde(default)]
    pub machine_id: bool,
    /// Services to start at boot, by bare name as `inspect` lists them (`sshd`).
    #[serde(default)]
    pub services: Vec<String>,
    /// A folder holding the release's parts (`--parts-from`), read by the software step
    /// instead of the network. Not part of the request file or of the saved progress.
    #[serde(skip)]
    pub parts_from: Option<PathBuf>,
    /// How apply treats an earlier, unfinished request (`--restart`, `--keep-earlier`,
    /// `--boot-unfinished`). Not part of the request file or of the saved progress.
    #[serde(skip)]
    pub overrides: Overrides,
}

/// The overrides of the rules for an earlier, unfinished request (`progress.rs`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Overrides {
    /// Forget the steps the earlier request finished and run every step of this one.
    pub restart: bool,
    /// Keep what the earlier request did that this one does not undo (autologin, a root
    /// password, a user); it is reported as a warning instead of refused.
    pub keep_earlier: bool,
    /// Install the boot loader although the configuration request did not finish.
    pub boot_unfinished: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRequest {
    pub name: String,
    /// Extra groups, on top of the admin group when `admin` is set.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Login shell; root's login shell in the target when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    /// Member of the admin group (wheel), with the privilege tool of the target's profile.
    #[serde(default = "yes")]
    pub admin: bool,
    /// Set the user's password (read from stdin at apply).
    #[serde(default = "yes")]
    pub password: bool,
}

/// The install mode recpart partitioned the disk for.
pub use recpart::types::InstallMode as BootMode;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootRequest {
    pub mode: BootMode,
    /// A/B: root A's partition (the installed system) and root B's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_a: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_b: Option<PathBuf>,
    /// Mutable: the root partition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_device: Option<PathBuf>,
    /// Kernel to install; the live media's when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<PathBuf>,
    /// Initramfs to install; unset takes the installed system's initramfs the
    /// live media carries (`boot/initramfs-installed.img`). An empty string
    /// means none. The live media's own `boot/initramfs.img` is refused: it boots
    /// only the live medium.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<PathBuf>,
    /// Extra kernel options for the entries (consoles, for example).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<String>,
    /// A/B: root B's PARTUUID, given to erase a partition the root B check refuses
    /// (`--slot-b-erase`, passed through to `recab init`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_b_erase: Option<String>,
    /// Accept a vfat `/boot` whose partition type is not an EFI system
    /// partition's, for firmware that boots a plain FAT partition
    /// (`--esp-type-any`, passed through to `recab init`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub esp_type_any: bool,
    /// Move another system's `EFI/BOOT/BOOTX64.EFI` aside and put this system's
    /// loader there (`--take-fallback`, passed through to `recab init`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub take_fallback: bool,
    /// A/B on an encrypted install: the disk key recpart made
    /// (`/run/recpart/disk-<disk>.key`, passed through to `recab init --disk-key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_key: Option<PathBuf>,
}

/// The request flags shared by `plan` and `apply`. They override or add to
/// what `--request` says.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RequestFlags {
    /// JSON request file; the flags below override or add to it
    #[arg(long, value_name = "FILE")]
    pub request: Option<PathBuf>,
    /// Time zone, such as Europe/Amsterdam (`inspect` lists them)
    #[arg(long)]
    pub timezone: Option<String>,
    /// System locale (LANG), such as en_US.UTF-8
    #[arg(long)]
    pub locale: Option<String>,
    /// Locale for dates, numbers, currency and paper sizes, such as nl_NL.UTF-8 (without it: those of --locale)
    #[arg(long)]
    pub formats: Option<String>,
    /// Console keymap, such as de
    #[arg(long)]
    pub keymap: Option<String>,
    /// Hostname, such as my-pc
    #[arg(long)]
    pub hostname: Option<String>,
    /// Set root's password, read from stdin at apply
    #[arg(long)]
    pub root_password: bool,
    /// Create a user in the admin group with the default shell; its password is read from stdin at apply (repeatable)
    #[arg(long = "user", value_name = "NAME")]
    pub users: Vec<String>,
    /// On a desktop system, log this user in at every boot without asking (off by default)
    #[arg(long, value_name = "NAME")]
    pub autologin: Option<String>,
    /// On a desktop system, offer a guest session without a password on the login screen (off by default)
    #[arg(long)]
    pub guest: bool,
    /// Install systemd-boot and write the boot entries for this layout
    #[arg(long, value_enum)]
    pub boot: Option<BootMode>,
    /// A/B root A partition
    #[arg(long, value_name = "DEVICE")]
    pub slot_a: Option<PathBuf>,
    /// A/B root B partition
    #[arg(long, value_name = "DEVICE")]
    pub slot_b: Option<PathBuf>,
    /// Mutable root partition
    #[arg(long, value_name = "DEVICE")]
    pub root_device: Option<PathBuf>,
    /// Kernel image (default: the live media's)
    #[arg(long)]
    pub kernel: Option<PathBuf>,
    /// Initramfs image (default: the live media's boot/initramfs-installed.img)
    #[arg(long, conflicts_with = "no_initrd")]
    pub initrd: Option<PathBuf>,
    /// Boot without an initramfs
    #[arg(long)]
    pub no_initrd: bool,
    /// Extra kernel options for the boot entries
    #[arg(long)]
    pub options: Option<String>,
    /// Erase root B although it is not the empty root B of this install: its exact
    /// PARTUUID, as the refusal prints it (passed to recab init)
    #[arg(long, value_name = "PARTUUID")]
    pub slot_b_erase: Option<String>,
    /// Accept a vfat /boot whose partition type is not an EFI system partition's, for
    /// firmware that boots a plain FAT partition (passed to recab init)
    #[arg(long)]
    pub esp_type_any: bool,
    /// Move another system's EFI/BOOT/BOOTX64.EFI aside (it is kept, renamed) and put
    /// this system's loader there (passed to recab init)
    #[arg(long)]
    pub take_fallback: bool,
    /// A/B on an encrypted install: the disk key recpart made
    /// (passed to recab init as --disk-key)
    #[arg(long, value_name = "FILE")]
    pub disk_key: Option<PathBuf>,
    /// Forget the steps an earlier, unfinished request finished and run every step of this one
    #[arg(long)]
    pub restart: bool,
    /// Keep what an earlier, unfinished request did that this one does not undo (autologin,
    /// a root password, a user), as warnings instead of a refusal
    #[arg(long)]
    pub keep_earlier: bool,
    /// Install the boot loader although the configuration request did not finish
    /// (configure the booted system afterwards)
    #[arg(long)]
    pub boot_unfinished: bool,
    /// Give the system its machine id
    #[arg(long)]
    pub machine_id: bool,
    /// Service to start at boot, by bare name (repeatable)
    #[arg(long = "service", value_name = "NAME")]
    pub services: Vec<String>,
    /// Read the release's package parts from this folder instead of downloading them (the
    /// software step runs `recupdate fetch-parts --from DIR`)
    #[arg(long, value_name = "DIR")]
    pub parts_from: Option<PathBuf>,
}

impl RequestFlags {
    pub fn into_request(self) -> Result<SetupRequest> {
        const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
        let mut request = match &self.request {
            Some(path) => {
                use std::io::Read;
                let file = std::fs::File::open(path).map_err(|e| {
                    Error::new(Code::InvalidRequest, format!("cannot read request '{}': {e}", path.display()))
                        .fix("pass the path of a readable JSON request file")
                })?;
                let mut raw = Vec::new();
                file.take(MAX_REQUEST_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| {
                        Error::new(Code::InvalidRequest, format!("cannot read request '{}': {e}", path.display()))
                            .fix("pass the path of a readable JSON request file")
                    })?;
                if raw.len() as u64 > MAX_REQUEST_BYTES {
                    return Err(Error::new(
                        Code::InvalidRequest,
                        format!("request '{}' exceeds the 4 MiB size limit", path.display()),
                    )
                    .fix("pass a JSON request file of at most 4 MiB"));
                }
                let text = String::from_utf8(raw).map_err(|e| {
                    Error::new(Code::InvalidRequest, format!("cannot read request '{}': {e}", path.display()))
                        .fix("pass the path of a readable UTF-8 JSON request file")
                })?;
                serde_json::from_str(&text).map_err(|e| {
                    Error::new(Code::InvalidRequest, format!("request '{}' is not valid: {e}", path.display()))
                        .fix("see the recsetup docs page for the request fields")
                })?
            }
            None => SetupRequest::default(),
        };
        let set = |slot: &mut Option<String>, value: Option<String>| {
            if value.is_some() {
                *slot = value;
            }
        };
        set(&mut request.timezone, self.timezone);
        set(&mut request.locale, self.locale);
        set(&mut request.formats, self.formats);
        set(&mut request.keymap, self.keymap);
        set(&mut request.hostname, self.hostname);
        set(&mut request.autologin, self.autologin);
        request.root_password |= self.root_password;
        request.guest |= self.guest;
        request.machine_id |= self.machine_id;
        for name in self.users {
            request.users.push(UserRequest { name, groups: Vec::new(), shell: None, admin: true, password: true });
        }
        request.services.extend(self.services);
        if self.parts_from.is_some() {
            request.parts_from = self.parts_from;
        }
        request.overrides = Overrides {
            restart: self.restart,
            keep_earlier: self.keep_earlier,
            boot_unfinished: self.boot_unfinished,
        };

        if let Some(mode) = self.boot {
            match &mut request.boot {
                Some(boot) => boot.mode = mode,
                None => {
                    request.boot = Some(BootRequest {
                        mode,
                        slot_a: None,
                        slot_b: None,
                        root_device: None,
                        kernel: None,
                        initrd: None,
                        options: None,
                        slot_b_erase: None,
                        esp_type_any: false,
                        take_fallback: false,
                        disk_key: None,
                    })
                }
            }
        }
        let boot_flags = self.slot_a.is_some()
            || self.slot_b.is_some()
            || self.root_device.is_some()
            || self.kernel.is_some()
            || self.initrd.is_some()
            || self.no_initrd
            || self.options.is_some()
            || self.slot_b_erase.is_some()
            || self.esp_type_any
            || self.take_fallback
            || self.disk_key.is_some();
        match &mut request.boot {
            Some(boot) => {
                let set_path = |slot: &mut Option<PathBuf>, value: Option<PathBuf>| {
                    if value.is_some() {
                        *slot = value;
                    }
                };
                set_path(&mut boot.slot_a, self.slot_a);
                set_path(&mut boot.slot_b, self.slot_b);
                set_path(&mut boot.root_device, self.root_device);
                set_path(&mut boot.kernel, self.kernel);
                set_path(&mut boot.initrd, self.initrd);
                if self.no_initrd {
                    boot.initrd = Some(PathBuf::new());
                }
                if self.options.is_some() {
                    boot.options = self.options;
                }
                if let Some(uuid) = self.slot_b_erase {
                    boot.slot_b_erase = Some(uuid.trim().to_ascii_lowercase());
                }
                set_path(&mut boot.disk_key, self.disk_key);
                boot.esp_type_any |= self.esp_type_any;
                boot.take_fallback |= self.take_fallback;
            }
            None if boot_flags => {
                return Err(Error::new(Code::InvalidRequest, "boot options were given without a boot layout")
                    .fix("add --boot ab or --boot mutable (or a \"boot\" section in the request)"));
            }
            None => {}
        }
        Ok(request)
    }
}

pub fn invalid(message: impl Into<String>, fix: impl Into<String>) -> Error {
    Error::new(Code::InvalidRequest, message).fix(fix)
}

/// A hostname of RFC 1123 labels: letters, digits and inner hyphens, at
/// most 63 characters a label and 64 in all.
pub fn check_hostname(name: &str) -> Result<()> {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if name.is_empty() || name.len() > 64 || !name.split('.').all(label_ok) {
        return Err(invalid(
            format!("'{name}' is not a valid hostname"),
            "use letters, digits and hyphens (not first or last), at most 64 characters, such as my-pc",
        ));
    }
    Ok(())
}

/// A user name `useradd` and busybox `adduser` both take.
pub fn check_username(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !first_ok || !rest_ok || name.len() > 32 {
        return Err(invalid(
            format!("'{name}' is not a valid user name"),
            "start with a lowercase letter or _, then lowercase letters, digits, _ or -, at most 32 characters",
        ));
    }
    if name == "root" {
        return Err(invalid(
            "'root' cannot be created as a user",
            "set root's password with --root-password (\"root_password\": true) instead",
        ));
    }
    Ok(())
}

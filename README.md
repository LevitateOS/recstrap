# recstrap

The tools that put LevitateOS, EmberOS or AcornOS on a disk, one step at a time. Each does one job and leaves the rest to you, much like Arch's install scripts.

| Tool | What it does | Like |
| --- | --- | --- |
| `recstrap` | Copies the system from the live medium to the mounted disk | `pacstrap` |
| [`recfstab`](docs/recfstab.md) | Writes the list of filesystems to mount at boot | `genfstab` |
| [`recchroot`](docs/recchroot.md) | Opens a shell in the new system | `arch-chroot` |
| [`recsetup`](https://www.levitateos.org/docs/recsetup) | Sets time zone, language, keyboard, host name, accounts and services, installs the default software and makes the disk boot | |

They are on the live ISOs, so to install a system you do not need this repository: [download an ISO](https://www.levitateos.org/download) and follow its installation guide. Partitioning comes first, with [`recpart`](https://github.com/LevitateOS/recpart) or your own tools.

With the disk mounted at `/mnt`, as root:

```sh
recstrap /mnt
recfstab /mnt --write
recsetup inspect --root /mnt
recsetup plan --root /mnt --hostname my-pc --timezone Europe/Brussels
```

`inspect` and `plan` change nothing; `recsetup apply` runs what `plan` showed. `recsetup apply --help` lists the choices for accounts and the boot loader. The rest of this page describes `recstrap` first and `recsetup` after it.

## Usage

```bash
# Standard use (from live ISO)
recstrap /mnt

# Custom EROFS location
recstrap --rootfs /path/to/filesystem.erofs /mnt

# Pre-flight check only
recstrap --check /mnt

# Skip the mount point and empty checks (same as --force)
recstrap --allow-non-mountpoint --allow-nonempty /mnt

# Progress as JSON lines on stdout, errors as JSON on stderr (the base-system app)
recstrap --json /mnt
recstrap --check --json /mnt
```

The shell setup flow needs no app: `recfstab /mnt` previews mount
entries, `recfstab /mnt --write` writes them, and `recsetup inspect --root /mnt`
describes the extracted system. List setup choices as text with
`recsetup inspect --root /mnt --list timezones` (also `locales`, `keymaps`,
`shells`, `groups`, `users`, or `services`). On OpenRC the service list leaves
out the start-up system's internal scripts that no runlevel starts; `--service`
still takes their names. On a musl system (AcornOS),
`--locale` and `--formats` also take any other `ll_CC.UTF-8` name, such as
`pl_PL.UTF-8`, with a warning: musl has no locale data for it, so programs
translate their own messages and dates and numbers use the C form.
`recsetup plan` previews commands;
`recsetup apply` runs them and prints a line to stderr as each step starts
(`recsetup: step 3/12: ...`) and passes on what the step writes to stderr as it
arrives, also with `--json`, where stdout stays the single result. Every tool's `--help` includes usage examples.

With `--json`, each stdout line is one event: `start` (the image's entry count and
size, once it is mounted and counted), `progress` (entries and bytes copied so far; about five a second), `verify`, and `done`. `--check --json` prints one `checked` event (the image,
its size, the target's free space). A failure prints the shared error document (`code`,
`message`, `remediation`) to stderr as its last JSON object; messages from `mount` can
come before it. The types are `StrapEvent` and `ErrorPayload` in
[`src/output.rs`](src/output.rs), with JSON Schemas in `docs/schemas/` written by
`cargo xtask gen`.

The empty-target check (6) passes a target whose only contents are `lost+found`,
empty filesystems mounted inside it and the folders that only lead to them, so
the layout disk-plan (recpart) mounts at `/mnt`, `/mnt/boot` and `/mnt/var`
counts as empty. A file anywhere on those inner filesystems does not. The
installed system's `/home` is a link to `var/home`, so a separate home partition
is mounted at `/mnt/var/home`.

Folders on the other filesystems mounted in the target get their owner,
permissions and attributes from the image like all others; only a FAT filesystem
(the EFI system partition) cannot hold them.

## What recstrap Does

1. Runs the pre-flight checks (below)
2. Finds rootfs (auto-detect or `--rootfs`)
3. Mounts EROFS read-only and copies files into target
4. Verifies extraction

The copy puts the image's settings back over the ones `recsetup` made, so
recstrap removes `/var/lib/recsetup/apply.json` from the target before it
copies, and a later `recsetup apply` runs every step again. What Recipe
installed stays recorded. An A/B install whose `recab init` already ran starts
again from the disk step. A link in the target where the image has a folder or
a file is replaced by that folder or file.

The image is mounted in a private mount namespace that recstrap enters before
mounting (as recchroot does): the mount is never visible to the host and
disappears with the process, so even a killed recstrap (SIGKILL, a dropped SSH
session) leaves no loop mount behind. A hangup (SIGHUP), like an interrupt,
stops the copy and recstrap then unmounts and removes its directory itself.
Not root, recstrap runs in the host's namespace and says so; as root, a
namespace that cannot be created stops it before it mounts anything. The
mount directory is made under `/run`, not `$TMPDIR`; an image file is mounted
through a loop device, a partition holding the image directly.

## What recstrap Does NOT Do

- Partitioning → you run `fdisk`
- Formatting → you run `mkfs`
- Mounting → you run `mount`
- fstab → you run `recfstab`
- Configuration, users, bootloader and services → you run `recsetup` (or the commands its plan prints)

This is intentional. Manual install like Arch.

## Safety Checks

| # | Check | Override |
|---|-------|----------|
| 1 | Target is not a protected path (checked on the canonical path) | **Never** |
| 2 | Target is not on a host system filesystem | `--allow-host-root-fs` (never implied by `--force`) |
| 3 | Running as root | No |
| 4 | Target writable | No |
| 5 | Target is a mount point | `--allow-non-mountpoint` or `--force` |
| 6 | Target empty | `--allow-nonempty` or `--force` |
| 7 | Enough free space (at least 2 GiB) | No |
| 8 | Rootfs image found | No |
| 9 | Rootfs is an image file or a partition holding one | No |
| 10 | Rootfs is not inside the target | No |
| 11 | Rootfs is an EROFS image | No |
| 12 | The kernel supports EROFS | No |

(A missing or non-directory target is refused before these.) Check 2 refuses a target on the filesystem the host has mounted at `/` or at
any of the protected paths below that exist (`/home`, `/usr`, `/var`, `/boot`,
`/tmp`, ...). recstrap finds the mount that holds the target in
`/proc/self/mountinfo` and compares the filesystems' device numbers, so a
separate `/home` partition and a btrfs `/home` subvolume of the root filesystem
(Fedora) are both caught: `recstrap --force ~/x` fails with E026. It needs no
privilege and runs right after the protected-path check, before the root check.

## Protected Paths (Cannot Override)

The host system directories recstrap refuses as a target are `PROTECTED_PATHS`
in `target-root/src/lib.rs`, shared with recpart and recab.

## Error Codes

Every failure prints an `E0NN` code; the number is also the exit status. The codes are defined once, in [`src/error.rs`](src/error.rs), and shared by recstrap, recchroot, recfstab and recsetup.

## Requirements

- Root privileges
- EROFS support in the running kernel (`erofs` in `/proc/filesystems`)
- 2GB free space on target
- A LevitateOS, EmberOS or AcornOS live ISO (or `--rootfs /path/to/filesystem.erofs`)

## Recipe and deployment

The system recipes prepare the installed base system, including safe login
configuration, administrator rules, `/usr/libexec/recipe-system-setup` and the
root effects recipe Recipe runs after system changes. Networking, the desktop
and everything else above the base are group recipes installed through Recipe
(recsetup's software step on the release medium). Live autologin, live passwords, shell overrides
and test helpers are a separate overlay and are never deployed by recstrap.

`recsetup` validates user choices and invokes that target-side setup program for
timezone, locale, formats, keymap, hostname, accounts, machine identity and services.

On the release medium, which carries the default software set
(`/usr/lib/recsetup/default-set`: its `list` and `recipes/`) but **no package
cache**, every plan starts with the software step, in three commands:

1. `recupdate fetch-parts` (with `RECUPDATE_CACHE_DIR` and `RECUPDATE_RECIPE_CACHE_DIR`
   under `<target>/var/tmp/recipe-parts`, because the live medium's memory cannot hold
   the downloads): downloads the category parts of the release the medium was built
   from, verifies them against the signed manifest and unpacks them into a package
   cache on the target disk. `--parts-from DIR` (a flag of `plan` and `apply`, not part
   of the request file) reads `release.json`, `release.json.sig` and the
   `parts-*.tar.zst` files from a folder instead of the network. When it fails, the
   step's error lists the parts still missing with their sizes (`fetch-parts --list`)
   and the way forward: connect the network (NetworkManager runs in the live session)
   or give the folder with `--parts-from DIR`, then run the same command again; fetched
   parts are kept.
2. `recipe --system --root <target> --recipes-path /usr/lib/recsetup/default-set/recipes
   install <the list>` with `RECIPE_CACHE_DIR` set to that cache: one system change that
   writes each group recipe into the target with a receipt, offline, then runs the
   target's root effects recipe once.
3. `rm -rf <target>/var/tmp/recipe-parts`: the installed system never keeps the cache.

A later plan runs them again while a set recipe is missing, or while the target
has `usr/lib/recipe/effects-due` (Recipe's mark that the root's effects recipe
failed or was cut off; the same install then does only that). Otherwise the
software step is left out, and only the removal of downloads or a work folder an
earlier run left in the target is planned.

The software step comes before the accounts and before the boot step (on A/B
both roots get it); a medium without a default set installs the base system
alone. Of the groups the software brings, only the desktop session's own are
joined, by themselves; a group or a service that a request names must already be
in the extracted system, or `plan` refuses it. The desktop's keyboard layout is
looked up in the target when its step runs (`recsetup x11-keyboard`), after the
software step brought the keyboard data. systemd's `kbd-model-map` names the
layout for a console keymap: the target's, or the copy recsetup carries
(`src/bin/recsetup/kbd-model-map`, LGPL-2.1-or-later) on a system without
systemd. A keymap with two layouts also gets the key that switches between them;
one that matches no layout is a warning in apply's result.
Both read what the system is from the distro profile in its `/etc/os-release`
(the `REC_*` fields the builder writes: package backend, init system, libc,
privilege tool, desktop, kernel line), never by probing for programs; a target
without them is refused (E029). recstrap's own check after extraction is that
the extracted tree carries that profile (E006 otherwise).
Each step that runs in the target gets its own chroot session (the binds and
DNS recchroot sets up, in recsetup's own process), so no mount outlives the step.

For `--boot`, `recsetup plan` (and so `apply`) requires the installed system's
root partition to be mounted exactly at `--root` (E011 otherwise) and checks the
boot devices against it, comparing device numbers so `/dev/disk/by-*` names and
other symlinks work: `--root-device` (mutable) or `--slot-a` (A/B) must be the
partition mounted at `--root`, and `--slot-b` must not be (E035). The ESP may
be on another disk.
The boot step needs the EFI system partition at the target's `/boot`, and `plan`
runs the same check `recab init` runs (`recboot::esp::check`, install level)
before the boot step: `/boot` must be a separate mount point (E011 otherwise; this
was a warning before) and vfat with the partition type of an EFI system partition,
GPT `c12a7328-f81f-11d2-ba4b-00a0c93ec93b` or MBR `0xef` (E037 otherwise, with
what is there and the way forward). `--esp-type-any` (`"esp_type_any": true`)
accepts a vfat of another type, for firmware that starts from a plain FAT
partition; the plan carries a warning. `--take-fallback` (`"take_fallback": true`)
lets `recab init` move another system's `EFI/BOOT/BOOTX64.EFI` aside (renamed, never
deleted) and put this system's loader there. Both are boot request fields, are
passed on to `recab init` in both modes, and may be added when resuming a request,
like `--slot-b-erase`.
The initramfs it installs defaults, on both init systems, to the installed
system's own (`boot/initramfs-installed.img` on the live medium, built by the
release from the rootfs the ISO installs); the live medium's `boot/initramfs.img`
is refused (E030), since it only finds the live medium and ignores `root=`.
Passwords are supplied only at installation. The software step needs the network (or `--parts-from`) for the parts; it uses the Recipe and Ginux runtime the base system ships. Storage inspection,
ESP deployment and boot activation remain operations of the install tools and
recab. recstrap continues to validate and extract the selected image.

For A/B installation, recsetup finishes all requested personalization before
the boot step. It seeds machine identity and keys for enabled SSH services, then
writes recab's `recab-started` service, enabled, into root A (`recab
install-unit`), and runs `recab init`, which copies root A to root B, writes
both boot entries and makes A the boot default. recab itself is in the base of
every system, A/B and mutable, so updates replace it; only an A/B install gets
`recab-started`, and on a mutable system every A/B command refuses. A mutable
install's one boot entry is written by `recab init --mode mutable`. Choose services and save
network configuration before this final boot step.

Root B is checked before anything is written to it (`recpart::slot`): it must be
on root A's disk, have the GPT Linux filesystem type and root A's exact size.
`plan` refuses any other partition (E035) with what it holds, the partitions on
root A's disk that pass, and the override `--slot-b-erase <PARTUUID>`, which
must be that partition's exact PARTUUID and is passed on to `recab init`. The
plan's `boot_check` shows the roots (device, PARTUUID, disk, size, partition
type, filesystem, label) and the verdict. `apply` runs the check again right
before the boot step. `recab init` adds the content check and stays the
authority.

`plan` also refuses what `recab init` would refuse only at the end: an A/B request
with `--no-initrd`, or with an encrypted root A and no `--disk-key`.

Apply records its request, target filesystem identity and completed commands in
`/var/lib/recsetup/apply.json`, under a separate apply lock. Passwords are never
stored, so the passwords step always runs and every run of a request that sets
passwords needs `--passwords-stdin`. A password under 8 characters is set, and
apply's result warns that it is weak. A finished step whose result is gone from
the target (a user removed, automatic login or the guest session turned off by
hand) is forgotten: it runs again when asked for and is not listed as left
over. A new request is weighed against the saved
one by these rules, in order:

1. Saved for another filesystem, or in another format version: refused (remove
   the file if you re-created the filesystems).
2. The same request (boot device paths aside): resumed, finished steps are
   skipped. This holds after `recab init` too, so a failed copy or boot-entry
   write is retried with the same command; the boot command always runs again.
3. A different request, or `--restart`, once `recab init` ran: refused. Root B
   is a copy of root A; make the change on the booted system.
4. Nothing saved, or the saved request finished: started.
5. A boot request while a configuration request is unfinished: refused, with
   the steps that did not run. `--boot-unfinished` installs the boot loader
   anyway; finish the configuration on the booted system.
6. A different request that leaves behind what the unfinished one did
   (autologin it no longer asks for, a guest session it no longer turns on, a
   root password it no longer sets, a user it drops or changes): refused, each
   item with the command that undoes it. `--keep-earlier` keeps them as
   warnings. `--restart` undoes nothing, so it is refused too. A boot-only request (no configuration in it) is not compared.
7. Otherwise the new request replaces the unfinished one with a warning; steps
   it repeats unchanged are skipped, changed ones run. `--restart` runs every
   step instead.

`recsetup plan` shows the same decision before anything runs: a refusal is the
plan's `progress` field (code, message, remediation), not a failed plan, so a
front end still reads the steps.

## Building

recstrap is built inside the LevitateOS repository, with the crates it shares (Linux x86_64, Rust 1.93 or newer):

```sh
git clone --recurse-submodules https://github.com/LevitateOS/LevitateOS.git
cd LevitateOS
cargo build --release -p recstrap
```

This makes four programs in `target/release/`: `recstrap`, `recchroot`, `recfstab` and `recsetup`.

## License

MIT OR Apache-2.0, at your choice: [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).

One file is not ours: `src/bin/recsetup/kbd-model-map`, the table that matches console keymaps to desktop keyboard layouts, comes from [systemd](https://github.com/systemd/systemd) (`src/locale/kbd-model-map`) and is licensed LGPL-2.1-or-later ([text](LICENSES/LGPL-2.1.txt)). It is built into the `recsetup` program.

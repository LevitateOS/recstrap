//! recchroot - Enter chroot with proper bind mounts
//!
//! Like arch-chroot for Arch Linux - sets up /dev, /proc, /sys, /run, then chroots.
//! Does ONE thing: enter chroot properly. Cleans up on exit.
//!
//! Usage:
//!   recchroot /mnt              # Interactive shell
//!   recchroot /mnt passwd       # Run single command
//!
//! This is NOT an installer. This enters chroot. That's it.

use install_tools::error::{Code, Error, Result};
use install_tools::session::{resolve_target, Session};
use std::process::ExitCode;
use target_root::{is_protected_path, is_root};

const HELP: &str = "\
Enter chroot with proper bind mounts (like arch-chroot)

Usage: recchroot <CHROOT_DIR> [COMMAND]...

Arguments:
  <CHROOT_DIR>  Chroot directory (e.g., /mnt)
  [COMMAND]...  Command to run (default: root's login shell in the target)

Options:
  -h, --help     Print help
  -V, --version  Print version

Examples:
  recchroot /mnt                 Open the target's root shell
  recchroot /mnt passwd          Set the target's root password
  recchroot /mnt /bin/sh -c 'cat /etc/os-release'

Requires root. The target's /dev, /proc, /sys and /run are prepared for the
command and cleaned up when it exits. Type 'exit' to leave the target shell.";

struct Args {
    chroot_dir: String,
    command: Vec<String>,
}

enum ParseOutcome {
    Run(Args),
    Exit(u8),
}

fn parse_args() -> ParseOutcome {
    let mut it = std::env::args().skip(1);
    let Some(arg) = it.next() else {
        eprintln!("error: the following required arguments were not provided:\n  <CHROOT_DIR>\n\nUsage: recchroot <CHROOT_DIR> [COMMAND]...\n\nFor more information, try '--help'.");
        return ParseOutcome::Exit(2);
    };
    let chroot_dir = match arg.as_str() {
        "-h" | "--help" => {
            println!("{HELP}");
            return ParseOutcome::Exit(0);
        }
        "-V" | "--version" => {
            println!("recchroot {}", env!("CARGO_PKG_VERSION"));
            return ParseOutcome::Exit(0);
        }
        "--" => match it.next() {
            Some(dir) => dir,
            None => {
                eprintln!("error: the following required arguments were not provided:\n  <CHROOT_DIR>\n\nUsage: recchroot <CHROOT_DIR> [COMMAND]...\n\nFor more information, try '--help'.");
                return ParseOutcome::Exit(2);
            }
        },
        other if other.starts_with('-') && other != "-" => {
            eprintln!("error: unexpected argument '{other}' found\n\nUsage: recchroot <CHROOT_DIR> [COMMAND]...\n\nFor more information, try '--help'.");
            return ParseOutcome::Exit(2);
        }
        _ => arg,
    };
    let mut command: Vec<String> = it.collect();
    if command.first().map(String::as_str) == Some("--") {
        command.remove(0);
    }
    ParseOutcome::Run(Args { chroot_dir, command })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        ParseOutcome::Run(args) => args,
        ParseOutcome::Exit(code) => return ExitCode::from(code),
    };
    match run(args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("recchroot: {}", e);
            ExitCode::from(e.code.exit_status())
        }
    }
}

fn run(args: Args) -> Result<u8> {
    let root = resolve_target(&args.chroot_dir)?;

    // Checked on the canonical path, so a symlink to a protected path is caught.
    if is_protected_path(&root) {
        return Err(Error::protected_path(&root.to_string_lossy()));
    }
    if !is_root() {
        return Err(Error::not_root());
    }

    // The target's own login shell for root.
    let passwd = target_root::read_optional(&root.join("etc/passwd"))?.unwrap_or_default();
    let command = match args.command.is_empty() {
        true => vec![target_root::root_shell(&passwd)],
        false => args.command,
    };

    let mut session = Session::begin("recchroot")?;
    session.prepare_chroot(&root)?;
    let status = session.chroot_command(&root, &command).status();
    // The command's status is the answer; a cleanup failure is reported
    // beside it, and replaces it only when the command succeeded.
    let closed = session.close();
    let status = status.map_err(|e| Error::command_failed("chroot", e))?;
    use std::os::unix::process::ExitStatusExt;
    // A signal death reports 128+N, as shells do.
    let code = match (status.code(), status.signal()) {
        (Some(code), _) => code,
        (None, Some(signal)) => 128 + signal,
        (None, None) => return Err(Error::new(Code::CommandFailed, format!("chroot ended without a status ({status})"))),
    };
    let code = u8::try_from(code)
        .map_err(|_| Error::new(Code::CommandFailed, format!("chroot ended with status {code}, which is no exit status")))?;
    match closed {
        Err(e) if code == 0 => Err(e),
        Err(e) => {
            eprintln!("recchroot: {e}");
            Ok(code)
        }
        Ok(()) => Ok(code),
    }
}

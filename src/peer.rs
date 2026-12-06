//! The process on the other end of a socket, as shown in prompts and logs.

use std::fmt;
use std::fs::File;
use std::io::Read;

use tokio::net::UnixStream;

use crate::text::sanitize;

/// Longest command line shown in an approval prompt, in characters.
const MAX_COMMAND_CHARS: usize = 200;

/// How much of `/proc/<pid>/cmdline` is read: plenty for
/// [`MAX_COMMAND_CHARS`], however long the argument list is.
const MAX_CMDLINE_BYTES: usize = 4096;

/// The process on the other end of the socket, from `SO_PEERCRED` at connect
/// time. Informational only: the command line is whatever that process says.
#[derive(Default)]
pub struct Peer {
    pid: Option<i32>,
    uid: Option<u32>,
    command: Option<String>,
}

impl Peer {
    pub(crate) fn of(socket: &UnixStream) -> Self {
        let Ok(cred) = socket.peer_cred() else {
            return Self::default();
        };
        Self {
            pid: cred.pid(),
            uid: Some(cred.uid()),
            command: cred.pid().and_then(command_line),
        }
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.pid {
            Some(pid) => write!(f, "pid {pid}")?,
            None => f.write_str("unknown process")?,
        }
        if let Some(uid) = self.uid {
            write!(f, ", uid {uid}")?;
        }
        if let Some(command) = &self.command {
            write!(f, ": {command}")?;
        }
        Ok(())
    }
}

/// Reads `/proc/<pid>/cmdline` (falling back to `comm`), made safe to print.
fn command_line(pid: i32) -> Option<String> {
    let mut raw = Vec::new();
    File::open(format!("/proc/{pid}/cmdline"))
        .ok()?
        .take(MAX_CMDLINE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .ok()?;
    let cut = raw.len() > MAX_CMDLINE_BYTES;
    raw.truncate(MAX_CMDLINE_BYTES);
    let args: Vec<_> = raw
        .split(|&b| b == 0)
        .filter(|arg| !arg.is_empty())
        .map(String::from_utf8_lossy)
        .collect();
    let command = if args.is_empty() {
        std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?
    } else {
        args.join(" ")
    };
    let command = command.trim_end();
    if cut || command.chars().count() > MAX_COMMAND_CHARS {
        let truncated: String = command.chars().take(MAX_COMMAND_CHARS).collect();
        Some(format!("{}…", sanitize(&truncated)))
    } else {
        Some(sanitize(command))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// `sh` with `args`, once its command line is in place. `spawn` can
    /// return while the child's `exec` is still under way: first it shows
    /// our own command line (the vfork parent is woken before the child's
    /// memory is switched), then an empty one.
    fn shell(args: &[&str]) -> (std::process::Child, i32) {
        let child = std::process::Command::new("sh").args(args).spawn().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        while std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|raw| !raw.starts_with(b"sh\0"))
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        (child, pid)
    }

    /// The command line of an `sh` run with `args`, as read while it runs.
    fn command_of(args: &[&str]) -> Option<String> {
        let (mut child, pid) = shell(args);
        let command = command_line(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        command
    }

    #[test]
    fn long_command_lines_are_read_only_in_part() {
        // `; :` keeps the shell from replacing itself with `sleep`.
        let command = command_of(&["-c", "sleep 30; :", "sh", &"x".repeat(100_000)]).unwrap();
        assert!(command.starts_with("sh -c sleep 30; : sh xxx"), "{command}");
        assert!(command.ends_with('…'), "{command}");
        assert_eq!(command.chars().count(), MAX_COMMAND_CHARS + 1);
    }

    #[test]
    fn command_lines_cut_off_when_read_are_marked() {
        // Short once empty arguments are dropped, but cut off when read: the
        // rest isn't known, so it is marked.
        let mut args = vec!["-c", "sleep 30; :", "sh"];
        args.extend([""; MAX_CMDLINE_BYTES]);
        args.push("hidden");
        let command = command_of(&args);
        assert_eq!(command.as_deref(), Some("sh -c sleep 30; : sh…"));
    }

    #[test]
    fn peer_display() {
        assert_eq!(Peer::default().to_string(), "unknown process");
        let peer = Peer {
            pid: Some(42),
            uid: Some(1000),
            command: Some("sudo -v".into()),
        };
        assert_eq!(peer.to_string(), "pid 42, uid 1000: sudo -v");
    }
}

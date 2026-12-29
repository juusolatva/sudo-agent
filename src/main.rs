/// Like `eprintln!`, but emits the whole line in a single `write()`. The
/// kernel never interleaves one write to a terminal with another, so a line
/// logged while a prompt is on screen lands whole instead of splitting it.
/// Lines start with a timestamp unless stderr is the journal (`logging`).
/// Use it for everything the agent prints, prompts aside.
macro_rules! log {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let line = $crate::logging::line(format_args!($($arg)*));
        let _ = std::io::stderr().write_all(line.as_bytes());
    }};
}

mod agent;
mod approve;
mod approver;
mod cli;
mod control;
mod keys;
mod logging;
mod payload;
mod peer;
mod pinentry;
mod prompt;
mod queue;
mod routing;
mod server;
mod slots;
mod socket;
mod text;

use std::env;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ssh_agent_lib::error::AgentError;
use ssh_key::HashAlg;
use tokio::signal::unix::{SignalKind, signal};

use crate::agent::SudoAgent;
use crate::approve::ApproveClients;
use crate::cli::{ApproveArgs, Run, ServeArgs};
use crate::control::ControlAgent;
use crate::keys::{KeyEntry, TtlPolicy};
use crate::pinentry::Pinentry;
use crate::prompt::{Prompter, TerminalPrompter};
use crate::routing::Router;
use crate::server::Listeners;
use crate::text::sanitize;

/// Drops keys as their TTL runs out, so expired key material doesn't linger
/// in memory.
fn spawn_expiry_reaper(store: Arc<Mutex<Vec<KeyEntry>>>) {
    // A key is unusable from its deadline on (every lookup checks expiry), so
    // removing it a moment later costs nothing. That moment lets an approval
    // prompt for the key be withdrawn first, so this log line doesn't land
    // inside the prompt's line.
    const DELAY: Duration = Duration::from_millis(250);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let now = keys::now().saturating_sub(DELAY);
            for comment in keys::purge_expired(&store, now) {
                log!("Key expired and was removed: {}", sanitize(&comment));
            }
        }
    });
}

/// Keeps decrypted keys out of core dumps (which systemd-coredump would
/// keep on disk) and out of reach of debuggers running as the same user, as
/// OpenSSH's agent does: no core file size, and not dumpable (which also
/// makes `/proc/<pid>/mem` and `ptrace` root-only).
fn no_core_dumps() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain setrlimit(2) with a valid struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain prctl(2); PR_SET_DUMPABLE takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Where the agent and control sockets go: flag, then environment, then the
/// default; they must differ.
fn socket_paths(
    agent: Option<PathBuf>,
    control: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf), AgentError> {
    let agent_path = socket::choose_path(agent, env::var_os(socket::AGENT_SOCKET_ENV), || {
        socket::default_path("agent")
    })?;
    let control_path =
        socket::choose_path(control, env::var_os(socket::CONTROL_SOCKET_ENV), || {
            socket::default_path("control")
        })?;
    if socket::same_path(&agent_path, &control_path) {
        let message = format!(
            "the agent and control sockets must differ, both are {}",
            agent_path.display()
        );
        return Err(io::Error::new(io::ErrorKind::InvalidInput, message).into());
    }
    Ok((agent_path, control_path))
}

/// Loads the `--key` files, asking for passphrases at `terminal`. A key that
/// is already loaded is skipped with a warning.
async fn load_startup_keys(
    args: &ServeArgs,
    terminal: &TerminalPrompter,
) -> Result<Vec<KeyEntry>, AgentError> {
    let mut loaded: Vec<KeyEntry> = Vec::new();
    for path in &args.keys {
        let entry = keys::load(path, args.ttl, terminal).await?;
        let public_key = entry.private_key.public_key();
        if loaded
            .iter()
            .any(|k| k.private_key.public_key().key_data() == public_key.key_data())
        {
            log!("warning: {} is already loaded, skipping", path.display());
            continue;
        }
        log!(
            "Loaded {} ({}), usable for {}",
            path.display(),
            public_key.fingerprint(HashAlg::Sha256),
            keys::format_duration(args.ttl)
        );
        loaded.push(entry);
    }
    Ok(loaded)
}

/// The approval router (terminal, pinentry unless `--no-pinentry`, and the
/// `approve` clients) and the startup line describing it.
fn approval_router(
    args: &ServeArgs,
    terminal: Arc<TerminalPrompter>,
    approve: &Arc<ApproveClients>,
) -> (Router, String) {
    let mut backends: Vec<(&'static str, Arc<dyn Prompter>)> = Vec::new();
    let popups = if args.no_pinentry {
        Popups::Off
    } else {
        let pinentry = Pinentry::new(&args.pinentry, args.pinentry_timeout);
        let popups = match pinentry.available() {
            true => Popups::Program(&args.pinentry),
            false => Popups::NoDisplay,
        };
        backends.push(("pinentry", Arc::new(pinentry)));
        popups
    };
    let line = approvals_line(terminal.available(), popups);
    backends.insert(0, ("terminal", terminal));
    backends.push(("approve", Arc::clone(approve) as Arc<dyn Prompter>));
    (Router::new(backends), line)
}

/// The startup banner: where the sockets are and how requests are approved.
fn log_banner(agent_path: &Path, control_path: &Path, approvals_line: &str, no_keys: bool) {
    log!("Agent listening on {}", agent_path.display());
    log!(
        "Control socket on {} (for ssh-add; never forward it)",
        control_path.display()
    );
    log!("{approvals_line}");
    if no_keys {
        log!(
            "No keys loaded yet; add one with: SSH_AUTH_SOCK='{}' ssh-add <key>",
            control_path.display()
        );
    }
    log!(
        "Forward it with: ssh -o ForwardAgent='{}' <host>",
        agent_path.display()
    );
}

async fn run(args: ServeArgs) -> Result<(), AgentError> {
    // Before any key is in memory.
    no_core_dumps()
        .map_err(|e| io::Error::new(e.kind(), format!("can't disable core dumps: {e}")))?;
    let (agent_path, control_path) =
        socket_paths(args.agent_socket.clone(), args.control_socket.clone())?;
    // Bind before asking for passphrases, so a socket problem doesn't waste
    // them. Every return from here on removes the socket files again (via
    // the `SocketFile`s' drop), except being killed during passphrase entry;
    // the next start cleans that up as stale sockets. Binding refuses while
    // another agent answers on either path: one instance per user.
    let (agent_listener, agent_file) = socket::bind(&agent_path)?;
    let (control_listener, control_file) = socket::bind(&control_path)?;

    // Passphrases now and approvals later share the terminal, one prompt at a
    // time.
    let terminal = Arc::new(TerminalPrompter::new(args.approval_timeout));
    let loaded = load_startup_keys(&args, terminal.as_ref()).await?;

    // Installed only now: during passphrase entry the terminal has echo off,
    // and the default SIGINT action is the safer way out of that.
    let shutdown = shutdown_signal({
        let terminal = Arc::clone(&terminal);
        move || terminal.interrupt()
    })?;
    let prompts = Arc::clone(&terminal);
    // Clients attach over control.sock; available while one is.
    let approve = Arc::new(ApproveClients::new(args.approval_timeout));
    let (approvals, approvals_line) = approval_router(&args, terminal, &approve);

    let store = Arc::new(Mutex::new(loaded));
    spawn_expiry_reaper(Arc::clone(&store));

    log_banner(
        &agent_path,
        &control_path,
        &approvals_line,
        args.keys.is_empty(),
    );
    let shutdown = async {
        let signal = shutdown.await;
        // Ctrl-C echoes "^C" with no newline, and an open prompt (`Allow?
        // [y/N] `, when SIGTERM comes) has none either; end that line first,
        // so the timestamp starts the next one.
        if signal == "SIGINT" || prompts.prompt_open() {
            use std::io::Write as _;
            let _ = io::stderr().write_all(b"\n");
        }
        log!("Received {signal}, shutting down");
    };
    let agent = SudoAgent::new(Arc::clone(&store), approvals);
    let listeners = Listeners {
        agent: agent_listener,
        control: control_listener,
    };
    let ttl = TtlPolicy {
        default: args.ttl,
        max: args.max_ttl,
    };
    let control = ControlAgent::new(agent.clone(), ttl, approve);
    let result = server::serve(listeners, agent, control, shutdown).await;

    // Drop (and so zeroize) the keys now rather than relying on destructors
    // running at exit: main doesn't wait for in-flight tasks.
    store.lock().unwrap().clear();
    drop(agent_file);
    drop(control_file);
    result
}

/// `sudo-agent approve`: answers the agent's requests at this terminal.
async fn approve(args: ApproveArgs) -> io::Result<()> {
    let path = socket::choose_path(
        args.control_socket,
        env::var_os(socket::CONTROL_SOCKET_ENV),
        || socket::default_client_path("control"),
    )?;
    // Answers go only to an agent in a place no one else can take over
    // (approver.rs checks the agent's uid too). A missing directory just
    // means no agent yet; `attend` says so.
    match socket::check_location(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        result => result?,
    }
    let terminal = Arc::new(TerminalPrompter::new(approver::NO_TIMEOUT));
    if !terminal.available() {
        let message = "approve asks at a terminal, and there is none";
        return Err(io::Error::new(io::ErrorKind::NotFound, message));
    }
    // Ctrl-C at a prompt denies that request, as in `serve`.
    let shutdown = shutdown_signal({
        let terminal = Arc::clone(&terminal);
        move || terminal.interrupt()
    })?;
    let shutdown = async {
        if shutdown.await == "SIGINT" {
            // End the "^C" line.
            use std::io::Write as _;
            let _ = io::stderr().write_all(b"\n");
        }
    };
    approver::attend(path, terminal, shutdown).await
}

/// Whether approval popups are shown, and if not, why.
enum Popups<'a> {
    /// By this pinentry program.
    Program(&'a Path),
    NoDisplay,
    /// `--no-pinentry`.
    Off,
}

/// The startup line saying how requests can be approved. `sudo-agent
/// approve` always can, while one is running.
fn approvals_line(terminal: bool, popups: Popups) -> String {
    let no_popups = match popups {
        Popups::Program(program) if terminal => {
            return format!(
                "Approvals: a {} popup, sudo-agent approve or this terminal, whichever answers \
                 first",
                program.display()
            );
        }
        Popups::Program(program) => {
            return format!(
                "Approvals: a {} popup or sudo-agent approve, whichever answers first (no \
                 terminal)",
                program.display()
            );
        }
        Popups::NoDisplay => "no pinentry popups: neither DISPLAY nor WAYLAND_DISPLAY is set",
        Popups::Off => "pinentry popups are off with --no-pinentry",
    };
    match terminal {
        true => format!(
            "Approvals: sudo-agent approve or this terminal, whichever answers first \
             ({no_popups})"
        ),
        false => format!(
            "Approvals: sudo-agent approve only (there's no terminal, and {no_popups}); \
             signature requests are refused while none is running"
        ),
    }
}

/// Resolves on the first signal that should stop the agent cleanly: SIGINT
/// (Ctrl-C), SIGTERM, or SIGHUP (its terminal went away).
///
/// Ctrl-C at an open approval prompt only denies that request (`interrupt`
/// returns whether there was one to deny). Pressing it again within
/// [`STOP_WINDOW`] stops the agent anyway, so a stream of requests can't
/// keep it running.
fn shutdown_signal(
    interrupt: impl Fn() -> bool + Send + 'static,
) -> io::Result<impl Future<Output = &'static str>> {
    let mut interrupt_signal = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    Ok(async move {
        // When a Ctrl-C last denied a prompt instead of stopping the agent.
        let mut denied_at: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                _ = interrupt_signal.recv() => {
                    let again = denied_at.is_some_and(|at| at.elapsed() < STOP_WINDOW);
                    if again || !interrupt() {
                        return "SIGINT";
                    }
                    denied_at = Some(tokio::time::Instant::now());
                }
                _ = terminate.recv() => return "SIGTERM",
                _ = hangup.recv() => return "SIGHUP",
            }
        }
    })
}

/// How soon a second Ctrl-C must follow one that denied a prompt to stop the
/// agent anyway.
const STOP_WINDOW: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let command = cli::parse();
    logging::init();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            log!("sudo-agent: failed to start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = match command {
        Run::Serve(args) => runtime.block_on(run(args)),
        Run::Approve(args) => runtime.block_on(approve(args)).map_err(AgentError::from),
    };
    // An approval prompt may still be blocked reading the terminal; dropping
    // the runtime normally would wait for it, so don't.
    runtime.shutdown_background();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            match e {
                // Our own startup errors already carry context; skip the "Agent: I/O error" prefix.
                AgentError::IO(e) => log!("sudo-agent: {e}"),
                e => log!("sudo-agent: {e}"),
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_line_covers_terminal_and_popup_cases() {
        let program = Path::new("pinentry-x");
        let cases = [
            (
                true,
                Popups::Program(program),
                "Approvals: a pinentry-x popup, sudo-agent approve or this terminal, whichever answers first",
            ),
            (
                false,
                Popups::Program(program),
                "Approvals: a pinentry-x popup or sudo-agent approve, whichever answers first (no terminal)",
            ),
            (
                true,
                Popups::NoDisplay,
                "Approvals: sudo-agent approve or this terminal, whichever answers first (no pinentry popups: neither DISPLAY nor WAYLAND_DISPLAY is set)",
            ),
            (
                false,
                Popups::NoDisplay,
                "Approvals: sudo-agent approve only (there's no terminal, and no pinentry popups: neither DISPLAY nor WAYLAND_DISPLAY is set); signature requests are refused while none is running",
            ),
            (
                true,
                Popups::Off,
                "Approvals: sudo-agent approve or this terminal, whichever answers first (pinentry popups are off with --no-pinentry)",
            ),
            (
                false,
                Popups::Off,
                "Approvals: sudo-agent approve only (there's no terminal, and pinentry popups are off with --no-pinentry); signature requests are refused while none is running",
            ),
        ];
        for (terminal, popups, expected) in cases {
            assert_eq!(approvals_line(terminal, popups), expected);
        }
    }
}

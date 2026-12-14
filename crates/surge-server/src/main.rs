#[cfg(target_os = "linux")]
mod daemon;
#[cfg(target_os = "linux")]
mod ipc;
#[cfg(target_os = "linux")]
mod kernel;
#[cfg(target_os = "linux")]
mod netd;
#[cfg(target_os = "linux")]
mod process;
#[cfg(target_os = "linux")]
mod protocol;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod webd;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("surge-server: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("surge-server requires Linux");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn run() -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    use protocol::Request;
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::Path};

    const USAGE: &str =
        "Usage: surge-server daemon | status | import <path> | validate <path> | rollback | tun on|off | recover | cleanup-tun | verify-kernel | netd | webd | gateway <args...> | web <args...> | netd-protect | netd-sysctl <args...> | netd-stop-guard";
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [help] if help == "--help" || help == "-h") {
        println!("{USAGE}");
        return Ok(());
    }

    // All directories and sockets created by this process start private.
    unsafe { libc::umask(0o077) };

    // Split-privilege M2/M3 daemons, CLI, and systemd hooks.
    match args.as_slice() {
        [cmd, rest @ ..] if cmd == "netd" => return netd::run_netd(rest),
        [cmd, rest @ ..] if cmd == "webd" => return webd::run_webd(rest),
        [cmd, rest @ ..] if cmd == "gateway" => return netd::run_gateway_cli(rest),
        [cmd, rest @ ..] if cmd == "web" => return webd::run_web_cli(rest),
        [cmd, rest @ ..] if cmd == "netd-protect" => return netd::run_netd_protect(rest),
        [cmd, rest @ ..] if cmd == "netd-sysctl" => return netd::run_netd_sysctl(rest),
        [cmd, rest @ ..] if cmd == "netd-stop-guard" => return netd::run_netd_stop_guard(rest),
        _ => {}
    }

    // M1 headless service commands (preserved 100% compatible).
    let paths = Paths::from_env()?;
    let request = match args.as_slice() {
        [cmd] if cmd == "daemon" => return daemon::run(&paths),
        [cmd] if cmd == "recover" => return daemon::recover(&paths, true),
        [cmd] if cmd == "cleanup-tun" => return daemon::recover(&paths, false),
        [cmd] if cmd == "verify-kernel" => {
            kernel::verified_kernel(&paths.kernel)?;
            println!("sing-box {}", kernel::VERSION);
            return Ok(());
        }
        [cmd] if cmd == "status" => {
            let socket = paths.runtime.join("control.sock");
            if let Some(reply) = protocol::call_if_reachable(&socket, &Request::Status)? {
                match reply {
                    protocol::Reply::Error { message } => bail!("{message}"),
                    protocol::Reply::Status { status } => {
                        println!("{}", serde_json::to_string(&status)?);
                        return Ok(());
                    }
                    protocol::Reply::Ok { .. } => bail!("Unexpected reply for status request"),
                }
            }
            let history = state::Directory::open(&paths.state, false, true, true)?
                .map(|directory| directory.load());
            let active = history.as_ref().and_then(|history| history.active.as_ref());
            let status = protocol::Status {
                running: false,
                configured: active.is_some(),
                tun_enabled: false,
                tun_configured: active.is_some_and(|stored| stored.snapshot.tun_enabled),
                can_rollback: history
                    .as_ref()
                    .is_some_and(|history| history.backup().is_some()),
                kernel_version: kernel::VERSION.to_owned(),
                kernel_pid: None,
                last_error: history
                    .as_ref()
                    .filter(|history| history.damaged)
                    .map(|_| "Saved state is damaged and needs recovery".to_owned()),
            };
            println!("{}", serde_json::to_string(&status)?);
            return Ok(());
        }
        [cmd] if cmd == "rollback" => Request::Rollback,
        [cmd, mode] if cmd == "tun" && (mode == "on" || mode == "off") => Request::Tun {
            enabled: mode == "on",
        },
        [cmd, path] if cmd == "import" || cmd == "validate" => {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(Path::new(path))
                .context("Could not open the profile")?;
            anyhow::ensure!(
                file.metadata()?.is_file(),
                "The profile must be a regular file"
            );
            let profile = String::from_utf8(state::read_bounded(file, state::MAX_PROFILE)?)
                .context("The profile must be UTF-8")?;
            if cmd == "import" {
                Request::Import { profile }
            } else {
                Request::Validate { profile }
            }
        }
        _ => bail!("{USAGE}"),
    };
    let reply = protocol::call(&paths.runtime.join("control.sock"), &request)?;
    match reply {
        protocol::Reply::Error { message } => bail!("{message}"),
        protocol::Reply::Status { status } => println!("{}", serde_json::to_string(&status)?),
        protocol::Reply::Ok { warnings } => {
            for warning in warnings {
                eprintln!("{warning}");
            }
            println!("ok");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct Paths {
    state: std::path::PathBuf,
    runtime: std::path::PathBuf,
    kernel: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl Paths {
    fn from_env() -> anyhow::Result<Self> {
        use std::path::PathBuf;

        fn absolute(name: &str, default: &str) -> anyhow::Result<PathBuf> {
            let path = std::env::var_os(name).map_or_else(|| PathBuf::from(default), PathBuf::from);
            anyhow::ensure!(path.is_absolute(), "{name} must be an absolute path");
            Ok(path)
        }

        Ok(Self {
            state: absolute("SURGE_STATE_DIR", "/var/lib/surge-server")?,
            runtime: absolute("SURGE_RUNTIME_DIR", "/run/surge-server")?,
            kernel: absolute("SURGE_KERNEL", "/usr/lib/surge-server/sing-box")?,
        })
    }
}

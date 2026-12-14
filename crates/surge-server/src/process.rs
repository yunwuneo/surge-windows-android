use crate::{daemon::shutdown_requested, kernel::VERSION, state, state::Snapshot};
use anyhow::{bail, ensure, Context, Result};
use rand::{rngs::OsRng, TryRngCore};
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Seek, SeekFrom},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use surge_engine::compiler::compile_linux_profile;

const KERNEL_TIMEOUT: Duration = Duration::from_secs(8);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(50);
const CONTROLLER: &str = "http://127.0.0.1:19090/version";

pub(crate) struct Kernel {
    binary: File,
    binary_stamp: (u64, i64, i64),
    client: reqwest::blocking::Client,
}

pub(crate) struct Checked {
    config: File,
    secret: String,
    pub(crate) tun_enabled: bool,
    pub(crate) warnings: Vec<String>,
}

impl Kernel {
    pub(crate) fn new(binary: File) -> Result<Self> {
        // Keep FD_CLOEXEC set in the daemon so unrelated child processes (such as iproute2)
        // never inherit the verified sing-box descriptor; spawn() clears it only for sing-box.
        let flags = unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_GETFD) };
        ensure!(
            flags >= 0,
            "Could not inspect the verified kernel descriptor"
        );
        if flags & libc::FD_CLOEXEC == 0 {
            ensure!(
                unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) }
                    == 0,
                "Could not set FD_CLOEXEC on the verified kernel descriptor"
            );
        }
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PROBE_TIMEOUT)
            .build()
            .context("Could not initialize the loopback readiness client")?;
        let binary_stamp = binary_stamp(&binary)?;
        Ok(Self {
            binary,
            binary_stamp,
            client,
        })
    }

    pub(crate) fn check(&self, directory: &Path, snapshot: &Snapshot) -> Result<Checked> {
        let mut bytes = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .context("Could not generate the kernel controller secret")?;
        let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

        // The strict Linux compiler only returns redacted line diagnostics.
        let plan = compile_linux_profile(&snapshot.profile, snapshot.tun_enabled, &secret)
            .map_err(|error| {
                anyhow::anyhow!(
                    "{}",
                    error
                        .to_string()
                        .lines()
                        .take(20)
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            })?;
        // The compiled configuration and controller secret never get a directory entry.
        let mut config = tempfile::tempfile_in(directory)
            .context("Could not open a private kernel configuration")?;
        serde_json::to_writer(&config, &plan.config_json)
            .map_err(|_| anyhow::anyhow!("Could not write the kernel configuration"))?;
        config.seek(SeekFrom::Start(0))?;
        let mut child = self.spawn(directory, "check", &config, false)?;
        let deadline = Instant::now() + KERNEL_TIMEOUT;
        loop {
            match child.try_wait()? {
                Some(status) if status.success() => break,
                Some(_) => bail!("sing-box check rejected the compiled configuration"),
                None if shutdown_requested() => bail!("The service is stopping"),
                None if Instant::now() >= deadline => bail!("sing-box check timed out"),
                None => thread::sleep(POLL_INTERVAL),
            }
        }
        Ok(Checked {
            config,
            secret,
            tun_enabled: snapshot.tun_enabled,
            warnings: plan.warnings.into_iter().take(20).collect(),
        })
    }

    pub(crate) fn spawn_run(
        &self,
        directory: &Path,
        checked: &mut Checked,
    ) -> Result<KernelProcess> {
        checked.config.seek(SeekFrom::Start(0))?;
        self.spawn(directory, "run", &checked.config, checked.tun_enabled)
    }

    pub(crate) fn wait_ready(&self, child: &mut KernelProcess, checked: &Checked) -> Result<()> {
        let deadline = Instant::now() + KERNEL_TIMEOUT;
        let version = format!("sing-box {VERSION}");
        loop {
            ensure!(!shutdown_requested(), "The service is stopping");
            child.ensure_running()?;
            if self.controller_ready(&checked.secret, &version)
                && proxy_listener_ready(6152)
                && proxy_listener_ready(6153)
            {
                return child.ensure_running();
            }
            ensure!(
                Instant::now() < deadline,
                "sing-box listeners did not become ready"
            );
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn controller_ready(&self, secret: &str, version: &str) -> bool {
        #[derive(Deserialize)]
        struct Version {
            version: String,
        }

        let Ok(response) = self.client.get(CONTROLLER).bearer_auth(secret).send() else {
            return false;
        };
        response.status() == reqwest::StatusCode::OK
            && state::read_bounded(response, 4096)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Version>(&bytes).ok())
                .is_some_and(|reply| reply.version == version)
    }

    fn spawn(
        &self,
        directory: &Path,
        verb: &'static str,
        config: &File,
        tun: bool,
    ) -> Result<KernelProcess> {
        ensure!(
            binary_stamp(&self.binary)? == self.binary_stamp,
            "The verified sing-box binary changed; restart the service to verify it again"
        );
        let binary_fd = self.binary.as_raw_fd();
        let executable = format!("/proc/self/fd/{binary_fd}");
        let parent = unsafe { libc::getpid() };
        let mut command = Command::new(executable);
        command
            .args([verb, "-c", "/proc/self/fd/0"])
            .current_dir(directory)
            .env_clear()
            .stdin(Stdio::from(config.try_clone()?))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                let flags = libc::fcntl(binary_fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(binary_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if !tun
                    && libc::prctl(
                        libc::PR_CAP_AMBIENT,
                        libc::PR_CAP_AMBIENT_CLEAR_ALL,
                        0,
                        0,
                        0,
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(KernelProcess(command.spawn().with_context(|| {
            format!("Could not launch sing-box {verb}")
        })?))
    }
}

fn binary_stamp(binary: &File) -> io::Result<(u64, i64, i64)> {
    let meta = binary.metadata()?;
    Ok((meta.size(), meta.ctime(), meta.ctime_nsec()))
}

fn proxy_listener_ready(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        PROBE_TIMEOUT,
    )
    .is_ok()
}

pub(crate) struct KernelProcess(Child);

impl KernelProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.0.id()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }

    pub(crate) fn ensure_running(&mut self) -> Result<()> {
        ensure!(self.try_wait()?.is_none(), "The sing-box process exited");
        Ok(())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        if unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error).context("Could not terminate sing-box");
            }
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < deadline {
            if self.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(POLL_INTERVAL);
        }
        self.0.kill()?;
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for KernelProcess {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_new_preserves_fd_cloexec_on_binary_descriptor() {
        let file = tempfile::tempfile().unwrap();
        let kernel = Kernel::new(file).unwrap();
        let flags = unsafe { libc::fcntl(kernel.binary.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
}

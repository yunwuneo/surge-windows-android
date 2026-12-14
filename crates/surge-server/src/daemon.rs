use crate::{
    kernel::{verified_kernel, VERSION},
    process::{Checked, Kernel, KernelProcess, POLL_INTERVAL},
    protocol::{self, Reply, Request, Status},
    state::{Directory, History, Snapshot, Stored},
    Paths,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};
use surge_engine::{default_platform_hooks, PlatformNetworkHooks};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

pub(crate) fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

extern "C" fn shutdown(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn install_signals() -> Result<()> {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = shutdown as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGTERM, libc::SIGINT] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error())
                    .context("Could not install signal handlers");
            }
        }
    }
    Ok(())
}

pub(crate) fn run(paths: &Paths) -> Result<()> {
    install_signals()?;
    let dir = Directory::open(&paths.state, true, true, false)?
        .context("The service state directory is missing")?;
    let _state_lock = dir.lock("service.lock")?;
    let platform = default_platform_hooks();
    platform
        .cleanup_local_tun(&paths.state)
        .context("Could not reconcile local TUN state")?;
    let kernel = Kernel::new(verified_kernel(&paths.kernel)?)?;
    let runtime = Directory::open(&paths.runtime, true, true, false)?
        .context("The service runtime directory is missing")?;
    let _runtime_lock = runtime.lock("control.lock")?;
    let socket = Control::bind(paths.runtime.join("control.sock"))?;
    let history = dir.load();
    let mut service = Service {
        state_path: &paths.state,
        dir,
        platform,
        kernel,
        history,
        running: None,
        cleanup_needed: false,
        fatal: false,
        last_error: None,
    };
    let result = service
        .resume()
        .and_then(|()| service.serve(&socket.listener));
    service.stop().and(result)
}

pub(crate) fn recover(paths: &Paths, disable_tun: bool) -> Result<()> {
    let Some(dir) = Directory::open(&paths.state, false, true, true)? else {
        return Ok(());
    };
    let _lock = dir.lock("service.lock")?;
    let saved = if disable_tun {
        let mut history = dir.load();
        history.disable_tun(&dir)
    } else {
        Ok(())
    };
    let cleaned = default_platform_hooks()
        .cleanup_local_tun(&paths.state)
        .context("Could not clean up local TUN state");
    saved.and(cleaned)?;
    if disable_tun {
        println!("ok");
    }
    Ok(())
}

struct Control {
    listener: UnixListener,
    path: PathBuf,
}

impl Control {
    fn bind(path: PathBuf) -> Result<Self> {
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(
                    meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() },
                    "The control socket path is occupied"
                );
                fs::remove_file(&path).context("Could not remove the stale control socket")?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("Could not inspect the control socket path"),
        }
        let listener = UnixListener::bind(&path).context("Could not bind the control socket")?;
        let control = Self { listener, path };
        fs::set_permissions(&control.path, fs::Permissions::from_mode(0o600))?;
        control.listener.set_nonblocking(true)?;
        Ok(control)
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct Service<'a> {
    state_path: &'a Path,
    dir: Directory,
    platform: Arc<dyn PlatformNetworkHooks>,
    kernel: Kernel,
    history: History,
    running: Option<KernelProcess>,
    cleanup_needed: bool,
    fatal: bool,
    last_error: Option<String>,
}

impl Service<'_> {
    fn resume(&mut self) -> Result<()> {
        let Some(active) = self.history.active.clone() else {
            if self.history.damaged {
                self.last_error = Some("No intact saved snapshot could be loaded".into());
            }
            return Ok(());
        };
        if let Err(error) = self.start_snapshot(&active.snapshot) {
            self.stop()?;
            if shutdown_requested() {
                return Ok(());
            }
            self.last_error = Some(format!("The saved snapshot could not start: {error}"));
            let Some(backup) = self.history.backup().cloned() else {
                return Ok(());
            };
            if self.start_snapshot(&backup.snapshot).is_err() {
                self.stop()?;
                self.last_error = Some("Neither saved snapshot could start".into());
                return Ok(());
            }
            self.history = History {
                active: Some(backup),
                previous: None,
                damaged: true,
            };
            self.last_error = Some("Started from the previous usable snapshot".into());
        }
        if self.history.damaged {
            let active = self
                .history
                .active
                .as_ref()
                .context("Missing recovered snapshot")?;
            let repair = self
                .history
                .next(active.snapshot.profile.clone(), active.snapshot.tun_enabled)?;
            if self.dir.save(&repair).is_ok() {
                self.history.commit(repair);
                self.last_error
                    .get_or_insert_with(|| "Recovered from a damaged snapshot".into());
            } else {
                self.last_error =
                    Some("The service started but could not repair the saved snapshots".into());
            }
        }
        self.ensure_snapshot_backup();
        Ok(())
    }

    fn ensure_snapshot_backup(&mut self) {
        if self.history.ensure_backup(&self.dir).is_err() {
            self.last_error = Some("Could not create an independent snapshot backup".into());
        }
    }

    fn start_snapshot(&mut self, snapshot: &Snapshot) -> Result<()> {
        let mut checked = self.kernel.check(self.state_path, snapshot)?;
        self.launch(&mut checked)
    }

    fn launch(&mut self, checked: &mut Checked) -> Result<()> {
        ensure!(!shutdown_requested(), "The service is stopping");
        if checked.tun_enabled {
            self.cleanup_needed = true;
            self.platform
                .preflight_local_tun(self.state_path)
                .context("Local TUN preflight failed")?;
        }
        let child = self.kernel.spawn_run(self.state_path, checked)?;
        let child = self.running.insert(child);
        self.kernel.wait_ready(child, checked)?;
        if checked.tun_enabled {
            self.platform
                .activate_local_tun(self.state_path)
                .context("Could not activate local TUN routes")?;
        }
        child.ensure_running()
    }

    fn stop(&mut self) -> Result<()> {
        let stopped = self.running.take().map_or(Ok(()), |mut child| child.stop());
        if self.cleanup_needed {
            self.platform
                .cleanup_local_tun(self.state_path)
                .context("Could not clean up local TUN state")?;
            self.cleanup_needed = false;
        }
        stopped
    }

    fn serve(&mut self, listener: &UnixListener) -> Result<()> {
        while !shutdown_requested() {
            self.check_child()?;
            match listener.accept() {
                Ok((stream, _)) if protocol::authorize(&stream).is_ok() => {
                    self.handle_connection(&stream)?;
                }
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(POLL_INTERVAL)
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error).context("Could not accept control connection"),
            }
        }
        Ok(())
    }

    fn check_child(&mut self) -> Result<()> {
        if let Some(child) = &mut self.running {
            if let Some(status) = child.try_wait()? {
                bail!("The sing-box process exited ({status})");
            }
        }
        Ok(())
    }

    fn handle_connection(&mut self, stream: &UnixStream) -> Result<()> {
        let request = protocol::receive(stream);
        if shutdown_requested() {
            return Ok(());
        }
        self.check_child()?;
        let result = request.and_then(|request| self.handle_request(request));
        let reply = result.unwrap_or_else(|error| Reply::Error {
            message: format!("{error:#}"),
        });
        // A disconnect does not change whether an operation was committed.
        let _ = protocol::respond(stream, &reply);
        ensure!(
            !self.fatal,
            "Could not safely restore the proxy; restarting the service may help"
        );
        Ok(())
    }

    fn handle_request(&mut self, request: Request) -> Result<Reply> {
        let active = self.history.active.as_ref().map(|stored| &stored.snapshot);
        let tun_enabled = active.is_some_and(|snapshot| snapshot.tun_enabled);
        let candidate = match request {
            Request::Status => {
                return Ok(Reply::Status {
                    status: Status {
                        running: self.running.is_some(),
                        configured: active.is_some(),
                        tun_enabled: self.running.is_some() && tun_enabled,
                        tun_configured: tun_enabled,
                        can_rollback: self.history.backup().is_some(),
                        kernel_version: VERSION.to_owned(),
                        kernel_pid: self.running.as_ref().map(KernelProcess::pid),
                        last_error: self.last_error.clone(),
                    },
                })
            }
            Request::Validate { profile } => {
                let candidate = self.history.next(profile, tun_enabled)?;
                let checked = self.kernel.check(self.state_path, &candidate.snapshot)?;
                return Ok(Reply::Ok {
                    warnings: checked.warnings,
                });
            }
            Request::Import { profile } => self.history.next(profile, tun_enabled)?,
            Request::Rollback => {
                let backup = self
                    .history
                    .backup()
                    .context("There is no previous snapshot")?;
                self.history
                    .next(backup.snapshot.profile.clone(), backup.snapshot.tun_enabled)?
            }
            Request::Tun { enabled } => {
                let snapshot = active.context("Import a profile before changing TUN mode")?;
                if snapshot.tun_enabled == enabled && self.running.is_some() {
                    return Ok(Reply::Ok {
                        warnings: Vec::new(),
                    });
                }
                self.history.next(snapshot.profile.clone(), enabled)?
            }
        };
        self.apply(candidate)
    }

    fn apply(&mut self, candidate: Stored) -> Result<Reply> {
        let mut checked = self.kernel.check(self.state_path, &candidate.snapshot)?;
        let previous = self
            .history
            .active
            .clone()
            .filter(|_| self.running.is_some());
        if let Err(error) = self.stop() {
            self.fatal = true;
            return Err(error);
        }
        let result = self.launch(&mut checked).and_then(|()| {
            ensure!(!shutdown_requested(), "The service is stopping");
            self.dir
                .save(&candidate)
                .context("Could not commit the new snapshot")
        });
        if let Err(error) = result {
            let restored = self.stop().and_then(|()| {
                if let Some(previous) = previous.filter(|_| !shutdown_requested()) {
                    self.start_snapshot(&previous.snapshot)
                        .context("Could not restart the previous snapshot")?;
                }
                Ok(())
            });
            if let Err(restore_error) = restored {
                self.fatal = true;
                return Err(error.context(format!("{restore_error:#}")));
            }
            return Err(error);
        }
        self.history.commit(candidate);
        self.last_error = None;
        self.ensure_snapshot_backup();
        Ok(Reply::Ok {
            warnings: checked.warnings,
        })
    }
}

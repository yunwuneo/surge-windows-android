#![cfg(target_os = "linux")]

use crate::ipc::{
    ExplicitProxyConfig, FallbackRecord, GatewayConfig, GatewayPhase, LinuxDataPlaneSpec,
    TrialState,
};
use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const STATE_FORMAT_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const CONFIRMED_CONFIG_FILE: &str = "confirmed_config.json";
pub const PENDING_TRIAL_FILE: &str = "pending_trial.json";
pub const LAST_DATAPLANE_FILE: &str = "last_dataplane.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmedNetworkState {
    pub version: u32,
    pub gateway: GatewayConfig,
    pub explicit_proxy: ExplicitProxyConfig,
    pub local_tun_enabled: bool,
    pub ipv6_confirmed_ipv4_only: bool,
    pub network_revision: u64,
    pub epoch: u32,
    #[serde(default)]
    pub fallback_history: Vec<FallbackRecord>,
}

impl Default for ConfirmedNetworkState {
    fn default() -> Self {
        Self {
            version: STATE_FORMAT_VERSION,
            gateway: GatewayConfig::default(),
            explicit_proxy: ExplicitProxyConfig::default(),
            local_tun_enabled: false,
            ipv6_confirmed_ipv4_only: false,
            network_revision: 1,
            epoch: 1,
            fallback_history: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedTrial {
    pub version: u32,
    pub trial: TrialState,
    pub previous_gateway: GatewayConfig,
    pub previous_explicit_proxy: ExplicitProxyConfig,
    pub previous_local_tun_enabled: bool,
    pub previous_phase: GatewayPhase,
    pub previous_was_stopped: bool,
}

impl PersistedTrial {
    pub fn new(
        trial: TrialState,
        previous_gateway: GatewayConfig,
        previous_explicit_proxy: ExplicitProxyConfig,
        previous_local_tun_enabled: bool,
        previous_phase: GatewayPhase,
        previous_was_stopped: bool,
    ) -> Self {
        Self {
            version: STATE_FORMAT_VERSION,
            trial,
            previous_gateway,
            previous_explicit_proxy,
            previous_local_tun_enabled,
            previous_phase,
            previous_was_stopped,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedDataPlane {
    pub version: u32,
    pub spec: LinuxDataPlaneSpec,
    pub stopped_by_admin: bool,
}

impl PersistedDataPlane {
    pub fn new(spec: LinuxDataPlaneSpec, stopped_by_admin: bool) -> Self {
        Self {
            version: STATE_FORMAT_VERSION,
            spec,
            stopped_by_admin,
        }
    }
}

pub struct StateStore {
    dir_file: File,
    owner: u32,
    group: u32,
}

impl StateStore {
    pub fn open(path: &Path, create: bool, allow_root: bool) -> Result<Option<Self>> {
        if create {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)
                .with_context(|| format!("create netd state directory {}", path.display()))?;
        }
        let dir_file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(err) if !create && err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("open netd state directory {}", path.display()))
            }
        };
        let meta = dir_file.metadata()?;
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == euid || (allow_root && euid == 0),
            "unexpected netd state directory owner (uid={}, euid={euid})",
            meta.uid()
        );
        ensure!(
            meta.mode() & 0o077 == 0,
            "netd state directory {} must have private 0700 permissions",
            path.display()
        );
        Ok(Some(Self {
            dir_file,
            owner: meta.uid(),
            group: meta.gid(),
        }))
    }

    fn fd_dir(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.dir_file.as_raw_fd()))
    }

    fn preserve_owner(&self, file: &File) -> Result<()> {
        if unsafe { libc::geteuid() } != self.owner {
            let rc = unsafe { libc::fchown(file.as_raw_fd(), self.owner, self.group) };
            if rc != 0 {
                return Err(io::Error::last_os_error())
                    .context("preserve netd state file owner/group");
            }
        }
        Ok(())
    }

    pub fn lock(&self, name: &str) -> Result<File> {
        let path = self.fd_dir().join(name);
        let mut opts = OpenOptions::new();
        opts.read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let lock = match opts.clone().create_new(true).open(&path) {
            Ok(file) => {
                self.preserve_owner(&file)?;
                file
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => opts.open(&path)?,
            Err(err) => return Err(err.into()),
        };
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == self.owner && (meta.mode() & 0o077) == 0,
            "unsafe netd lock file owner or permissions"
        );
        let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                anyhow::bail!("surge-netd is already running on this state directory");
            }
            return Err(err).context("lock netd state directory");
        }
        Ok(lock)
    }

    fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.fd_dir().join(name);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(|| format!("open {name}")),
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == self.owner && (meta.mode() & 0o077) == 0,
            "unsafe netd state file {name} owner/permissions"
        );
        ensure!(
            meta.len() <= MAX_STATE_FILE_BYTES as u64,
            "netd state file {name} exceeds size limit"
        );
        let mut bytes = Vec::new();
        file.take((MAX_STATE_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_STATE_FILE_BYTES,
            "netd state file {name} exceeds size limit"
        );
        let parsed = serde_json::from_slice(&bytes).with_context(|| format!("parse {name}"))?;
        Ok(Some(parsed))
    }

    fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let fd_dir = self.fd_dir();
        let mut temp = tempfile::Builder::new()
            .prefix(&format!(".{name}-"))
            .tempfile_in(&fd_dir)
            .with_context(|| format!("create temporary file for {name}"))?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        self.preserve_owner(temp.as_file())?;
        let payload = serde_json::to_vec_pretty(value)?;
        temp.as_file_mut().write_all(&payload)?;
        temp.as_file_mut().write_all(b"\n")?;
        temp.as_file_mut().flush()?;
        temp.as_file().sync_all()?;
        temp.persist(fd_dir.join(name))
            .map_err(|err| err.error)
            .with_context(|| format!("commit {name}"))?;
        let _ = self.dir_file.sync_all();
        Ok(())
    }

    fn remove_file(&self, name: &str) -> Result<()> {
        let path = self.fd_dir().join(name);
        match fs::remove_file(&path) {
            Ok(()) => {
                let _ = self.dir_file.sync_all();
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("remove {name}")),
        }
    }

    pub fn load_confirmed(&self) -> Result<Option<ConfirmedNetworkState>> {
        let loaded: Option<ConfirmedNetworkState> = self.read_json(CONFIRMED_CONFIG_FILE)?;
        if let Some(ref cfg) = loaded {
            ensure!(
                cfg.version == STATE_FORMAT_VERSION,
                "unsupported confirmed_config.json version {}",
                cfg.version
            );
        }
        Ok(loaded)
    }

    pub fn save_confirmed(&self, state: &ConfirmedNetworkState) -> Result<()> {
        self.write_json(CONFIRMED_CONFIG_FILE, state)
    }

    pub fn load_pending_trial(&self) -> Result<Option<PersistedTrial>> {
        let loaded: Option<PersistedTrial> = self.read_json(PENDING_TRIAL_FILE)?;
        if let Some(ref t) = loaded {
            ensure!(
                t.version == STATE_FORMAT_VERSION,
                "unsupported pending_trial.json version {}",
                t.version
            );
        }
        Ok(loaded)
    }

    pub fn save_pending_trial(&self, trial: &PersistedTrial) -> Result<()> {
        self.write_json(PENDING_TRIAL_FILE, trial)
    }

    pub fn clear_pending_trial(&self) -> Result<()> {
        self.remove_file(PENDING_TRIAL_FILE)
    }

    pub fn load_last_dataplane(&self) -> Result<Option<PersistedDataPlane>> {
        let loaded: Option<PersistedDataPlane> = self.read_json(LAST_DATAPLANE_FILE)?;
        if let Some(ref dp) = loaded {
            ensure!(
                dp.version == STATE_FORMAT_VERSION,
                "unsupported last_dataplane.json version {}",
                dp.version
            );
        }
        Ok(loaded)
    }

    pub fn save_last_dataplane(&self, dp: &PersistedDataPlane) -> Result<()> {
        self.write_json(LAST_DATAPLANE_FILE, dp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_and_pending_trial_roundtrip_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let store = StateStore::open(&state_dir, true, false).unwrap().unwrap();

        let mut confirmed = ConfirmedNetworkState::default();
        confirmed.gateway.enabled = true;
        confirmed.gateway.lan_interface = "lan0".into();
        confirmed.network_revision = 4;
        store.save_confirmed(&confirmed).unwrap();

        let reloaded = store.load_confirmed().unwrap().unwrap();
        assert_eq!(reloaded.network_revision, 4);
        assert!(reloaded.gateway.enabled);

        let trial = PersistedTrial::new(
            TrialState {
                trial_id: "trial-1".into(),
                started_at: "2026-01-01T00:00:00Z".into(),
                expires_at: "2026-01-01T00:01:00Z".into(),
                deadline_epoch_ms: 1_700_000_000_000,
                remaining_secs: 60,
                total_secs: 60,
                summary: "test".into(),
            },
            confirmed.gateway.clone(),
            confirmed.explicit_proxy.clone(),
            false,
            GatewayPhase::ProxyActive,
            false,
        );
        store.save_pending_trial(&trial).unwrap();
        assert_eq!(
            store.load_pending_trial().unwrap().unwrap().trial.trial_id,
            "trial-1"
        );
        store.clear_pending_trial().unwrap();
        assert!(store.load_pending_trial().unwrap().is_none());
    }
}

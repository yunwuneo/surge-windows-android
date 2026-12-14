#![cfg(target_os = "linux")]

use crate::ipc::{GatewayHostConfig, SysctlStatusReport};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const HOST_CONFIG_VERSION: u32 = 1;
const ORIGIN_VERSION: u32 = 1;
const ORIGIN_FILE_NAME: &str = "sysctl-origin.json";
const TUN_IFACE: &str = "surgetun0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SysctlOriginRecord {
    pub version: u32,
    pub values: BTreeMap<String, i32>,
}

/// Strict validation of a Linux network interface name used in `/proc/sys/net/ipv4/conf/<iface>/...`
/// and `ip` / `nft` commands. Rejects path traversal, quotes, whitespace, and pseudo-names.
pub fn validate_lan_interface_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    ensure!(
        !trimmed.is_empty() && trimmed == name,
        "LAN interface name must not be empty or have surrounding whitespace"
    );
    ensure!(
        trimmed.len() <= 15,
        "LAN interface name '{name}' exceeds Linux IFNAMSIZ limit (15)"
    );
    ensure!(
        !matches!(trimmed, "." | ".." | "all" | "default" | "lo" | TUN_IFACE),
        "LAN interface name '{name}' is reserved and cannot be used as gateway LAN interface"
    );
    ensure!(
        trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "LAN interface name '{name}' contains invalid characters"
    );
    ensure!(
        !trimmed.starts_with('.') && !trimmed.contains(".."),
        "LAN interface name '{name}' must not start with '.' or contain '..'"
    );
    Ok(())
}

/// Verify every ancestor component from `/` down to `dir` is a real directory
/// (no symlinks, no `.` / `..`), owned by root (`uid == 0`), and not group/world writable (`mode & 0o022 == 0`).
pub fn verify_root_owned_ancestors(dir: &Path) -> Result<()> {
    ensure!(
        dir.is_absolute(),
        "privileged config directory {} must be absolute",
        dir.display()
    );
    let mut current = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Normal(part) => current.push(part),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                bail!(
                    "privileged config directory {} contains forbidden path component",
                    dir.display()
                );
            }
        }
        let meta = fs::symlink_metadata(&current).with_context(|| {
            format!(
                "inspect privileged ancestor directory {}",
                current.display()
            )
        })?;
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "ancestor {} must be a real directory (symlinks forbidden)",
            current.display()
        );
        ensure!(
            meta.uid() == 0 && (meta.mode() & 0o022) == 0,
            "ancestor {} must be owned by root and not group/world writable (uid={}, mode={:04o})",
            current.display(),
            meta.uid(),
            meta.mode() & 0o7777
        );
    }
    Ok(())
}

/// Derive the root-owned `sysctl-origin.json` path strictly alongside `gateway-host.json`.
/// In production builds, environment overrides are ignored so root `netd-sysctl` cannot be redirected.
pub fn sysctl_origin_path(host_config_path: &Path) -> Result<PathBuf> {
    #[cfg(test)]
    if let Some(raw) = std::env::var_os("SURGE_SYSCTL_ORIGIN_PATH") {
        let p = PathBuf::from(raw);
        ensure!(
            p.is_absolute(),
            "SURGE_SYSCTL_ORIGIN_PATH must be an absolute path"
        );
        return Ok(p);
    }
    let parent = host_config_path
        .parent()
        .context("gateway-host.json must have a parent directory")?;
    Ok(parent.join(ORIGIN_FILE_NAME))
}

/// Read `/etc/surge-server/gateway-host.json` (or isolated test override).
/// When `require_root_owned` is true (always true for privileged `netd-sysctl`), verifies
/// the file and EVERY ancestor directory up to `/` are owned by root, non-symlink,
/// and not writable by group/other.
pub fn load_gateway_host_config(
    path: &Path,
    require_root_owned: bool,
) -> Result<Option<GatewayHostConfig>> {
    ensure!(
        path.is_absolute(),
        "gateway host config path must be absolute"
    );
    if require_root_owned {
        let parent = path
            .parent()
            .context("gateway host config must have a parent directory")?;
        verify_root_owned_ancestors(parent)?;
    }

    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("open gateway host config {}", path.display()))
        }
    };

    let meta = file
        .metadata()
        .with_context(|| format!("inspect gateway host config {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "gateway host config {} must be a regular file",
        path.display()
    );
    if require_root_owned {
        ensure!(
            meta.uid() == 0 && (meta.mode() & 0o022) == 0,
            "gateway host config {} must be owned by root (0644/0600) and not group/world writable",
            path.display()
        );
    }
    ensure!(
        meta.len() <= MAX_CONFIG_BYTES as u64,
        "gateway host config exceeds {MAX_CONFIG_BYTES} bytes"
    );

    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("read gateway host config")?;
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "gateway host config exceeds {MAX_CONFIG_BYTES} bytes"
    );

    let cfg: GatewayHostConfig =
        serde_json::from_slice(&bytes).context("parse gateway-host.json")?;
    validate_gateway_host_config(&cfg)?;
    Ok(Some(cfg))
}

pub fn validate_gateway_host_config(cfg: &GatewayHostConfig) -> Result<()> {
    ensure!(
        cfg.version == HOST_CONFIG_VERSION,
        "unsupported gateway-host.json version {}",
        cfg.version
    );
    ensure!(
        !cfg.allowed_lan_interfaces.is_empty() && cfg.allowed_lan_interfaces.len() <= 16,
        "gateway-host.json must specify 1..=16 allowed LAN interfaces"
    );
    for iface in &cfg.allowed_lan_interfaces {
        validate_lan_interface_name(iface)?;
    }
    if let Some(primary) = &cfg.primary_lan_interface {
        validate_lan_interface_name(primary)?;
        ensure!(
            cfg.allowed_lan_interfaces.iter().any(|i| i == primary),
            "primary_lan_interface '{primary}' must be present in allowed_lan_interfaces"
        );
    }
    Ok(())
}

/// Atomically write `/etc/surge-server/gateway-host.json` as `0644 root:root`.
pub fn save_gateway_host_config(path: &Path, cfg: &GatewayHostConfig) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "writing gateway-host.json requires root privileges"
    );
    ensure!(
        path.is_absolute(),
        "gateway host config path must be absolute"
    );
    validate_gateway_host_config(cfg)?;

    let parent = path
        .parent()
        .context("gateway host config must have a parent directory")?;
    // Verify existing ancestors up to `/` BEFORE creating any missing leaf directory.
    let mut existing_ancestor = parent;
    while !existing_ancestor.exists() {
        existing_ancestor = existing_ancestor
            .parent()
            .context("gateway host config has no existing root ancestor")?;
    }
    verify_root_owned_ancestors(existing_ancestor)?;
    if !parent.exists() {
        DirBuilder::new()
            .mode(0o755)
            .recursive(true)
            .create(parent)
            .with_context(|| format!("create {}", parent.display()))?;
    }
    verify_root_owned_ancestors(parent)?;
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(parent)
        .with_context(|| format!("open {}", parent.display()))?;
    let pmeta = dir_file.metadata()?;
    ensure!(
        pmeta.uid() == 0 && (pmeta.mode() & 0o022) == 0,
        "directory {} must be owned by root and not group/world writable",
        parent.display()
    );

    let fd_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_file.as_raw_fd()));
    let mut temp = tempfile::Builder::new()
        .prefix(".gateway-host-")
        .tempfile_in(&fd_dir)
        .context("create temporary gateway-host.json")?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    let payload = serde_json::to_vec_pretty(cfg)?;
    temp.as_file_mut().write_all(&payload)?;
    temp.as_file_mut().write_all(b"\n")?;
    temp.as_file_mut().flush()?;
    temp.as_file().sync_all()?;

    let file_name = path
        .file_name()
        .context("gateway-host.json path missing file name")?;
    temp.persist(fd_dir.join(file_name))
        .map_err(|err| err.error)
        .context("commit gateway-host.json")?;
    let _ = dir_file.sync_all();
    Ok(())
}

/// Strictly validate that a sysctl key belongs to one of the 4 whitelisted IPv4 gateway groups,
/// returning the exact `/proc/sys/...` filesystem path.
pub fn whitelisted_sysctl_path(key: &str) -> Result<PathBuf> {
    if key == "net.ipv4.ip_forward" {
        return Ok(PathBuf::from("/proc/sys/net/ipv4/ip_forward"));
    }
    let Some(rest) = key.strip_prefix("net.ipv4.conf.") else {
        bail!("sysctl key '{key}' is outside the 4-group gateway whitelist");
    };
    let Some((iface, param)) = rest.rsplit_once('.') else {
        bail!("malformed sysctl key '{key}'");
    };
    ensure!(
        matches!(param, "send_redirects" | "accept_redirects" | "rp_filter"),
        "sysctl parameter '{param}' in '{key}' is not whitelisted"
    );
    if iface == "all" {
        return Ok(PathBuf::from(format!(
            "/proc/sys/net/ipv4/conf/all/{param}"
        )));
    }
    if iface == TUN_IFACE && param == "rp_filter" {
        return Ok(PathBuf::from(format!(
            "/proc/sys/net/ipv4/conf/{TUN_IFACE}/rp_filter"
        )));
    }
    validate_lan_interface_name(iface)?;
    Ok(PathBuf::from(format!(
        "/proc/sys/net/ipv4/conf/{iface}/{param}"
    )))
}

pub fn read_sysctl_key(key: &str) -> Result<Option<i32>> {
    let path = whitelisted_sysctl_path(key)?;
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let val = raw
                .trim()
                .parse::<i32>()
                .with_context(|| format!("parse integer sysctl {key} ({raw:?})"))?;
            Ok(Some(val))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read sysctl {key}")),
    }
}

fn write_sysctl_key(key: &str, value: i32) -> Result<()> {
    ensure!(
        matches!(value, 0 | 1 | 2),
        "sysctl value {value} for '{key}' outside allowed set {{0, 1, 2}}"
    );
    let path = whitelisted_sysctl_path(key)?;
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("open sysctl {key} at {}", path.display()))?;
    file.write_all(format!("{value}\n").as_bytes())
        .with_context(|| format!("write {value} to sysctl {key}"))?;
    Ok(())
}

fn write_rp_filter_loose_or_disabled(key: &str) -> Result<i32> {
    if write_sysctl_key(key, 2).is_ok() {
        return Ok(2);
    }
    write_sysctl_key(key, 0)?;
    Ok(0)
}

fn load_origin_record(path: &Path) -> Result<Option<SysctlOriginRecord>> {
    let parent = path
        .parent()
        .context("sysctl-origin.json must have a parent directory")?;
    verify_root_owned_ancestors(parent)?;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("open sysctl origin {}", path.display()))
        }
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o077) == 0,
        "sysctl-origin.json {} must be a root-owned 0600 regular file",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_CONFIG_BYTES as u64,
        "sysctl-origin.json exceeds size limit"
    );
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    let record: SysctlOriginRecord =
        serde_json::from_slice(&bytes).context("parse sysctl-origin.json")?;
    ensure!(
        record.version == ORIGIN_VERSION,
        "unsupported sysctl-origin.json version {}",
        record.version
    );
    for (k, &v) in &record.values {
        whitelisted_sysctl_path(k)?;
        ensure!(
            matches!(v, 0 | 1 | 2),
            "invalid saved sysctl value {v} for {k}"
        );
    }
    Ok(Some(record))
}

fn save_origin_record(path: &Path, record: &SysctlOriginRecord) -> Result<()> {
    let parent = path
        .parent()
        .context("sysctl-origin.json must have a parent directory")?;
    verify_root_owned_ancestors(parent)?;
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(parent)
        .with_context(|| format!("open {}", parent.display()))?;
    let pmeta = dir_file.metadata()?;
    ensure!(
        pmeta.uid() == 0 && (pmeta.mode() & 0o022) == 0,
        "sysctl-origin directory {} must be owned by root and not group/world writable",
        parent.display()
    );
    let fd_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_file.as_raw_fd()));
    let mut temp = tempfile::Builder::new()
        .prefix(".sysctl-origin-")
        .tempfile_in(&fd_dir)
        .context("create temporary sysctl-origin.json")?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    let payload = serde_json::to_vec_pretty(record)?;
    temp.as_file_mut().write_all(&payload)?;
    temp.as_file_mut().write_all(b"\n")?;
    temp.as_file_mut().flush()?;
    temp.as_file().sync_all()?;

    let file_name = path
        .file_name()
        .context("sysctl-origin.json path missing file name")?;
    temp.persist(fd_dir.join(file_name))
        .map_err(|err| err.error)
        .context("commit sysctl-origin.json")?;
    let _ = dir_file.sync_all();
    Ok(())
}

/// Privileged `netd-sysctl apply`:
/// 1. Requires root and root-owned `gateway-host.json`.
/// 2. Requires `table ip surge_gateway` (`fail_closed`) to ALREADY be installed in nftables
///    before `net.ipv4.ip_forward = 1` is enabled.
/// 3. Records pre-gateway original values in root-owned `sysctl-origin.json` (preserving
///    previously recorded origins across restarts).
/// 4. Applies redirects=0, rp_filter=2 (fallback 0), and FINALLY ip_forward=1.
pub fn apply_gateway_sysctls(host_config_path: &Path) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "netd-sysctl apply requires root privileges"
    );
    let host_cfg = load_gateway_host_config(host_config_path, true)?.with_context(|| {
        format!(
            "gateway host config {} not found; run 'sudo surge-server gateway setup --iface <if>' first",
            host_config_path.display()
        )
    })?;

    ensure!(
        crate::netd::nftables::surge_gateway_table_exists()?,
        "refusing to enable net.ipv4.ip_forward=1 before 'table ip surge_gateway' fail_closed protection is installed; run 'surge-server netd-protect' first"
    );

    let origin_path = sysctl_origin_path(host_config_path)?;
    let mut origin = load_origin_record(&origin_path)?.unwrap_or(SysctlOriginRecord {
        version: ORIGIN_VERSION,
        values: BTreeMap::new(),
    });

    let mut keys_to_record: Vec<String> = vec![
        "net.ipv4.ip_forward".into(),
        "net.ipv4.conf.all.send_redirects".into(),
        "net.ipv4.conf.all.accept_redirects".into(),
        "net.ipv4.conf.all.rp_filter".into(),
    ];
    for iface in &host_cfg.allowed_lan_interfaces {
        keys_to_record.push(format!("net.ipv4.conf.{iface}.send_redirects"));
        keys_to_record.push(format!("net.ipv4.conf.{iface}.accept_redirects"));
        keys_to_record.push(format!("net.ipv4.conf.{iface}.rp_filter"));
    }
    let tun_rp_key = format!("net.ipv4.conf.{TUN_IFACE}.rp_filter");
    if read_sysctl_key(&tun_rp_key)?.is_some() {
        keys_to_record.push(tun_rp_key.clone());
    }

    for key in &keys_to_record {
        if !origin.values.contains_key(key) {
            if let Some(val) = read_sysctl_key(key)? {
                if matches!(val, 0 | 1 | 2) {
                    origin.values.insert(key.clone(), val);
                }
            }
        }
    }
    save_origin_record(&origin_path, &origin)?;

    // Apply redirects=0 and rp_filter=2 (loose) BEFORE enabling ip_forward=1.
    write_sysctl_key("net.ipv4.conf.all.send_redirects", 0)?;
    write_sysctl_key("net.ipv4.conf.all.accept_redirects", 0)?;
    write_rp_filter_loose_or_disabled("net.ipv4.conf.all.rp_filter")?;

    for iface in &host_cfg.allowed_lan_interfaces {
        let send_key = format!("net.ipv4.conf.{iface}.send_redirects");
        let accept_key = format!("net.ipv4.conf.{iface}.accept_redirects");
        let rp_key = format!("net.ipv4.conf.{iface}.rp_filter");
        if read_sysctl_key(&send_key)?.is_some() {
            write_sysctl_key(&send_key, 0)?;
            write_sysctl_key(&accept_key, 0)?;
            write_rp_filter_loose_or_disabled(&rp_key)?;
        }
    }
    if read_sysctl_key(&tun_rp_key)?.is_some() {
        write_rp_filter_loose_or_disabled(&tun_rp_key)?;
    }

    // Enable IPv4 forwarding LAST, strictly after fail_closed protection & redirects/rp_filter.
    write_sysctl_key("net.ipv4.ip_forward", 1)?;
    Ok(())
}

/// Privileged `netd-sysctl restore`:
/// Restores recorded original sysctl values (preserving `ip_forward=1` if originally `1`)
/// and removes `sysctl-origin.json`.
pub fn restore_gateway_sysctls(host_config_path: &Path) -> Result<bool> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "netd-sysctl restore requires root privileges"
    );
    let origin_path = sysctl_origin_path(host_config_path)?;
    let Some(origin) = load_origin_record(&origin_path)? else {
        return Ok(false);
    };

    // Disable ip_forward first if original was 0 (preserve 1 if originally 1).
    if let Some(&orig_fwd) = origin.values.get("net.ipv4.ip_forward") {
        let target = if orig_fwd == 1 { 1 } else { 0 };
        write_sysctl_key("net.ipv4.ip_forward", target)?;
    }

    for (key, &orig_val) in &origin.values {
        if key == "net.ipv4.ip_forward" {
            continue;
        }
        if read_sysctl_key(key)?.is_some() {
            let _ = write_sysctl_key(key, orig_val);
        }
    }

    match fs::remove_file(&origin_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("remove sysctl-origin.json {}", origin_path.display()))
        }
    }
    Ok(true)
}

/// Read-only sysctl status inspection (safe for non-root `surge-net`).
pub fn inspect_sysctl_status(lan_iface: Option<&str>) -> SysctlStatusReport {
    let ip_forward = read_sysctl_key("net.ipv4.ip_forward").ok().flatten();
    let all_send_redirects = read_sysctl_key("net.ipv4.conf.all.send_redirects")
        .ok()
        .flatten();
    let all_accept_redirects = read_sysctl_key("net.ipv4.conf.all.accept_redirects")
        .ok()
        .flatten();
    let all_rp_filter = read_sysctl_key("net.ipv4.conf.all.rp_filter")
        .ok()
        .flatten();

    let (lan_send_redirects, lan_accept_redirects, lan_rp_filter) =
        if let Some(iface) = lan_iface.filter(|i| validate_lan_interface_name(i).is_ok()) {
            (
                read_sysctl_key(&format!("net.ipv4.conf.{iface}.send_redirects"))
                    .ok()
                    .flatten(),
                read_sysctl_key(&format!("net.ipv4.conf.{iface}.accept_redirects"))
                    .ok()
                    .flatten(),
                read_sysctl_key(&format!("net.ipv4.conf.{iface}.rp_filter"))
                    .ok()
                    .flatten(),
            )
        } else {
            (None, None, None)
        };

    let tun_rp_filter = read_sysctl_key(&format!("net.ipv4.conf.{TUN_IFACE}.rp_filter"))
        .ok()
        .flatten();

    let effective_lan_rp_ok = match (all_rp_filter, lan_rp_filter) {
        (Some(all), Some(lan)) => all.max(lan) != 1 && matches!(all, 0 | 2) && matches!(lan, 0 | 2),
        (Some(all), None) if lan_iface.is_none() => matches!(all, 0 | 2),
        _ => false,
    };
    let effective_tun_rp_ok = match (all_rp_filter, tun_rp_filter) {
        (_, None) => true,
        (Some(all), Some(tun)) => all.max(tun) != 1,
        _ => false,
    };

    let redirects_ok = all_send_redirects == Some(0)
        && all_accept_redirects == Some(0)
        && (lan_iface.is_none()
            || (lan_send_redirects == Some(0) && lan_accept_redirects == Some(0)));

    let ready = ip_forward == Some(1) && redirects_ok && effective_lan_rp_ok && effective_tun_rp_ok;

    SysctlStatusReport {
        ip_forward,
        all_send_redirects,
        lan_send_redirects,
        all_accept_redirects,
        lan_accept_redirects,
        all_rp_filter,
        lan_rp_filter,
        tun_rp_filter,
        ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_lan_interface_names_and_rejects_traversal() {
        assert!(validate_lan_interface_name("eth0").is_ok());
        assert!(validate_lan_interface_name("enp3s0.10").is_ok());
        assert!(validate_lan_interface_name("lan0").is_ok());
        assert!(validate_lan_interface_name("br-lan").is_ok());

        for bad in [
            "",
            " eth0",
            "eth0 ",
            "../all",
            "a/b",
            "all",
            "default",
            "lo",
            "surgetun0",
            ".hidden",
            "a..b",
            "eth0;drop",
            "0123456789abcdef",
        ] {
            assert!(
                validate_lan_interface_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn whitelisted_sysctl_paths_reject_arbitrary_keys() {
        assert_eq!(
            whitelisted_sysctl_path("net.ipv4.ip_forward").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/ip_forward")
        );
        assert_eq!(
            whitelisted_sysctl_path("net.ipv4.conf.all.rp_filter").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/all/rp_filter")
        );
        assert_eq!(
            whitelisted_sysctl_path("net.ipv4.conf.lan0.send_redirects").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/lan0/send_redirects")
        );
        assert_eq!(
            whitelisted_sysctl_path("net.ipv4.conf.surgetun0.rp_filter").unwrap(),
            PathBuf::from("/proc/sys/net/ipv4/conf/surgetun0/rp_filter")
        );

        for bad in [
            "kernel.core_pattern",
            "net.ipv4.conf.all.route_localnet",
            "net.ipv4.conf.surgetun0.send_redirects",
            "net.ipv4.conf.../ip_forward",
            "net.ipv4.conf.lo.rp_filter",
            "net.ipv6.conf.all.forwarding",
        ] {
            assert!(
                whitelisted_sysctl_path(bad).is_err(),
                "expected key '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn verify_root_owned_ancestors_rejects_world_writable_and_relative_paths() {
        // `/tmp` is world-writable (01777) so any descendant under `/tmp` MUST fail strict ancestor checks.
        let tmp = tempfile::tempdir().unwrap();
        let err = verify_root_owned_ancestors(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("root") || err.contains("writable") || err.contains("symlink"),
            "unexpected ancestor error: {err}"
        );

        // Relative paths and `..` components are always rejected.
        assert!(verify_root_owned_ancestors(Path::new("etc/surge-server")).is_err());
        assert!(verify_root_owned_ancestors(Path::new("/etc/../tmp")).is_err());

        // `/` itself is root-owned 0755 non-symlink.
        assert!(verify_root_owned_ancestors(Path::new("/")).is_ok());
    }
}

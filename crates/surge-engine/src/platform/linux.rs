use super::{PlatformNetworkHooks, SystemProxyState, TunDescriptor, TunPreparation};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const IP_CANDIDATES: [&str; 4] = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];
const IFACE: &str = "surgetun0";
const CIDR: &str = "172.19.0.0/30";
const TUN_NETWORK: &str = "172.19.0.0";
const TUN_PREFIX_LEN: u8 = 30;
const TABLE_STR: &str = "20530";
const MARK_STR: &str = "0x5355";
const MARK_U32: u32 = 0x5355;
const STATE_FILE: &str = "linux-local-tun.json";
const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: usize = 8 * 1024;
const CAP_NET_ADMIN_BIT: u64 = 1 << 12;

const ROUTE_ADD_ARGS: &[&str] = &[
    "-4", "route", "add", "default", "dev", IFACE, "table", TABLE_STR,
];
const ROUTE_DEL_ARGS: &[&str] = &[
    "-4", "route", "del", "default", "dev", IFACE, "table", TABLE_STR,
];

const MANAGED_PRIORITIES: [u32; 4] = [32762, 32763, 32764, 32765];

const INSTALL_ORDER: [ManagedRule; 4] = [
    ManagedRule::MarkBypass,
    ManagedRule::SuppressMainDefault,
    ManagedRule::LocalTunSrcToTun,
    ManagedRule::LocalUnboundToTun,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ManagedRule {
    MarkBypass,
    SuppressMainDefault,
    LocalTunSrcToTun,
    LocalUnboundToTun,
}

impl ManagedRule {
    const fn priority(self) -> u32 {
        match self {
            Self::MarkBypass => 32762,
            Self::SuppressMainDefault => 32763,
            Self::LocalTunSrcToTun => 32764,
            Self::LocalUnboundToTun => 32765,
        }
    }

    const fn add_args(self) -> &'static [&'static str] {
        match self {
            Self::MarkBypass => &[
                "-4", "rule", "add", "priority", "32762", "fwmark", MARK_STR, "lookup", "main",
            ],
            Self::SuppressMainDefault => &[
                "-4",
                "rule",
                "add",
                "priority",
                "32763",
                "iif",
                "lo",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ],
            Self::LocalTunSrcToTun => &[
                "-4", "rule", "add", "priority", "32764", "iif", "lo", "from", CIDR, "lookup",
                TABLE_STR,
            ],
            Self::LocalUnboundToTun => &[
                "-4",
                "rule",
                "add",
                "priority",
                "32765",
                "iif",
                "lo",
                "from",
                "0.0.0.0/32",
                "lookup",
                TABLE_STR,
            ],
        }
    }

    const fn del_args(self) -> &'static [&'static str] {
        match self {
            Self::MarkBypass => &[
                "-4", "rule", "del", "priority", "32762", "fwmark", MARK_STR, "lookup", "main",
            ],
            Self::SuppressMainDefault => &[
                "-4",
                "rule",
                "del",
                "priority",
                "32763",
                "iif",
                "lo",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ],
            Self::LocalTunSrcToTun => &[
                "-4", "rule", "del", "priority", "32764", "iif", "lo", "from", CIDR, "lookup",
                TABLE_STR,
            ],
            Self::LocalUnboundToTun => &[
                "-4",
                "rule",
                "del",
                "priority",
                "32765",
                "iif",
                "lo",
                "from",
                "0.0.0.0/32",
                "lookup",
                TABLE_STR,
            ],
        }
    }

    fn matches_entry(self, entry: &RuleEntry) -> bool {
        if entry.priority != self.priority() {
            return false;
        }
        match self {
            Self::MarkBypass => {
                entry.iif.is_none()
                    && entry.fwmask_is_exact()
                    && entry.fwmark_equals(MARK_U32)
                    && entry.table_equals("main")
            }
            Self::SuppressMainDefault => {
                entry.iif.as_deref() == Some("lo")
                    && entry.table_equals("main")
                    && entry.suppress_prefixlen.or(entry.suppress_prefixlength) == Some(0)
            }
            Self::LocalTunSrcToTun => {
                entry.iif.as_deref() == Some("lo")
                    && entry.table_equals(TABLE_STR)
                    && entry.src_equals(TUN_NETWORK, TUN_PREFIX_LEN)
            }
            Self::LocalUnboundToTun => {
                entry.iif.as_deref() == Some("lo")
                    && entry.table_equals(TABLE_STR)
                    && entry.src_equals("0.0.0.0", 32)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    version: u32,
    route_installed: bool,
    rules: Vec<ManagedRule>,
}

impl OwnedState {
    fn empty() -> Self {
        Self {
            version: STATE_VERSION,
            route_installed: false,
            rules: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        !self.route_installed && self.rules.is_empty()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == STATE_VERSION,
            "unsupported local TUN ownership record version {}",
            self.version
        );
        ensure!(
            self.rules.len() <= INSTALL_ORDER.len(),
            "local TUN ownership record contains too many rules"
        );
        for (index, rule) in self.rules.iter().enumerate() {
            ensure!(
                !self.rules[..index].contains(rule),
                "local TUN ownership record contains duplicate rule {rule:?}"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct LinkEntry {
    ifname: String,
}

#[derive(Debug, Deserialize)]
struct RouteEntry {
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    dev: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleEntry {
    priority: u32,
    #[serde(default)]
    src: Option<String>,
    #[serde(default)]
    srclen: Option<u8>,
    #[serde(default)]
    iif: Option<String>,
    #[serde(default)]
    fwmark: Option<Value>,
    #[serde(default)]
    fwmask: Option<Value>,
    #[serde(default)]
    table: Option<Value>,
    #[serde(default)]
    suppress_prefixlen: Option<u32>,
    #[serde(default)]
    suppress_prefixlength: Option<u32>,
}

impl RuleEntry {
    fn table_equals(&self, expected: &str) -> bool {
        match self.table.as_ref() {
            Some(Value::String(value)) => value == expected,
            Some(Value::Number(number)) => number.to_string() == expected,
            _ => false,
        }
    }

    fn fwmark_equals(&self, expected: u32) -> bool {
        match self.fwmark.as_ref() {
            Some(Value::Number(number)) => number.as_u64() == Some(u64::from(expected)),
            Some(Value::String(text)) => parse_u32_mark(text) == Some(expected),
            _ => false,
        }
    }

    fn fwmask_is_exact(&self) -> bool {
        match self.fwmask.as_ref() {
            None => true,
            Some(Value::Number(number)) => number.as_u64() == Some(u64::from(u32::MAX)),
            Some(Value::String(text)) => parse_u32_mark(text) == Some(u32::MAX),
            _ => false,
        }
    }

    fn src_equals(&self, expected_ip: &str, expected_len: u8) -> bool {
        let Some(src) = self.src.as_deref() else {
            return false;
        };
        if let Some((ip, len)) = src.split_once('/') {
            return ip == expected_ip && len.parse::<u8>().ok() == Some(expected_len);
        }
        if src != expected_ip {
            return false;
        }
        match self.srclen {
            Some(len) => len == expected_len,
            None => expected_len == 32,
        }
    }
}

fn parse_u32_mark(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn parse_ipv4_route_dst(dst: &str) -> Option<Ipv4Net> {
    let trimmed = dst.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        return None;
    }
    trimmed
        .parse::<Ipv4Net>()
        .ok()
        .or_else(|| trimmed.parse::<Ipv4Addr>().ok().map(Ipv4Net::from))
        .filter(|net| net.prefix_len() > 0)
}

fn route_overlaps_reserved(routes: &[RouteEntry], reserved: Ipv4Net) -> Option<String> {
    for route in routes {
        let Some(dst) = route.dst.as_deref() else {
            continue;
        };
        if let Some(net) = parse_ipv4_route_dst(dst) {
            if net.contains(&reserved.network()) || reserved.contains(&net.network()) {
                return Some(dst.to_owned());
            }
        }
    }
    None
}

fn occupied_managed_priority(rules: &[RuleEntry]) -> Option<u32> {
    rules
        .iter()
        .map(|rule| rule.priority)
        .find(|priority| MANAGED_PRIORITIES.contains(priority))
}

fn is_missing_rule_error(stderr: &str) -> bool {
    stderr.contains("No such file or directory") || stderr.contains("No such process")
}

fn is_missing_route_error(stderr: &str) -> bool {
    stderr.contains("No such process")
        || stderr.contains("No such file or directory")
        || stderr.contains("Cannot find device")
        || stderr.contains("No such device")
        || stderr.contains("FIB table does not exist")
}

pub struct LinuxPlatformHooks;

impl LinuxPlatformHooks {
    pub fn new() -> Self {
        Self
    }

    fn locate_ip() -> Result<&'static str> {
        IP_CANDIDATES
            .into_iter()
            .find(|path| {
                fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
            })
            .ok_or_else(|| {
                anyhow!(
                    "iproute2 executable not found in trusted locations ({})",
                    IP_CANDIDATES.join(", ")
                )
            })
    }

    fn run_raw(ip: &str, args: &[&str]) -> Result<std::process::Output> {
        Command::new(ip)
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .with_context(|| format!("execute {ip} {}", args.join(" ")))
    }

    fn run(ip: &str, args: &[&str]) -> Result<String> {
        let output = Self::run_raw(ip, args)?;
        ensure!(
            output.status.success(),
            "{ip} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn open_state_dir(dir: &Path, create: bool) -> Result<Option<File>> {
        if create {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(dir)
                .with_context(|| format!("create local TUN state directory {}", dir.display()))?;
        }
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(dir)
        {
            Ok(file) => Ok(Some(file)),
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error)
                .with_context(|| format!("open local TUN state directory {}", dir.display())),
        }
    }

    fn dir_fd_path(dir_file: &File) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", dir_file.as_raw_fd()))
    }

    fn read_state(dir: &Path) -> Result<Option<OwnedState>> {
        let Some(dir_file) = Self::open_state_dir(dir, false)? else {
            return Ok(None);
        };
        let state_path = Self::dir_fd_path(&dir_file).join(STATE_FILE);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&state_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).context("open local TUN ownership record");
            }
        };
        let meta = file
            .metadata()
            .context("inspect local TUN ownership record metadata")?;
        ensure!(
            meta.is_file(),
            "local TUN ownership record must be a regular file"
        );
        ensure!(
            meta.len() <= MAX_STATE_BYTES as u64,
            "local TUN ownership record exceeds {MAX_STATE_BYTES} bytes"
        );
        let mut bytes = Vec::new();
        file.take((MAX_STATE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .context("read local TUN ownership record")?;
        ensure!(
            bytes.len() <= MAX_STATE_BYTES,
            "local TUN ownership record exceeds {MAX_STATE_BYTES} bytes"
        );
        let state: OwnedState =
            serde_json::from_slice(&bytes).context("invalid local TUN ownership record")?;
        state.validate()?;
        Ok(Some(state))
    }

    fn write_state(dir: &Path, state: &OwnedState) -> Result<()> {
        state.validate()?;
        let dir_file = Self::open_state_dir(dir, true)?
            .context("local TUN state directory missing after creation")?;
        let dir_meta = dir_file
            .metadata()
            .context("inspect local TUN state directory metadata")?;
        let fd_path = Self::dir_fd_path(&dir_file);
        let mut temp = tempfile::Builder::new()
            .prefix(".linux-local-tun-")
            .tempfile_in(&fd_path)
            .context("create temporary local TUN ownership record")?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .context("restrict local TUN ownership record permissions")?;
        if unsafe { libc::geteuid() } == 0 && dir_meta.uid() != 0 {
            let rc =
                unsafe { libc::fchown(temp.as_file().as_raw_fd(), dir_meta.uid(), dir_meta.gid()) };
            if rc != 0 {
                return Err(io::Error::last_os_error())
                    .context("preserve local TUN ownership record owner");
            }
        }
        let encoded = serde_json::to_vec(state)?;
        temp.as_file_mut()
            .write_all(&encoded)
            .context("write local TUN ownership record")?;
        temp.as_file_mut()
            .flush()
            .context("flush local TUN ownership record")?;
        temp.as_file()
            .sync_all()
            .context("sync local TUN ownership record")?;
        temp.persist(fd_path.join(STATE_FILE))
            .map_err(|error| error.error)
            .context("commit local TUN ownership record")?;
        dir_file
            .sync_all()
            .context("sync local TUN state directory")?;
        Ok(())
    }

    fn remove_state(dir: &Path) -> Result<()> {
        let Some(dir_file) = Self::open_state_dir(dir, false)? else {
            return Ok(());
        };
        let state_path = Self::dir_fd_path(&dir_file).join(STATE_FILE);
        match fs::remove_file(&state_path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => {
                return Err(error).context("remove local TUN ownership record");
            }
        }
        dir_file
            .sync_all()
            .context("sync local TUN state directory after removing ownership record")?;
        Ok(())
    }

    fn links(ip: &str) -> Result<Vec<LinkEntry>> {
        let out = Self::run(ip, &["-j", "link", "show"])?;
        serde_json::from_str(&out).context("parse ip link JSON")
    }

    fn table_routes(ip: &str) -> Result<Vec<RouteEntry>> {
        let output = Self::run_raw(ip, &["-4", "-j", "route", "show", "table", TABLE_STR])?;
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.trim().is_empty() {
                return Ok(Vec::new());
            }
            return serde_json::from_str(&stdout).context("parse IPv4 TUN table routes JSON");
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("FIB table does not exist") {
            return Ok(Vec::new());
        }
        bail!(
            "{ip} -4 -j route show table {TABLE_STR} failed: {}",
            stderr.trim()
        );
    }

    fn all_routes(ip: &str) -> Result<Vec<RouteEntry>> {
        let out = Self::run(ip, &["-4", "-j", "route", "show", "table", "all"])?;
        serde_json::from_str(&out).context("parse IPv4 routes JSON")
    }

    fn rules(ip: &str) -> Result<Vec<RuleEntry>> {
        let out = Self::run(ip, &["-4", "-j", "rule", "show"])?;
        serde_json::from_str(&out).context("parse IPv4 rules JSON")
    }

    fn rule_exists(ip: &str, rule: ManagedRule) -> Result<bool> {
        let rules = Self::rules(ip)?;
        Ok(rules.iter().any(|entry| rule.matches_entry(entry)))
    }

    fn route_exists(ip: &str) -> Result<bool> {
        let routes = Self::table_routes(ip)?;
        Ok(routes.iter().any(|route| {
            route.dst.as_deref() == Some("default") && route.dev.as_deref() == Some(IFACE)
        }))
    }

    fn delete_rule(ip: &str, rule: ManagedRule) -> Result<()> {
        let args = rule.del_args();
        let output = Self::run_raw(ip, args)?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if is_missing_rule_error(stderr) && !Self::rule_exists(ip, rule)? {
            return Ok(());
        }
        bail!("{ip} {} failed: {stderr}", args.join(" "));
    }

    fn delete_route(ip: &str) -> Result<()> {
        let output = Self::run_raw(ip, ROUTE_DEL_ARGS)?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if is_missing_route_error(stderr) && !Self::route_exists(ip)? {
            return Ok(());
        }
        bail!("{ip} {} failed: {stderr}", ROUTE_DEL_ARGS.join(" "));
    }

    fn cleanup_state(ip: &str, dir: &Path, state: &mut OwnedState) -> Result<()> {
        let mut remaining_rules_rev = Vec::new();
        let mut errors = Vec::new();

        for &rule in state.rules.iter().rev() {
            if let Err(error) = Self::delete_rule(ip, rule) {
                remaining_rules_rev.push(rule);
                errors.push(format!("{error:#}"));
            }
        }
        remaining_rules_rev.reverse();

        let mut remaining_route = false;
        if state.route_installed {
            if let Err(error) = Self::delete_route(ip) {
                remaining_route = true;
                errors.push(format!("{error:#}"));
            }
        }

        state.rules = remaining_rules_rev;
        state.route_installed = remaining_route;

        if state.is_empty() {
            Self::remove_state(dir)?;
            return Ok(());
        }

        if let Err(save_error) = Self::write_state(dir, state) {
            errors.push(format!(
                "could not persist remaining local TUN ownership record: {save_error:#}"
            ));
        }
        bail!("local TUN cleanup incomplete: {}", errors.join("; "));
    }

    fn install_all(ip: &str, dir: &Path, state: &mut OwnedState) -> Result<()> {
        // Install route and mark-bypass protection first, and capture rules last.
        state.route_installed = true;
        Self::write_state(dir, state)?;
        Self::run(ip, ROUTE_ADD_ARGS)?;

        for rule in INSTALL_ORDER {
            state.rules.push(rule);
            Self::write_state(dir, state)?;
            Self::run(ip, rule.add_args())?;
        }
        Ok(())
    }

    fn preflight(dir: &Path) -> Result<()> {
        let ip = Self::locate_ip()?;
        let status = fs::read_to_string("/proc/self/status")?;
        let cap_eff = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .context("CapEff is unavailable")?
            .trim();
        let caps = u64::from_str_radix(cap_eff, 16).context("invalid CapEff value")?;
        ensure!(
            caps & CAP_NET_ADMIN_BIT != 0,
            "CAP_NET_ADMIN is required for local IPv4 TUN routing"
        );
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .context("/dev/net/tun is unavailable or not readable/writable")?;

        let links = Self::links(ip)?;
        ensure!(
            !links.iter().any(|link| link.ifname == IFACE),
            "interface {IFACE} already exists"
        );

        let table_routes = Self::table_routes(ip)?;
        ensure!(
            table_routes.is_empty(),
            "IPv4 routing table {TABLE_STR} is not empty"
        );

        let reserved: Ipv4Net = CIDR.parse()?;
        let routes = Self::all_routes(ip)?;
        if let Some(conflict) = route_overlaps_reserved(&routes, reserved) {
            bail!("route {conflict} overlaps reserved TUN network {CIDR}");
        }

        let rules = Self::rules(ip)?;
        if let Some(priority) = occupied_managed_priority(&rules) {
            bail!("IPv4 rule priority {priority} is occupied");
        }

        let existing = Self::read_state(dir)?;
        ensure!(
            existing.as_ref().is_none_or(OwnedState::is_empty),
            "stale local TUN ownership record exists; run cleanup-tun or recover first"
        );
        Ok(())
    }
}

impl PlatformNetworkHooks for LinuxPlatformHooks {
    fn platform_name(&self) -> &'static str {
        "linux"
    }

    fn is_elevated(&self) -> bool {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("CapEff:").map(str::trim).map(str::to_owned))
            })
            .and_then(|v| u64::from_str_radix(&v, 16).ok())
            .is_some_and(|v| v & CAP_NET_ADMIN_BIT != 0)
    }

    fn get_system_proxy(&self) -> Result<SystemProxyState> {
        Ok(SystemProxyState::default())
    }

    fn set_system_proxy(&self, _enabled: bool, _server: &str, _bypass: &[String]) -> Result<()> {
        Ok(())
    }

    fn prepare_tun(&self, descriptor: &TunDescriptor) -> Result<TunPreparation> {
        ensure!(
            descriptor.ipv6_cidr.is_none(),
            "Linux local TUN supports IPv4 only"
        );
        Ok(TunPreparation::ManagedByCore)
    }

    fn preflight_local_tun(&self, dir: &Path) -> Result<()> {
        Self::preflight(dir)
    }

    fn activate_local_tun(&self, dir: &Path) -> Result<()> {
        let ip = Self::locate_ip()?;
        let links = Self::links(ip)?;
        ensure!(
            links.iter().any(|link| link.ifname == IFACE),
            "sing-box TUN interface {IFACE} is not up"
        );

        let existing = Self::read_state(dir)?;
        ensure!(
            existing.as_ref().is_none_or(OwnedState::is_empty),
            "stale local TUN ownership record exists"
        );

        let table_routes = Self::table_routes(ip)?;
        ensure!(
            table_routes.is_empty(),
            "IPv4 routing table {TABLE_STR} is not empty"
        );

        let mut state = OwnedState::empty();
        if let Err(install_error) = Self::install_all(ip, dir, &mut state) {
            if let Err(rollback_error) = Self::cleanup_state(ip, dir, &mut state) {
                return Err(install_error.context(format!(
                    "rollback after failed local TUN activation also failed: {rollback_error:#}"
                )));
            }
            return Err(install_error);
        }
        Ok(())
    }

    fn cleanup_local_tun(&self, dir: &Path) -> Result<()> {
        let Some(mut state) = Self::read_state(dir)? else {
            return Ok(());
        };
        if state.is_empty() {
            Self::remove_state(dir)?;
            return Ok(());
        }
        let ip = Self::locate_ip()?;
        Self::cleanup_state(ip, dir, &mut state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::symlink;

    #[test]
    fn owned_state_rejects_arbitrary_command_arrays_and_unknown_fields() {
        let lpe_payload =
            r#"{"routes":[["route","flush","table","main"]],"rules":[["link","del","eth0"]]}"#;
        assert!(serde_json::from_str::<OwnedState>(lpe_payload).is_err());

        let unknown_rule = r#"{"version":1,"route_installed":false,"rules":["flush_all"]}"#;
        assert!(serde_json::from_str::<OwnedState>(unknown_rule).is_err());

        let extra_field = r#"{"version":1,"route_installed":false,"rules":[],"extra":"bad"}"#;
        assert!(serde_json::from_str::<OwnedState>(extra_field).is_err());

        let bad_version = OwnedState {
            version: 99,
            route_installed: false,
            rules: Vec::new(),
        };
        assert!(bad_version.validate().is_err());

        let duplicate_rule = OwnedState {
            version: STATE_VERSION,
            route_installed: false,
            rules: vec![ManagedRule::MarkBypass, ManagedRule::MarkBypass],
        };
        assert!(duplicate_rule.validate().is_err());

        let valid = OwnedState {
            version: STATE_VERSION,
            route_installed: true,
            rules: INSTALL_ORDER.to_vec(),
        };
        valid.validate().unwrap();
        let encoded = serde_json::to_vec(&valid).unwrap();
        let decoded: OwnedState = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, valid);
    }

    #[test]
    fn read_state_rejects_symlinks_fifos_and_oversized_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        fs::create_dir(&dir).unwrap();

        // Missing file returns Ok(None)
        assert!(LinuxPlatformHooks::read_state(&dir).unwrap().is_none());

        // Symlink file is rejected (O_NOFOLLOW)
        let target = temp.path().join("target.json");
        fs::write(&target, serde_json::to_vec(&OwnedState::empty()).unwrap()).unwrap();
        symlink(&target, dir.join(STATE_FILE)).unwrap();
        assert!(LinuxPlatformHooks::read_state(&dir).is_err());
        fs::remove_file(dir.join(STATE_FILE)).unwrap();

        // Symlink directory is rejected (O_NOFOLLOW | O_DIRECTORY)
        let dir_link = temp.path().join("state-link");
        symlink(&dir, &dir_link).unwrap();
        assert!(LinuxPlatformHooks::read_state(&dir_link).is_err());

        // FIFO does not block and is rejected as non-regular file
        let fifo = dir.join(STATE_FILE);
        let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(LinuxPlatformHooks::read_state(&dir).is_err());
        fs::remove_file(&fifo).unwrap();

        // Oversized (> 8 KiB) file is rejected
        fs::write(dir.join(STATE_FILE), vec![b' '; MAX_STATE_BYTES + 1]).unwrap();
        assert!(LinuxPlatformHooks::read_state(&dir).is_err());
    }

    #[test]
    fn write_and_remove_state_use_strict_mode_and_delete_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let state = OwnedState {
            version: STATE_VERSION,
            route_installed: true,
            rules: vec![ManagedRule::MarkBypass, ManagedRule::SuppressMainDefault],
        };
        LinuxPlatformHooks::write_state(&dir, &state).unwrap();
        let file_path = dir.join(STATE_FILE);
        let meta = fs::metadata(&file_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(LinuxPlatformHooks::read_state(&dir).unwrap(), Some(state));

        LinuxPlatformHooks::remove_state(&dir).unwrap();
        assert!(!file_path.exists());
    }

    #[test]
    fn cleanup_does_not_swallow_corrupt_state() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        fs::create_dir(&dir).unwrap();
        let path = dir.join(STATE_FILE);
        fs::write(&path, b"{not valid json").unwrap();

        let hooks = LinuxPlatformHooks::new();
        assert!(hooks.cleanup_local_tun(&dir).is_err());
        assert!(path.exists());
    }

    #[test]
    fn cleanup_preserves_state_on_eperm_and_fails_on_permission_denied() {
        let hooks = LinuxPlatformHooks::new();
        if unsafe { libc::geteuid() } == 0 || hooks.is_elevated() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let state = OwnedState {
            version: STATE_VERSION,
            route_installed: false,
            rules: vec![ManagedRule::MarkBypass, ManagedRule::LocalUnboundToTun],
        };
        LinuxPlatformHooks::write_state(&dir, &state).unwrap();

        // Without CAP_NET_ADMIN, ip rule del returns EPERM; cleanup must fail and preserve all rules.
        let err = hooks.cleanup_local_tun(&dir).unwrap_err().to_string();
        assert!(err.contains("Operation not permitted"), "{err}");
        assert_eq!(LinuxPlatformHooks::read_state(&dir).unwrap(), Some(state));

        // Unreadable state file (PermissionDenied) must also return Err, not Ok(()).
        let path = dir.join(STATE_FILE);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let perm_err = hooks.cleanup_local_tun(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(perm_err.is_err());
    }

    #[test]
    fn route_overlap_detects_cidrs_and_bare_host_routes_while_ignoring_default() {
        let reserved: Ipv4Net = CIDR.parse().unwrap();
        let ok_routes: Vec<RouteEntry> = serde_json::from_str(
            r#"[
                {"dst":"default","dev":"eth0"},
                {"dst":"0.0.0.0/0","dev":"eth0"},
                {"dst":"127.0.0.0/8","dev":"lo"},
                {"dst":"172.19.0.4/30","dev":"eth0"},
                {"dst":"192.0.2.1","dev":"eth0"}
            ]"#,
        )
        .unwrap();
        assert!(route_overlaps_reserved(&ok_routes, reserved).is_none());

        for conflicting in [
            r#"[{"type":"local","dst":"172.19.0.1","dev":"lo"}]"#,
            r#"[{"type":"blackhole","dst":"172.19.0.2"}]"#,
            r#"[{"dst":"172.19.0.0/30","dev":"wg0"}]"#,
            r#"[{"dst":"172.19.0.0/16","dev":"docker0"}]"#,
            r#"[{"dst":"172.16.0.0/12","dev":"eth0"}]"#,
        ] {
            let routes: Vec<RouteEntry> = serde_json::from_str(conflicting).unwrap();
            assert!(
                route_overlaps_reserved(&routes, reserved).is_some(),
                "expected overlap for {conflicting}"
            );
        }
    }

    #[test]
    fn rule_matching_and_priority_collision_use_structured_fields() {
        let unrelated: Vec<RuleEntry> = serde_json::from_str(
            r#"[
                {"priority":0,"src":"all","table":"local"},
                {"priority":31000,"src":"all","dst":"203.0.113.0","dstlen":24,"table":"20531"},
                {"priority":327620,"src":"all","table":"main"},
                {"priority":32766,"src":"all","table":"main"}
            ]"#,
        )
        .unwrap();
        assert_eq!(occupied_managed_priority(&unrelated), None);

        let managed: Vec<RuleEntry> = serde_json::from_str(
            r#"[
                {"priority":32762,"src":"all","fwmark":"0x5355","table":"main"},
                {"priority":32763,"src":"all","iif":"lo","table":"main","suppress_prefixlen":0},
                {"priority":32764,"src":"172.19.0.0","srclen":30,"iif":"lo","table":"20530"},
                {"priority":32765,"src":"0.0.0.0","iif":"lo","table":20530}
            ]"#,
        )
        .unwrap();
        assert_eq!(occupied_managed_priority(&managed), Some(32762));
        for rule in INSTALL_ORDER {
            assert!(
                managed.iter().any(|entry| rule.matches_entry(entry)),
                "expected {rule:?} to match iproute2 JSON"
            );
        }
    }

    #[test]
    fn locates_trusted_ip_binary() {
        let ip = LinuxPlatformHooks::locate_ip().unwrap();
        assert!(IP_CANDIDATES.contains(&ip));
    }
}

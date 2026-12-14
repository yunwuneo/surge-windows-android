#![cfg(target_os = "linux")]

use crate::ipc::{
    NetworkInterfaceInfo, GATEWAY_FWMARK, GATEWAY_ROUTE_TABLE, GATEWAY_RULE_PRIORITY,
};
use crate::netd::sysctl::validate_lan_interface_name;
use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::process::Command;

const IP_CANDIDATES: [&str; 4] = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];
pub const TUN_IFACE: &str = "surgetun0";
pub const GATEWAY_UNREACHABLE_METRIC: u32 = 32767;
pub const GATEWAY_PROXY_METRIC: u32 = 10;

#[derive(Debug, Deserialize)]
struct LinkEntry {
    ifname: String,
    #[serde(default)]
    flags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AddrLinkEntry {
    ifname: String,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    addr_info: Vec<AddrInfoEntry>,
}

#[derive(Debug, Deserialize)]
struct AddrInfoEntry {
    family: String,
    local: String,
    prefixlen: u8,
}

#[derive(Debug, Deserialize)]
struct RouteEntry {
    #[serde(rename = "type", default)]
    route_type: Option<String>,
    #[serde(default)]
    dst: Option<String>,
    #[serde(default)]
    dev: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    metric: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RuleEntry {
    priority: u32,
    #[serde(default)]
    iif: Option<String>,
    #[serde(default)]
    fwmark: Option<Value>,
    #[serde(default)]
    fwmask: Option<Value>,
    #[serde(default)]
    table: Option<Value>,
}

impl RuleEntry {
    fn table_equals(&self, expected: u32) -> bool {
        let expected_str = expected.to_string();
        match self.table.as_ref() {
            Some(Value::Number(num)) => num.as_u64() == Some(u64::from(expected)),
            Some(Value::String(text)) => text == &expected_str,
            _ => false,
        }
    }

    fn fwmark_equals(&self, expected: u32) -> bool {
        match self.fwmark.as_ref() {
            Some(Value::Number(num)) => num.as_u64() == Some(u64::from(expected)),
            Some(Value::String(text)) => parse_u32_mark(text) == Some(expected),
            _ => false,
        }
    }

    fn fwmask_is_exact(&self) -> bool {
        match self.fwmask.as_ref() {
            None => true,
            Some(Value::Number(num)) => num.as_u64() == Some(u64::from(u32::MAX)),
            Some(Value::String(text)) => parse_u32_mark(text) == Some(u32::MAX),
            _ => false,
        }
    }

    fn is_surge_gateway_rule(&self) -> bool {
        self.priority == GATEWAY_RULE_PRIORITY
            && self.fwmark_equals(GATEWAY_FWMARK)
            && self.fwmask_is_exact()
            && self.table_equals(GATEWAY_ROUTE_TABLE)
    }

    fn matches_gateway_iface(&self, lan_iface: &str) -> bool {
        self.is_surge_gateway_rule() && self.iif.as_deref() == Some(lan_iface)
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

pub fn locate_ip() -> Result<&'static str> {
    IP_CANDIDATES
        .into_iter()
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o111 != 0)
        })
        .ok_or_else(|| {
            anyhow!(
                "iproute2 executable not found in trusted locations ({})",
                IP_CANDIDATES.join(", ")
            )
        })
}

pub fn run_ip_raw(args: &[&str]) -> Result<std::process::Output> {
    let ip = locate_ip()?;
    Command::new(ip)
        .env_clear()
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .with_context(|| format!("execute {ip} {}", args.join(" ")))
}

pub fn run_ip(args: &[&str]) -> Result<String> {
    let output = run_ip_raw(args)?;
    ensure!(
        output.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_missing_route_error(stderr: &str) -> bool {
    stderr.contains("No such process")
        || stderr.contains("No such file or directory")
        || stderr.contains("Cannot find device")
        || stderr.contains("No such device")
        || stderr.contains("FIB table does not exist")
}

fn is_missing_rule_error(stderr: &str) -> bool {
    stderr.contains("No such file or directory") || stderr.contains("No such process")
}

fn gateway_table_routes() -> Result<Vec<RouteEntry>> {
    let table_str = GATEWAY_ROUTE_TABLE.to_string();
    let output = run_ip_raw(&["-4", "-j", "route", "show", "table", &table_str])?;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.trim().is_empty() {
            return Ok(Vec::new());
        }
        return serde_json::from_str(&stdout).context("parse gateway table routes JSON");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if is_missing_route_error(&stderr) {
        return Ok(Vec::new());
    }
    bail!(
        "ip -4 -j route show table {table_str} failed: {}",
        stderr.trim()
    );
}

fn ipv4_rules() -> Result<Vec<RuleEntry>> {
    let out = run_ip(&["-4", "-j", "rule", "show"])?;
    if out.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&out).context("parse IPv4 policy rules JSON")
}

pub fn has_cap_net_admin() -> bool {
    const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:").map(str::trim).map(str::to_owned))
        })
        .and_then(|v| u64::from_str_radix(&v, 16).ok())
        .is_some_and(|v| v & CAP_NET_ADMIN_BIT != 0)
}

pub fn has_tun_device_node() -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .is_ok()
}

pub fn has_tun_up() -> bool {
    let Ok(output) = run_ip_raw(&["-j", "link", "show", "dev", TUN_IFACE]) else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(links) = serde_json::from_slice::<Vec<LinkEntry>>(&output.stdout) else {
        return false;
    };
    links
        .iter()
        .any(|link| link.ifname == TUN_IFACE && link.flags.iter().any(|f| f == "UP"))
}

pub fn has_gateway_proxy_route() -> bool {
    let Ok(routes) = gateway_table_routes() else {
        return false;
    };
    routes.iter().any(|r| {
        r.dst.as_deref() == Some("default")
            && r.dev.as_deref() == Some(TUN_IFACE)
            && r.metric == Some(GATEWAY_PROXY_METRIC)
    })
}

#[allow(dead_code)]
pub fn has_gateway_unreachable_baseline() -> bool {
    let Ok(routes) = gateway_table_routes() else {
        return false;
    };
    routes.iter().any(|r| {
        r.dst.as_deref() == Some("default")
            && r.route_type.as_deref() == Some("unreachable")
            && r.metric == Some(GATEWAY_UNREACHABLE_METRIC)
    })
}

/// Install the permanent gateway fail-closed baseline:
/// - `table 20532`: `unreachable default metric 32767`
/// - `rule priority 32751`: `iif <lan_iface> fwmark 0x5356 lookup 20532`
pub fn install_gateway_baseline(lan_iface: &str) -> Result<()> {
    validate_lan_interface_name(lan_iface)?;
    let table_str = GATEWAY_ROUTE_TABLE.to_string();
    let metric_str = GATEWAY_UNREACHABLE_METRIC.to_string();
    run_ip(&[
        "-4",
        "route",
        "replace",
        "unreachable",
        "default",
        "metric",
        &metric_str,
        "table",
        &table_str,
    ])
    .context("install gateway unreachable baseline route in table 20532")?;

    let rules = ipv4_rules()?;
    let mut exact_exists = false;
    for rule in &rules {
        if rule.priority != GATEWAY_RULE_PRIORITY {
            continue;
        }
        if rule.matches_gateway_iface(lan_iface) {
            exact_exists = true;
        } else if rule.is_surge_gateway_rule() {
            // Surge-owned rule for an old LAN interface; replace cleanly.
            if let Some(old_iif) = &rule.iif {
                let prio_str = GATEWAY_RULE_PRIORITY.to_string();
                let mark_str = format!("0x{GATEWAY_FWMARK:x}");
                let _ = run_ip_raw(&[
                    "-4", "rule", "del", "priority", &prio_str, "iif", old_iif, "fwmark",
                    &mark_str, "lookup", &table_str,
                ]);
            }
        } else {
            bail!(
                "IPv4 policy rule priority {} is occupied by a non-Surge rule",
                GATEWAY_RULE_PRIORITY
            );
        }
    }

    if !exact_exists {
        let prio_str = GATEWAY_RULE_PRIORITY.to_string();
        let mark_str = format!("0x{GATEWAY_FWMARK:x}");
        run_ip(&[
            "-4", "rule", "add", "priority", &prio_str, "iif", lan_iface, "fwmark", &mark_str,
            "lookup", &table_str,
        ])
        .context("install gateway policy rule 32751")?;
    }
    Ok(())
}

/// Overlay `default dev surgetun0 metric 10` in table `20532` (only when `ProxyActive`).
pub fn install_gateway_proxy_route() -> Result<()> {
    ensure!(
        has_tun_up(),
        "cannot install gateway proxy route: interface {TUN_IFACE} is not UP"
    );
    let table_str = GATEWAY_ROUTE_TABLE.to_string();
    let metric_str = GATEWAY_PROXY_METRIC.to_string();
    run_ip(&[
        "-4",
        "route",
        "replace",
        "default",
        "dev",
        TUN_IFACE,
        "metric",
        &metric_str,
        "table",
        &table_str,
    ])
    .context("install gateway proxy metric-10 route in table 20532")?;
    Ok(())
}

/// Remove `default dev surgetun0 metric 10` from table `20532` while preserving `unreachable default metric 32767`.
pub fn remove_gateway_proxy_route() -> Result<()> {
    let table_str = GATEWAY_ROUTE_TABLE.to_string();
    let metric_str = GATEWAY_PROXY_METRIC.to_string();
    let output = run_ip_raw(&[
        "-4",
        "route",
        "del",
        "default",
        "dev",
        TUN_IFACE,
        "metric",
        &metric_str,
        "table",
        &table_str,
    ])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !is_missing_route_error(&stderr) {
            bail!("remove gateway proxy route failed: {}", stderr.trim());
        }
    }
    Ok(())
}

/// Completely tear down gateway policy routing (rule `32751` with `fwmark 0x5356 lookup 20532`
/// and all routes in table `20532`). Never touches M1 table `20530` or host tables.
pub fn remove_gateway_routing_all() -> Result<()> {
    let table_str = GATEWAY_ROUTE_TABLE.to_string();
    let prio_str = GATEWAY_RULE_PRIORITY.to_string();
    let mark_str = format!("0x{GATEWAY_FWMARK:x}");

    let rules = ipv4_rules()?;
    for rule in &rules {
        if rule.is_surge_gateway_rule() {
            let output = if let Some(iif) = &rule.iif {
                run_ip_raw(&[
                    "-4", "rule", "del", "priority", &prio_str, "iif", iif, "fwmark", &mark_str,
                    "lookup", &table_str,
                ])?
            } else {
                run_ip_raw(&[
                    "-4", "rule", "del", "priority", &prio_str, "fwmark", &mark_str, "lookup",
                    &table_str,
                ])?
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !is_missing_rule_error(&stderr) {
                    bail!("delete gateway rule 32751 failed: {}", stderr.trim());
                }
            }
        }
    }

    let output = run_ip_raw(&["-4", "route", "flush", "table", &table_str])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !is_missing_route_error(&stderr) {
            bail!("flush gateway table {table_str} failed: {}", stderr.trim());
        }
    }
    Ok(())
}

/// Check whether any Surge gateway policy rule (`32751` fwmark `0x5356`) or route in table `20532` exists.
pub fn has_gateway_routing_residual() -> bool {
    let has_rule = ipv4_rules()
        .map(|rules| rules.iter().any(RuleEntry::is_surge_gateway_rule))
        .unwrap_or(false);
    let has_route = gateway_table_routes()
        .map(|routes| !routes.is_empty())
        .unwrap_or(false);
    has_rule || has_route
}

/// Check that table `20532` and priority `32751` are free of foreign (non-Surge) conflicts.
pub fn check_gateway_routing_conflicts() -> Result<()> {
    let rules = ipv4_rules()?;
    for rule in &rules {
        if rule.priority == GATEWAY_RULE_PRIORITY && !rule.is_surge_gateway_rule() {
            bail!(
                "IPv4 policy rule priority {} is occupied by a foreign rule",
                GATEWAY_RULE_PRIORITY
            );
        }
    }
    let routes = gateway_table_routes()?;
    for route in &routes {
        let is_ours = (route.dst.as_deref() == Some("default")
            && route.route_type.as_deref() == Some("unreachable")
            && route.metric == Some(GATEWAY_UNREACHABLE_METRIC))
            || (route.dst.as_deref() == Some("default")
                && route.dev.as_deref() == Some(TUN_IFACE)
                && route.metric == Some(GATEWAY_PROXY_METRIC));
        ensure!(
            is_ours,
            "IPv4 routing table {GATEWAY_ROUTE_TABLE} contains a foreign route ({route:?})"
        );
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ResolvedLanInterface {
    pub iface: String,
    pub gateway_ip: Ipv4Addr,
    pub lan_subnet: Ipv4Net,
    #[allow(dead_code)]
    pub default_router_ip: Option<Ipv4Addr>,
}

/// Inspect a LAN interface and resolve its gateway IPv4 address, connected subnet CIDR,
/// and main-table IPv4 default router (if any).
pub fn resolve_lan_interface(
    lan_iface: &str,
    explicit_gateway_ip: Option<&str>,
) -> Result<ResolvedLanInterface> {
    validate_lan_interface_name(lan_iface)?;
    let out = run_ip(&["-j", "addr", "show", "dev", lan_iface])
        .with_context(|| format!("inspect LAN interface '{lan_iface}'"))?;
    let entries: Vec<AddrLinkEntry> =
        serde_json::from_str(&out).context("parse ip addr show JSON")?;
    let entry = entries
        .into_iter()
        .find(|e| e.ifname == lan_iface)
        .with_context(|| format!("LAN interface '{lan_iface}' not found"))?;
    ensure!(
        entry.flags.iter().any(|f| f == "UP"),
        "LAN interface '{lan_iface}' is not UP"
    );

    let ipv4s: Vec<(Ipv4Addr, u8)> = entry
        .addr_info
        .iter()
        .filter(|a| a.family == "inet")
        .filter_map(|a| a.local.parse::<Ipv4Addr>().ok().map(|ip| (ip, a.prefixlen)))
        .collect();
    ensure!(
        !ipv4s.is_empty(),
        "LAN interface '{lan_iface}' has no IPv4 address"
    );

    let (gateway_ip, prefixlen) =
        if let Some(requested) = explicit_gateway_ip.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed: Ipv4Addr = requested
                .parse()
                .with_context(|| format!("invalid gatewayIp '{requested}'"))?;
            let found = ipv4s.iter().copied().find(|(ip, _)| *ip == parsed);
            ensure!(
                found.is_some(),
                "configured gatewayIp {parsed} is not assigned to interface '{lan_iface}'"
            );
            found.unwrap()
        } else {
            ipv4s[0]
        };

    let lan_subnet = Ipv4Net::new(gateway_ip, prefixlen)
        .context("compute LAN subnet CIDR")?
        .trunc();
    let default_router_ip = find_main_default_gateway(Some(lan_iface))
        .ok()
        .flatten()
        .or_else(|| find_main_default_gateway(None).ok().flatten());

    Ok(ResolvedLanInterface {
        iface: lan_iface.to_owned(),
        gateway_ip,
        lan_subnet,
        default_router_ip,
    })
}

pub fn find_main_default_gateway(prefer_dev: Option<&str>) -> Result<Option<Ipv4Addr>> {
    let out = run_ip(&["-4", "-j", "route", "show", "table", "main", "default"])?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    let routes: Vec<RouteEntry> =
        serde_json::from_str(&out).context("parse main default route JSON")?;
    for route in &routes {
        if let Some(dev) = prefer_dev {
            if route.dev.as_deref() != Some(dev) {
                continue;
            }
        }
        if let Some(gw) = route
            .gateway
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
        {
            return Ok(Some(gw));
        }
    }
    Ok(None)
}

pub fn interface_exists(iface: &str) -> bool {
    if validate_lan_interface_name(iface).is_err() {
        return false;
    }
    run_ip_raw(&["-j", "link", "show", "dev", iface]).is_ok_and(|o| o.status.success())
}

pub fn list_network_interfaces(allowed_lan_ifaces: &[String]) -> Result<Vec<NetworkInterfaceInfo>> {
    let addr_out = run_ip(&["-j", "addr", "show"])?;
    let addr_entries: Vec<AddrLinkEntry> =
        serde_json::from_str(&addr_out).context("parse ip addr show JSON")?;

    let mut default_gws: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(route_out) = run_ip(&["-4", "-j", "route", "show", "table", "main", "default"]) {
        if let Ok(routes) = serde_json::from_str::<Vec<RouteEntry>>(&route_out) {
            for r in routes {
                if let (Some(dev), Some(gw)) = (r.dev, r.gateway) {
                    default_gws.entry(dev).or_insert(gw);
                }
            }
        }
    }

    let mut result = Vec::with_capacity(addr_entries.len());
    for entry in addr_entries {
        let ipv4_addresses = entry
            .addr_info
            .iter()
            .filter(|a| a.family == "inet")
            .map(|a| format!("{}/{}", a.local, a.prefixlen))
            .collect();
        let ipv6_addresses = entry
            .addr_info
            .iter()
            .filter(|a| a.family == "inet6")
            .map(|a| format!("{}/{}", a.local, a.prefixlen))
            .collect();
        let is_up = entry.flags.iter().any(|f| f == "UP");
        let is_allowed_gateway_iface = allowed_lan_ifaces.iter().any(|a| a == &entry.ifname);
        let default_gateway_ipv4 = default_gws.get(&entry.ifname).cloned();
        result.push(NetworkInterfaceInfo {
            name: entry.ifname,
            is_up,
            mac: entry.address,
            ipv4_addresses,
            ipv6_addresses,
            default_gateway_ipv4,
            is_allowed_gateway_iface,
        });
    }
    Ok(result)
}

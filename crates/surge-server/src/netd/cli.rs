#![cfg(target_os = "linux")]

use crate::ipc::{
    call_netd_if_reachable, DataPlaneState, GatewayConfig, GatewayHostConfig, GatewayPhase,
    GatewayStatus, Ipv4GatewayState, NetdReply, NetdRequest,
};
use crate::netd::conntrack::{flush_conntrack_flows, FlushFilter};
use crate::netd::ipv6::check_ipv6_coverage;
use crate::netd::nftables::{
    apply_gateway_ruleset, delete_surge_gateway_table, detect_ssh_ports,
    effective_bypass_destinations, parse_ipv4_cidrs, surge_gateway_table_exists, NftGatewayMode,
    NftGatewaySpec,
};
use crate::netd::routing::{
    has_cap_net_admin, has_gateway_proxy_route, has_gateway_routing_residual, has_tun_device_node,
    install_gateway_baseline, interface_exists, remove_gateway_proxy_route,
    remove_gateway_routing_all, resolve_lan_interface,
};
use crate::netd::sysctl::{
    apply_gateway_sysctls, load_gateway_host_config, restore_gateway_sysctls,
    save_gateway_host_config, validate_lan_interface_name,
};
use crate::netd::trial::StateStore;
use crate::netd::{strip_test_host_config_flag, NetdPaths};
use anyhow::{bail, ensure, Context, Result};
use std::ffi::OsString;
use surge_engine::default_platform_hooks;

const GATEWAY_CLI_USAGE: &str =
    "Usage: surge-server gateway setup --iface <if> [--iface <if2>...] | status | rollback [--trial-id <id>] | recover [--disable]";
const NETD_SYSCTL_USAGE: &str = "Usage: surge-server netd-sysctl apply | restore";

pub fn run_gateway_cli(args: &[OsString]) -> Result<()> {
    let (test_host_config, clean_args) = strip_test_host_config_flag(args)?;
    let paths = NetdPaths::from_env_with_test_host_config(test_host_config)?;
    let str_args: Vec<String> = clean_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    match str_args.first().map(String::as_str) {
        Some("--help" | "-h") => {
            println!("{GATEWAY_CLI_USAGE}");
            Ok(())
        }
        Some("setup") => run_gateway_setup(&paths, &str_args[1..]),
        Some("status") => run_gateway_status(&paths, &str_args[1..]),
        Some("rollback") => run_gateway_rollback(&paths, &str_args[1..]),
        Some("recover") => run_gateway_recover(&paths, &str_args[1..]),
        _ => bail!("{GATEWAY_CLI_USAGE}"),
    }
}

fn run_gateway_setup(paths: &NetdPaths, args: &[String]) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "surge-server gateway setup must be run as root (sudo)"
    );
    let mut ifaces = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iface" => {
                i += 1;
                let iface = args
                    .get(i)
                    .context("--iface requires a network interface name")?;
                validate_lan_interface_name(iface)?;
                ensure!(
                    interface_exists(iface),
                    "network interface '{iface}' does not exist on this host"
                );
                if !ifaces.contains(iface) {
                    ifaces.push(iface.clone());
                }
            }
            other => bail!("unknown argument '{other}'\n{GATEWAY_CLI_USAGE}"),
        }
        i += 1;
    }
    ensure!(
        !ifaces.is_empty(),
        "at least one --iface <if> must be specified\n{GATEWAY_CLI_USAGE}"
    );

    let cfg = GatewayHostConfig {
        version: 1,
        primary_lan_interface: Some(ifaces[0].clone()),
        allowed_lan_interfaces: ifaces,
    };
    save_gateway_host_config(&paths.host_config, &cfg)?;
    println!("{}", serde_json::to_string_pretty(&cfg)?);
    Ok(())
}

fn run_gateway_status(paths: &NetdPaths, args: &[String]) -> Result<()> {
    ensure!(args.is_empty(), "{GATEWAY_CLI_USAGE}");
    if let Some(reply) = call_netd_if_reachable(&paths.socket, &NetdRequest::GetStatus {})? {
        match reply {
            NetdReply::Status { status } => {
                println!("{}", serde_json::to_string_pretty(&status)?);
                return Ok(());
            }
            NetdReply::Error { code, message } => bail!("netd error ({code}): {message}"),
            other => bail!("unexpected reply from surge-netd: {other:?}"),
        }
    }

    // Offline fallback status inspection.
    let store = StateStore::open(&paths.state_dir, false, true)?;
    let confirmed = store
        .as_ref()
        .and_then(|s| s.load_confirmed().ok().flatten())
        .unwrap_or_default();
    let pending_trial = store
        .as_ref()
        .and_then(|s| s.load_pending_trial().ok().flatten())
        .map(|t| t.trial);
    let table_present = surge_gateway_table_exists().unwrap_or(false);
    let host_ready = load_gateway_host_config(&paths.host_config, false)
        .ok()
        .flatten()
        .is_some();

    let (phase, ipv4_state) = if !confirmed.gateway.enabled {
        (GatewayPhase::Disabled, Ipv4GatewayState::Disabled)
    } else if table_present {
        (
            GatewayPhase::StoppedFailClosed,
            Ipv4GatewayState::FailClosed,
        )
    } else {
        (
            GatewayPhase::DegradedFailClosed,
            Ipv4GatewayState::FailClosed,
        )
    };

    let managed =
        parse_ipv4_cidrs(&confirmed.gateway.managed_clients, "managedClients").unwrap_or_default();
    let ipv6_report = check_ipv6_coverage(
        confirmed.gateway.enabled,
        &confirmed.gateway.lan_interface,
        &managed,
        confirmed.ipv6_confirmed_ipv4_only,
    );

    let status = GatewayStatus {
        data_plane_state: DataPlaneState::Stopped,
        ipv4_gateway_state: ipv4_state,
        phase,
        ipv6_coverage: ipv6_report.coverage,
        takeover_status: ipv6_report.takeover_status,
        local_tun_enabled: false,
        gateway_host_ready: host_ready,
        local_tun_capable: has_cap_net_admin() && has_tun_device_node(),
        kernel_version: crate::kernel::VERSION.to_owned(),
        kernel_verified: false,
        kernel_pid: None,
        internal_fetch_port: None,
        active_epoch: confirmed.epoch,
        last_error: Some("surge-netd is not running (offline status)".into()),
        pending_trial,
        active_fallback: None,
        fallback_history: confirmed.fallback_history,
        watchdog: Default::default(),
        ipv6_report,
        config: confirmed.gateway,
        explicit_proxy: confirmed.explicit_proxy,
        network_revision: confirmed.network_revision,
    };
    println!("{}", serde_json::to_string_pretty(&status)?);
    Ok(())
}

fn run_gateway_rollback(paths: &NetdPaths, args: &[String]) -> Result<()> {
    let mut trial_id = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trial-id" => {
                i += 1;
                let id = args.get(i).context("--trial-id requires a value")?;
                trial_id = Some(id.clone());
            }
            other => bail!("unknown argument '{other}'\n{GATEWAY_CLI_USAGE}"),
        }
        i += 1;
    }

    if let Some(reply) = call_netd_if_reachable(
        &paths.socket,
        &NetdRequest::RollbackNetworkTrial {
            trial_id: trial_id.clone(),
        },
    )? {
        match reply {
            NetdReply::TrialResolved { status, .. } => {
                println!("{}", serde_json::to_string_pretty(&status)?);
                return Ok(());
            }
            NetdReply::Error { code, message } => bail!("netd error ({code}): {message}"),
            other => bail!("unexpected reply from surge-netd: {other:?}"),
        }
    }

    // Offline rollback: remove pending_trial.json and re-enforce confirmed state (FailClosed if enabled, or full cleanup if disabled).
    if let Some(store) = StateStore::open(&paths.state_dir, false, true)? {
        let _lock = store.lock("netd.lock")?;
        store.clear_pending_trial()?;
        if let Some(confirmed) = store.load_confirmed()? {
            if confirmed.gateway.enabled {
                install_fail_closed_from_config(
                    &confirmed.gateway,
                    confirmed.epoch.wrapping_add(1).max(1),
                )?;
            } else {
                let _ = delete_surge_gateway_table();
                let _ = remove_gateway_routing_all();
            }
        } else {
            let _ = delete_surge_gateway_table();
            let _ = remove_gateway_routing_all();
        }
    }
    println!("ok");
    Ok(())
}

fn run_gateway_recover(paths: &NetdPaths, args: &[String]) -> Result<()> {
    let mut disable_gateway = false;
    for arg in args {
        match arg.as_str() {
            "--disable" => disable_gateway = true,
            other => bail!("unknown argument '{other}'\n{GATEWAY_CLI_USAGE}"),
        }
    }

    let handled_by_daemon = match call_netd_if_reachable(
        &paths.socket,
        &NetdRequest::EmergencyRecover { disable_gateway },
    )? {
        Some(NetdReply::Ok { .. }) => true,
        Some(NetdReply::Error { code, message }) => bail!("netd error ({code}): {message}"),
        Some(other) => bail!("unexpected reply from surge-netd: {other:?}"),
        None => false,
    };

    if !handled_by_daemon {
        // Offline emergency recovery when surge-netd is stopped/crashed.
        let platform = default_platform_hooks();
        let _ = platform.cleanup_local_tun(&paths.state_dir);

        if disable_gateway {
            let _ = delete_surge_gateway_table();
            let _ = remove_gateway_routing_all();
            if let Some(store) = StateStore::open(&paths.state_dir, false, true)? {
                let _lock = store.lock("netd.lock")?;
                store.clear_pending_trial()?;
                let mut confirmed = store.load_confirmed()?.unwrap_or_default();
                confirmed.gateway.enabled = false;
                confirmed.local_tun_enabled = false;
                confirmed.network_revision = confirmed.network_revision.saturating_add(1);
                store.save_confirmed(&confirmed)?;
            }
        } else if let Some(store) = StateStore::open(&paths.state_dir, false, true)? {
            let _lock = store.lock("netd.lock")?;
            store.clear_pending_trial()?;
            if let Some(confirmed) = store.load_confirmed()? {
                if confirmed.gateway.enabled {
                    let next_epoch = confirmed.epoch.wrapping_add(1).max(1);
                    install_fail_closed_from_config(&confirmed.gateway, next_epoch)?;
                }
            }
        }
    }

    // When running as root with `--disable`, restore original host sysctls (preserving ip_forward=1 if originally 1).
    if disable_gateway && unsafe { libc::geteuid() } == 0 {
        let _ = restore_gateway_sysctls(&paths.host_config)?;
    }

    println!("ok");
    Ok(())
}

/// Systemd `ExecStartPre=/usr/bin/surge-server netd-protect`:
/// Runs BEFORE `netd-sysctl apply` (as `surge-net` with `CAP_NET_ADMIN`).
/// Guarantees `table ip surge_gateway` (`fail_closed`) + table `20532` unreachable baseline
/// are installed BEFORE `net.ipv4.ip_forward = 1` is ever enabled.
pub fn run_netd_protect(args: &[OsString]) -> Result<()> {
    let (test_host_config, clean_args) = strip_test_host_config_flag(args)?;
    ensure!(clean_args.is_empty(), "Usage: surge-server netd-protect");
    let paths = NetdPaths::from_env_with_test_host_config(test_host_config)?;
    let host_cfg = load_gateway_host_config(&paths.host_config, false)?;

    let confirmed = StateStore::open(&paths.state_dir, false, true)?
        .and_then(|s| s.load_confirmed().ok().flatten());

    if let Some(state) = confirmed.filter(|s| s.gateway.enabled) {
        if let Some(ref host) = host_cfg {
            ensure!(
                host.allowed_lan_interfaces
                    .iter()
                    .any(|i| i == &state.gateway.lan_interface),
                "configured gateway LAN interface '{}' is not permitted by {}",
                state.gateway.lan_interface,
                paths.host_config.display()
            );
        }
        install_fail_closed_from_config(&state.gateway, state.epoch.wrapping_add(1).max(1))?;
        return Ok(());
    }

    // Fresh host with gateway-host.json configured before first WebUI/IPC gateway activation:
    // install minimal fail-closed skeleton table so `netd-sysctl apply` confirms protection exists.
    if let Some(host) = host_cfg {
        let lan_iface = host
            .primary_lan_interface
            .as_deref()
            .or_else(|| host.allowed_lan_interfaces.first().map(String::as_str))
            .context("gateway-host.json contains no allowed LAN interfaces")?;
        let resolved = resolve_lan_interface(lan_iface, None)?;
        let spec = NftGatewaySpec {
            mode: NftGatewayMode::FailClosed,
            epoch: 1,
            lan_interface: resolved.iface,
            gateway_ip: resolved.gateway_ip,
            lan_subnet: Some(resolved.lan_subnet),
            managed_clients: Vec::new(),
            bypass_destinations: Vec::new(),
            explicit_proxy_allowed: Vec::new(),
            dns_allowed: Vec::new(),
            webui_allowed: Vec::new(),
            ssh_ports: detect_ssh_ports(),
            dns_internal_port: crate::ipc::DEFAULT_GATEWAY_DNS_INTERNAL_PORT,
            fallback_dns_ip: None,
            webui_port: crate::ipc::DEFAULT_WEBUI_PORT,
            enforce_webui_acl: false,
            lan_explicit_ports: Vec::new(),
        };
        apply_gateway_ruleset(&spec)?;
    }

    Ok(())
}

/// Systemd `ExecStartPre=+/usr/bin/surge-server netd-sysctl apply` or `netd-sysctl restore`.
pub fn run_netd_sysctl(args: &[OsString]) -> Result<()> {
    let (test_host_config, clean_args) = strip_test_host_config_flag(args)?;
    let paths = NetdPaths::from_env_with_test_host_config(test_host_config)?;
    let str_args: Vec<String> = clean_args
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    match str_args.as_slice() {
        [cmd] if cmd == "apply" => apply_gateway_sysctls(&paths.host_config),
        [cmd] if cmd == "restore" => {
            let _ = restore_gateway_sysctls(&paths.host_config)?;
            Ok(())
        }
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!("{NETD_SYSCTL_USAGE}");
            Ok(())
        }
        _ => bail!("{NETD_SYSCTL_USAGE}"),
    }
}

/// Systemd `ExecStopPost=/usr/bin/surge-server netd-stop-guard`:
/// 1. Always cleans up M1 local TUN (`table 20530` + rules `32762-32765`).
/// 2. If gateway is enabled in confirmed config, forces `table ip surge_gateway` back to `FailClosed`
///    (revoking any `DirectFallback` SNAT/forward rules), removes `metric 10` proxy route while
///    preserving `unreachable default metric 32767` & rule `32751`, and flushes stale direct flows.
pub fn run_netd_stop_guard(args: &[OsString]) -> Result<()> {
    let (test_host_config, clean_args) = strip_test_host_config_flag(args)?;
    ensure!(clean_args.is_empty(), "Usage: surge-server netd-stop-guard");
    let paths = NetdPaths::from_env_with_test_host_config(test_host_config)?;

    let platform = default_platform_hooks();
    let _ = platform.cleanup_local_tun(&paths.state_dir);

    let store = StateStore::open(&paths.state_dir, false, true)?;
    let confirmed = store
        .as_ref()
        .and_then(|s| s.load_confirmed().ok().flatten());
    let has_pending_trial = store
        .as_ref()
        .and_then(|s| s.load_pending_trial().ok().flatten())
        .is_some();

    if let Some(state) = confirmed.filter(|s| s.gateway.enabled) {
        let next_epoch = state.epoch.wrapping_add(1).max(1);
        install_fail_closed_from_config(&state.gateway, next_epoch)?;
        if has_gateway_proxy_route() {
            let _ = remove_gateway_proxy_route();
        }
        let resolved_subnet = resolve_lan_interface(
            &state.gateway.lan_interface,
            state.gateway.gateway_ip.as_deref(),
        )
        .ok()
        .map(|r| r.lan_subnet);
        let managed =
            parse_ipv4_cidrs(&state.gateway.managed_clients, "managedClients").unwrap_or_default();
        let user_bypass =
            parse_ipv4_cidrs(&state.gateway.bypass_destinations, "bypassDestinations")
                .unwrap_or_default();
        let bypass = effective_bypass_destinations(resolved_subnet, &user_bypass);
        let dns_allowed = parse_ipv4_cidrs(&state.gateway.dns_allowed_cidrs, "dnsAllowedCidrs")
            .unwrap_or_default();
        let _ = flush_conntrack_flows(&FlushFilter {
            flush_stale_direct: true,
            purge_managed_non_current: false,
            managed_clients: managed,
            bypass_destinations: bypass,
            dns_allowed,
            gateway_ip: state
                .gateway
                .gateway_ip
                .as_deref()
                .and_then(|s| s.parse().ok()),
            keep_marks: Vec::new(),
        });
    } else if has_pending_trial
        || surge_gateway_table_exists().unwrap_or(false)
        || has_gateway_routing_residual()
    {
        // Confirmed gateway is disabled (or absent) but an unconfirmed `disabled -> enabled`
        // trial or residual table/routing survived a crash: clean up so clients & WebUI never lock out.
        let _ = delete_surge_gateway_table();
        let _ = remove_gateway_routing_all();
    }

    Ok(())
}

pub(crate) fn install_fail_closed_from_config(gw: &GatewayConfig, epoch: u32) -> Result<()> {
    let resolved = resolve_lan_interface(&gw.lan_interface, gw.gateway_ip.as_deref())?;
    let managed = parse_ipv4_cidrs(&gw.managed_clients, "managedClients")?;
    let bypass = parse_ipv4_cidrs(&gw.bypass_destinations, "bypassDestinations")?;
    let dns_allowed = if gw.dns_allowed_cidrs.is_empty() {
        managed.clone()
    } else {
        parse_ipv4_cidrs(&gw.dns_allowed_cidrs, "dnsAllowedCidrs")?
    };
    let webui_allowed = parse_ipv4_cidrs(&gw.webui_allowed_cidrs, "webuiAllowedCidrs")?;

    // Always install nftables FailClosed BEFORE policy routing so forwarding never opens unprotected.
    let spec = NftGatewaySpec {
        mode: NftGatewayMode::FailClosed,
        epoch,
        lan_interface: resolved.iface.clone(),
        gateway_ip: resolved.gateway_ip,
        lan_subnet: Some(resolved.lan_subnet),
        managed_clients: managed,
        bypass_destinations: bypass,
        explicit_proxy_allowed: Vec::new(),
        dns_allowed,
        webui_allowed,
        ssh_ports: detect_ssh_ports(),
        dns_internal_port: gw.dns_internal_port.max(1),
        fallback_dns_ip: None,
        webui_port: gw.webui_port,
        enforce_webui_acl: gw.webui_port > 0,
        lan_explicit_ports: Vec::new(),
    };
    apply_gateway_ruleset(&spec)?;
    install_gateway_baseline(&resolved.iface)?;
    let _ = remove_gateway_proxy_route();
    Ok(())
}

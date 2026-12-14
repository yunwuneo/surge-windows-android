#![cfg(target_os = "linux")]

use crate::ipc::{GatewayPhase, WatchdogSnapshot};
use crate::netd::dns::{probe_dns_tcp, probe_dns_udp};
use crate::netd::routing::{has_gateway_proxy_route, has_tun_up};
use chrono::Utc;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_millis(1_000);

#[derive(Debug, Clone)]
pub struct WatchdogProbeParams {
    pub process_alive: bool,
    pub controller_addr: String,
    pub controller_secret: String,
    pub mixed_port: u16,
    pub gateway_ip: Option<Ipv4Addr>,
    pub dns_internal_port: u16,
    pub dns_probe_domain: Option<String>,
    pub require_proxy_route: bool,
}

#[derive(Debug, Clone)]
pub struct WatchdogProbeOutcome {
    pub snapshot: WatchdogSnapshot,
    pub all_healthy: bool,
    pub hard_down: bool,
    pub failure_reason: Option<String>,
}

/// Execute one real watchdog health probe cycle (blocking network I/O; call via `spawn_blocking`
/// without holding the daemon state lock).
pub fn execute_watchdog_probe(params: &WatchdogProbeParams) -> WatchdogProbeOutcome {
    let checked_at = Some(Utc::now().to_rfc3339());
    let mut reasons = Vec::new();

    if !params.process_alive {
        reasons.push("sing-box 进程未运行".to_owned());
    }

    let tun_link_up = has_tun_up();
    let route_ok = if params.require_proxy_route {
        has_gateway_proxy_route()
    } else {
        true
    };
    let tun_up = tun_link_up && route_ok;
    if !tun_link_up {
        reasons.push("surgetun0 接口不存在或未 UP".to_owned());
    } else if !route_ok {
        reasons.push("路由表 20532 缺少 metric 10 surgetun0 路由".to_owned());
    }

    let hard_down = !params.process_alive || !tun_link_up;
    if hard_down {
        let reason = Some(reasons.join("；"));
        return WatchdogProbeOutcome {
            snapshot: WatchdogSnapshot {
                last_check_at: checked_at,
                process_alive: params.process_alive,
                tun_up,
                controller_ok: false,
                socks_probe_ok: false,
                dns_udp_probe_ok: false,
                dns_tcp_probe_ok: false,
                consecutive_failures: 0,
                consecutive_successes: 0,
                last_failure_reason: reason.clone(),
            },
            all_healthy: false,
            hard_down: true,
            failure_reason: reason,
        };
    }

    let controller_ok = probe_clash_version(&params.controller_addr, &params.controller_secret);
    if !controller_ok {
        reasons.push(format!(
            "Clash API {}/version 健康检查失败",
            params.controller_addr
        ));
    }

    let socks_probe_ok = probe_socks5_handshake(params.mixed_port);
    if !socks_probe_ok {
        reasons.push(format!(
            "本机代理端口 127.0.0.1:{} SOCKS5 握手失败",
            params.mixed_port
        ));
    }

    let (dns_udp_probe_ok, dns_tcp_probe_ok) = if let Some(gw_ip) = params.gateway_ip {
        let target = SocketAddr::from((gw_ip, params.dns_internal_port));
        let udp = probe_dns_udp(target, params.dns_probe_domain.as_deref(), PROBE_TIMEOUT);
        if let Err(err) = &udp {
            reasons.push(format!("网关 DNS UDP 探测 ({target}) 失败: {err:#}"));
        }
        let tcp = probe_dns_tcp(target, params.dns_probe_domain.as_deref(), PROBE_TIMEOUT);
        if let Err(err) = &tcp {
            reasons.push(format!("网关 DNS TCP 探测 ({target}) 失败: {err:#}"));
        }
        (udp.is_ok(), tcp.is_ok())
    } else {
        reasons.push("未解析到网关 LAN IPv4 地址，无法执行 DNS 探测".to_owned());
        (false, false)
    };

    let all_healthy = params.process_alive
        && tun_up
        && controller_ok
        && socks_probe_ok
        && dns_udp_probe_ok
        && dns_tcp_probe_ok;
    let failure_reason = if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("；"))
    };

    WatchdogProbeOutcome {
        snapshot: WatchdogSnapshot {
            last_check_at: checked_at,
            process_alive: params.process_alive,
            tun_up,
            controller_ok,
            socks_probe_ok,
            dns_udp_probe_ok,
            dns_tcp_probe_ok,
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_failure_reason: failure_reason.clone(),
        },
        all_healthy,
        hard_down: false,
        failure_reason,
    }
}

pub fn probe_clash_version(controller_addr: &str, secret: &str) -> bool {
    #[derive(Deserialize)]
    struct VersionReply {
        version: String,
    }
    let Ok(addr) = controller_addr.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));

    let req = format!(
        "GET /version HTTP/1.1\r\nHost: {controller_addr}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    while raw.len() < 4096 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(4096 - raw.len());
                raw.extend_from_slice(&buf[..take]);
            }
            Err(_) => break,
        }
    }

    let Ok(text) = std::str::from_utf8(&raw) else {
        return false;
    };
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let status_ok = head
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200"));
    if !status_ok {
        return false;
    }
    let body = body.trim();
    // Handle optional chunked transfer-encoding if Clash API ever chunks a small JSON reply.
    let json_slice = if let Some(start) = body.find('{') {
        if let Some(end) = body.rfind('}') {
            &body[start..=end]
        } else {
            body
        }
    } else {
        body
    };
    serde_json::from_str::<VersionReply>(json_slice)
        .is_ok_and(|v| v.version.starts_with("sing-box"))
}

pub fn probe_socks5_handshake(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));
    // SOCKS5 client greeting: version=5, nmethods=1, method=0 (NO AUTH)
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    if stream.read_exact(&mut reply).is_err() {
        return false;
    }
    reply == [0x05, 0x00]
}

pub fn phase_needs_watchdog(phase: GatewayPhase) -> bool {
    matches!(
        phase,
        GatewayPhase::InitializingFailClosed
            | GatewayPhase::ProxyActive
            | GatewayPhase::DegradedFailClosed
            | GatewayPhase::DirectFallback
    )
}

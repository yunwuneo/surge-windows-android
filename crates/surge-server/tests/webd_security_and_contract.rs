#![cfg(target_os = "linux")]

use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::StreamExt;
use rcgen::{CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::header::{HeaderMap, HeaderValue, COOKIE, ORIGIN};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::TcpListener as StdTcpListener;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{broadcast, Mutex};

// Wire-compatible subset of `crates/surge-server/src/ipc.rs` for the in-process mock `netd`.
const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

async fn read_ipc_frame(stream: &mut UnixStream) -> std::io::Result<Value> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!((1..=MAX_IPC_FRAME_BYTES).contains(&len));
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body).expect("valid IPC JSON"))
}

async fn write_ipc_frame(stream: &mut UnixStream, value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).expect("serialize IPC JSON");
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

struct MockNetdState {
    network_revision: u64,
    data_plane_state: String,
    ipv4_gateway_state: String,
    phase: String,
    ipv6_coverage: String,
    takeover_status: String,
    local_tun_enabled: bool,
    config: Value,
    explicit_proxy: Value,
    pending_trial: Option<Value>,
    pending_candidate: Option<Value>,
    active_fallback: Option<Value>,
    fallback_history: Vec<Value>,
    trap_proxy_port: u16,
    trial_seq: u64,
}

impl MockNetdState {
    fn new(trap_proxy_port: u16) -> Self {
        Self {
            network_revision: 1,
            data_plane_state: "stopped".to_owned(),
            ipv4_gateway_state: "disabled".to_owned(),
            phase: "disabled".to_owned(),
            ipv6_coverage: "unverified".to_owned(),
            takeover_status: "disabled".to_owned(),
            local_tun_enabled: false,
            config: json!({
                "enabled": false,
                "lanInterface": "eth0",
                "gatewayIp": "192.168.1.2",
                "upstreamRouterIp": "192.168.1.1",
                "managedClients": ["192.168.1.100/32"],
                "bypassDestinations": [],
                "dnsAllowedCidrs": ["192.168.1.0/24"],
                "dnsInternalPort": 1053,
                "failurePolicy": "fail_closed",
                "fallbackDns": "223.5.5.5",
                "dnsProbeDomain": null,
                "watchdogIntervalMs": 3000,
                "watchdogFailureThreshold": 3,
                "watchdogRecoveryThreshold": 3,
                "webuiPort": 8443,
                "webuiAllowedCidrs": ["192.168.1.0/24"]
            }),
            explicit_proxy: json!({
                "lanEnabled": false,
                "listenInterface": null,
                "listenIp": null,
                "httpPort": 6152,
                "socksPort": 6153,
                "allowedCidrs": []
            }),
            pending_trial: None,
            pending_candidate: None,
            active_fallback: None,
            fallback_history: Vec::new(),
            trap_proxy_port,
            trial_seq: 0,
        }
    }

    fn status_json(&self) -> Value {
        json!({
            "dataPlaneState": self.data_plane_state,
            "ipv4GatewayState": self.ipv4_gateway_state,
            "phase": self.phase,
            "ipv6Coverage": self.ipv6_coverage,
            "takeoverStatus": self.takeover_status,
            "localTunEnabled": self.local_tun_enabled,
            "gatewayHostReady": true,
            "localTunCapable": true,
            "kernelVersion": "1.14.7",
            "kernelVerified": true,
            "kernelPid": if self.data_plane_state == "running" { json!(4242) } else { Value::Null },
            "internalFetchPort": self.trap_proxy_port,
            "activeEpoch": 1,
            "lastError": Value::Null,
            "pendingTrial": self.pending_trial,
            "activeFallback": self.active_fallback,
            "fallbackHistory": self.fallback_history,
            "watchdog": {
                "lastCheckAt": Utc::now().to_rfc3339(),
                "processAlive": self.data_plane_state == "running",
                "tunUp": self.local_tun_enabled,
                "controllerOk": true,
                "socksProbeOk": true,
                "dnsUdpProbeOk": true,
                "dnsTcpProbeOk": true,
                "consecutiveFailures": 0,
                "consecutiveSuccesses": 3,
                "lastFailureReason": Value::Null
            },
            "ipv6Report": {
                "coverage": self.ipv6_coverage,
                "takeoverStatus": self.takeover_status,
                "hasLanDefaultRoute": false,
                "lanGlobalAddresses": [],
                "bypassPeers": [],
                "confirmedIpv4Only": self.ipv6_coverage == "ipv4_only_confirmed",
                "checkedAt": Utc::now().to_rfc3339()
            },
            "config": self.config,
            "explicitProxy": self.explicit_proxy,
            "networkRevision": self.network_revision
        })
    }
}

struct MockNetd {
    socket_path: PathBuf,
    _events_tx: broadcast::Sender<Value>,
    task: tokio::task::JoinHandle<()>,
    trap_hits: Arc<AtomicUsize>,
    trap_requests: Arc<Mutex<Vec<String>>>,
    trap_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockNetd {
    fn drop(&mut self) {
        self.task.abort();
        self.trap_task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[derive(Clone, Copy)]
enum MockProxyMode {
    AlwaysBadGateway,
    SsrfRegressionSuite,
}

impl MockNetd {
    async fn start_custom(
        socket_path: PathBuf,
        webui_port: u16,
        explicit_http_port: u16,
        gateway_ip: &str,
        proxy_mode: MockProxyMode,
    ) -> Self {
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap_listener.local_addr().unwrap().port();
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let trap_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let trap_hits_clone = Arc::clone(&trap_hits);
        let trap_reqs_clone = Arc::clone(&trap_requests);
        let trap_task = tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = trap_listener.accept().await {
                    trap_hits_clone.fetch_add(1, Ordering::SeqCst);
                    let reqs = Arc::clone(&trap_reqs_clone);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let first_line = req_text.lines().next().unwrap_or("").to_owned();
                        reqs.lock().await.push(first_line.clone());

                        let resp: &[u8] = match proxy_mode {
                            MockProxyMode::AlwaysBadGateway => {
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            }
                            MockProxyMode::SsrfRegressionSuite => {
                                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                                if target.starts_with("http://sub-ok.invalid:443/")
                                    || target.starts_with("http://sub-ok.invalid:8080/")
                                {
                                    let body = "[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n";
                                    let wire = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                    let _ = stream.write_all(wire.as_bytes()).await;
                                    return;
                                } else if target.starts_with("http://redir-lan.invalid/") {
                                    b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/secret.conf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else if target.starts_with("http://redir-loop.invalid/") {
                                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:443/api/v1/status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else if target.starts_with("http://redir-meta.invalid/") {
                                    b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else if target.starts_with("http://redir-host.invalid/") {
                                    b"HTTP/1.1 302 Found\r\nLocation: http://93.184.216.34/secret.conf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else if target.starts_with("http://redir-host-mapped.invalid/") {
                                    b"HTTP/1.1 302 Found\r\nLocation: http://[::ffff:93.184.216.34]:443/secret.conf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else {
                                    // Simulates sing-box `internal-fetch-in` rejecting a domain
                                    // that resolves to the host's public IP via `fetch_blocked_cidrs`.
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                }
                            }
                        };
                        let _ = stream.write_all(resp).await;
                    });
                }
            }
        });

        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).unwrap();
        let mut init_state = MockNetdState::new(trap_port);
        init_state.config["webuiPort"] = json!(webui_port);
        init_state.config["gatewayIp"] = json!(gateway_ip);
        init_state.explicit_proxy["httpPort"] = json!(explicit_http_port);
        let state = Arc::new(Mutex::new(init_state));
        let (events_tx, _) = broadcast::channel::<Value>(64);
        let events_tx_clone = events_tx.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state);
                let events_tx = events_tx_clone.clone();
                tokio::spawn(async move {
                    let Ok(req) = read_ipc_frame(&mut stream).await else {
                        return;
                    };
                    let cmd = req["command"].as_str().unwrap_or("");
                    if cmd == "subscribe_events" {
                        let _ =
                            write_ipc_frame(&mut stream, &json!({ "result": "subscribed" })).await;
                        let mut rx = events_tx.subscribe();
                        while let Ok(ev) = rx.recv().await {
                            if write_ipc_frame(&mut stream, &ev).await.is_err() {
                                break;
                            }
                        }
                        return;
                    }

                    let reply = {
                        let mut st = state.lock().await;
                        match cmd {
                            "get_status" => {
                                json!({ "result": "status", "status": st.status_json() })
                            }
                            "get_diagnostics" => json!({
                                "result": "diagnostics",
                                "diagnostics": {
                                    "interfaces": [{
                                        "name": "eth0",
                                        "isUp": true,
                                        "mac": "02:00:00:00:00:01",
                                        "ipv4Addresses": ["192.168.1.2/24"],
                                        "ipv6Addresses": [],
                                        "defaultGatewayIpv4": "192.168.1.1",
                                        "isAllowedGatewayIface": true
                                    }],
                                    "port53Check": {
                                        "conflict": false,
                                        "loopbackResolverDetected": true,
                                        "listeners": ["127.0.0.53:53"],
                                        "internalPortFree": true,
                                        "detail": "ok"
                                    },
                                    "sysctlStatus": {
                                        "ipForward": 1,
                                        "allSendRedirects": 0,
                                        "lanSendRedirects": 0,
                                        "allAcceptRedirects": 0,
                                        "lanAcceptRedirects": 0,
                                        "allRpFilter": 2,
                                        "lanRpFilter": 2,
                                        "tunRpFilter": 2,
                                        "ready": true
                                    },
                                    "firewallWarnings": [],
                                    "ipv6Check": {
                                        "coverage": st.ipv6_coverage,
                                        "takeoverStatus": st.takeover_status,
                                        "hasLanDefaultRoute": false,
                                        "lanGlobalAddresses": [],
                                        "bypassPeers": [],
                                        "confirmedIpv4Only": false,
                                        "checkedAt": Utc::now().to_rfc3339()
                                    },
                                    "watchdogHistory": [],
                                    "recoveryGuide": ["sudo surge-server gateway recover"]
                                }
                            }),
                            "check_data_plane" => json!({
                                "result": "check_result",
                                "valid": true,
                                "errors": [],
                                "warnings": []
                            }),
                            "apply_data_plane" => {
                                st.data_plane_state = "running".to_owned();
                                let status = st.status_json();
                                let _ = events_tx.send(json!({
                                    "event": "gateway_state_changed",
                                    "status": status
                                }));
                                json!({
                                    "result": "data_plane_applied",
                                    "status": status,
                                    "warnings": [],
                                    "internal_fetch": {
                                        "port": st.trap_proxy_port,
                                        "username": "fetch-user",
                                        "password": "fetch-password"
                                    }
                                })
                            }
                            "stop_data_plane" => {
                                st.data_plane_state = "stopped".to_owned();
                                let status = st.status_json();
                                json!({
                                    "result": "ok",
                                    "message": "stopped",
                                    "status": status
                                })
                            }
                            "set_local_tun" => {
                                st.local_tun_enabled = req["enabled"].as_bool().unwrap_or(false);
                                st.network_revision += 1;
                                let status = st.status_json();
                                let _ = events_tx.send(json!({
                                    "event": "gateway_state_changed",
                                    "status": status
                                }));
                                json!({ "result": "status", "status": status })
                            }
                            "set_explicit_proxy" => {
                                st.explicit_proxy = req["config"].clone();
                                st.network_revision += 1;
                                let status = st.status_json();
                                json!({ "result": "status", "status": status })
                            }
                            "preflight_gateway" => json!({
                                "result": "preflight",
                                "report": {
                                    "ok": true,
                                    "checks": [{
                                        "id": "port53",
                                        "label": "DNS 53 端口检查",
                                        "status": "pass",
                                        "detail": "无端口冲突",
                                        "remediation": Value::Null
                                    }],
                                    "warnings": [],
                                    "errors": []
                                }
                            }),
                            "begin_network_trial" => {
                                st.trial_seq += 1;
                                let ttl = req["ttl_secs"].as_u64().unwrap_or(60);
                                let now = Utc::now();
                                let expires = now + ChronoDuration::seconds(ttl as i64);
                                let trial = json!({
                                    "trialId": format!("trial-{}", st.trial_seq),
                                    "startedAt": now.to_rfc3339(),
                                    "expiresAt": expires.to_rfc3339(),
                                    "deadlineEpochMs": expires.timestamp_millis(),
                                    "remainingSecs": ttl,
                                    "totalSecs": ttl,
                                    "summary": req["candidate"]["summary"].as_str().unwrap_or("network change")
                                });
                                st.pending_candidate = Some(req["candidate"].clone());
                                st.pending_trial = Some(trial.clone());
                                let status = st.status_json();
                                let _ = events_tx.send(json!({
                                    "event": "trial_tick",
                                    "trial": trial
                                }));
                                json!({
                                    "result": "trial_started",
                                    "trial": trial,
                                    "status": status
                                })
                            }
                            "confirm_network_trial" => {
                                let tid = req["trial_id"].as_str().unwrap_or("");
                                let matches_trial = st
                                    .pending_trial
                                    .as_ref()
                                    .and_then(|t| t["trialId"].as_str())
                                    == Some(tid);
                                if !matches_trial {
                                    json!({
                                        "result": "error",
                                        "code": "trial_mismatch",
                                        "message": "trialId 不匹配"
                                    })
                                } else {
                                    if let Some(cand) = st.pending_candidate.take() {
                                        if let Some(gw) =
                                            cand.get("gateway").filter(|v| !v.is_null())
                                        {
                                            st.config = gw.clone();
                                            if gw["enabled"].as_bool() == Some(true) {
                                                st.ipv4_gateway_state = "proxy_active".to_owned();
                                                st.phase = "proxy_active".to_owned();
                                                st.takeover_status = "partial_takeover".to_owned();
                                            }
                                        }
                                        if let Some(ep) =
                                            cand.get("explicitProxy").filter(|v| !v.is_null())
                                        {
                                            st.explicit_proxy = ep.clone();
                                        }
                                        if let Some(cidrs) =
                                            cand.get("webuiAllowedCidrs").filter(|v| !v.is_null())
                                        {
                                            st.config["webuiAllowedCidrs"] = cidrs.clone();
                                        }
                                    }
                                    st.pending_trial = None;
                                    st.network_revision += 1;
                                    let status = st.status_json();
                                    let _ = events_tx.send(json!({
                                        "event": "gateway_state_changed",
                                        "status": status
                                    }));
                                    json!({
                                        "result": "trial_resolved",
                                        "confirmed": true,
                                        "rolled_back": false,
                                        "status": status
                                    })
                                }
                            }
                            "rollback_network_trial" => {
                                st.pending_trial = None;
                                st.pending_candidate = None;
                                let status = st.status_json();
                                json!({
                                    "result": "trial_resolved",
                                    "confirmed": false,
                                    "rolled_back": true,
                                    "status": status
                                })
                            }
                            "set_fallback_override" => {
                                let action = req["action"]["action"].as_str().unwrap_or("");
                                if action == "activate_direct" {
                                    st.ipv4_gateway_state = "direct_fallback".to_owned();
                                    st.phase = "direct_fallback".to_owned();
                                    let rec = json!({
                                        "id": "fb-1",
                                        "startedAt": Utc::now().to_rfc3339(),
                                        "endedAt": Value::Null,
                                        "reason": "manual override",
                                        "fallbackDns": req["action"]["fallbackDns"],
                                        "manualOverride": true
                                    });
                                    st.active_fallback = Some(rec.clone());
                                    st.fallback_history.push(rec);
                                } else {
                                    st.ipv4_gateway_state = "fail_closed".to_owned();
                                    st.phase = "degraded_fail_closed".to_owned();
                                    st.active_fallback = None;
                                }
                                let status = st.status_json();
                                json!({ "result": "status", "status": status })
                            }
                            "set_ipv6_confirmation" => {
                                let confirmed =
                                    req["confirmed_ipv4_only"].as_bool().unwrap_or(false);
                                if confirmed {
                                    st.ipv6_coverage = "ipv4_only_confirmed".to_owned();
                                    st.takeover_status = "ipv4_only_protected".to_owned();
                                } else {
                                    st.ipv6_coverage = "unverified".to_owned();
                                    st.takeover_status = "partial_takeover".to_owned();
                                }
                                let status = st.status_json();
                                json!({ "result": "status", "status": status })
                            }
                            other => json!({
                                "result": "error",
                                "code": "unsupported",
                                "message": format!("unsupported mock command: {other}")
                            }),
                        }
                    };
                    let _ = write_ipc_frame(&mut stream, &reply).await;
                });
            }
        });

        Self {
            socket_path,
            _events_tx: events_tx,
            task,
            trap_hits,
            trap_requests,
            trap_task,
        }
    }
}

struct WebdHarness {
    _tmp: tempfile::TempDir,
    state_dir: PathBuf,
    port: u16,
    base_url: String,
    child: Child,
    _mock_netd: Option<MockNetd>,
    trap_hits: Option<Arc<AtomicUsize>>,
    trap_requests: Option<Arc<Mutex<Vec<String>>>>,
}

impl Drop for WebdHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl WebdHarness {
    async fn start(with_netd: bool, sse_buffer: usize) -> Self {
        Self::start_with_mock(
            with_netd.then_some((8443, 6152, "192.168.1.2", MockProxyMode::AlwaysBadGateway)),
            sse_buffer,
        )
        .await
    }

    async fn start_with_mock(
        mock_cfg: Option<(u16, u16, &str, MockProxyMode)>,
        sse_buffer: usize,
    ) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        let webui_dir = tmp.path().join("webui");
        std::fs::create_dir_all(webui_dir.join("assets")).unwrap();
        std::fs::write(
            webui_dir.join("index.html"),
            "<!doctype html><title>Surge</title>",
        )
        .unwrap();
        std::fs::write(webui_dir.join("assets/main.js"), "console.log('ok');").unwrap();

        let socket_path = tmp.path().join("netd.sock");
        let (mock_netd, trap_hits, trap_requests) = if let Some((wp, ep, gw_ip, mode)) = mock_cfg {
            let m = MockNetd::start_custom(socket_path.clone(), wp, ep, gw_ip, mode).await;
            let hits = Arc::clone(&m.trap_hits);
            let reqs = Arc::clone(&m.trap_requests);
            (Some(m), Some(hits), Some(reqs))
        } else {
            (None, None, None)
        };

        let free_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = free_listener.local_addr().unwrap().port();
        drop(free_listener);

        let ctrl_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        drop(ctrl_listener);

        let bin = env!("CARGO_BIN_EXE_surge-server");
        let child = Command::new(bin)
            .args([
                "webd",
                "--listen",
                &format!("127.0.0.1:{port}"),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--runtime-dir",
                runtime_dir.to_str().unwrap(),
                "--netd-socket",
                socket_path.to_str().unwrap(),
                "--webui-dir",
                webui_dir.to_str().unwrap(),
                "--controller-addr",
                &format!("127.0.0.1:{ctrl_port}"),
            ])
            .env("SURGE_WEBD_SSE_BUFFER", sse_buffer.to_string())
            .env("SURGE_WEBD_SSE_HEARTBEAT_SECS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn surge-server webd");

        let base_url = format!("https://127.0.0.1:{port}");
        let client = build_client();
        let mut child = child;
        let mut last_err = String::new();
        for _ in 0..80 {
            if let Ok(Some(exit)) = child.try_wait() {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
                }
                panic!("surge-server webd exited early with {exit}; stderr:\n{stderr}");
            }
            match client
                .get(format!("{base_url}/api/v1/auth/status"))
                .send()
                .await
            {
                Ok(resp) if resp.status() == StatusCode::OK => {
                    return Self {
                        _tmp: tmp,
                        state_dir,
                        port,
                        base_url,
                        child,
                        _mock_netd: mock_netd,
                        trap_hits,
                        trap_requests,
                    };
                }
                Ok(resp) => {
                    last_err = format!("HTTP {} body={:?}", resp.status(), resp.text().await);
                }
                Err(err) => {
                    last_err = format!("{err:?}");
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = child.kill();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
        }
        panic!(
            "surge-server webd did not become ready on {base_url}; last_err={last_err}; stderr:\n{stderr}"
        );
    }

    fn run_web_cli(&self, args: &[&str]) -> std::process::Output {
        let bin = env!("CARGO_BIN_EXE_surge-server");
        let mut cmd = Command::new(bin);
        cmd.arg("web");
        cmd.args(args);
        cmd.args(["--state-dir", self.state_dir.to_str().unwrap()]);
        cmd.output().expect("failed to execute surge-server web")
    }

    async fn setup_admin(&self, client: &Client, password: &str) -> (String, String) {
        let out = self.run_web_cli(&["bootstrap-token"]);
        assert!(
            out.status.success(),
            "bootstrap-token failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let resp = client
            .post(format!("{}/api/v1/auth/setup", self.base_url))
            .json(&json!({ "bootstrapToken": token, "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = extract_cookie_pair(resp.headers());
        let body: Value = resp.json().await.unwrap();
        let csrf = body["csrfToken"].as_str().unwrap().to_owned();
        (cookie, csrf)
    }

    async fn login(&self, client: &Client, password: &str) -> (String, String) {
        let resp = client
            .post(format!("{}/api/v1/auth/login", self.base_url))
            .json(&json!({ "password": password }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = extract_cookie_pair(resp.headers());
        let body: Value = resp.json().await.unwrap();
        let csrf = body["csrfToken"].as_str().unwrap().to_owned();
        (cookie, csrf)
    }
}

fn build_client() -> Client {
    Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap()
}

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    let raw = headers
        .get(reqwest::header::SET_COOKIE)
        .expect("Set-Cookie header missing")
        .to_str()
        .unwrap();
    raw.split(';').next().unwrap().trim().to_owned()
}

fn authed_headers(cookie: &str, csrf: Option<&str>) -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(COOKIE, HeaderValue::from_str(cookie).unwrap());
    if let Some(token) = csrf {
        map.insert("x-surge-csrf", HeaderValue::from_str(token).unwrap());
    }
    map
}

/// Captures the server leaf certificate SHA-256 fingerprint over a real TLS handshake.
async fn fetch_server_tls_fingerprint(port: u16) -> String {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct CaptureVerifier(Arc<std::sync::Mutex<Option<String>>>);

    impl ServerCertVerifier for CaptureVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            let fp: String = Sha256::digest(end_entity.as_ref())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            *self.0.lock().unwrap() = Some(fp);
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ED25519,
            ]
        }
    }

    let captured = Arc::new(std::sync::Mutex::new(None));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier(Arc::clone(&captured))))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let _tls = connector.connect(sni, tcp).await.unwrap();
    let fp = captured.lock().unwrap().clone().unwrap();
    fp
}

/// Sends a raw HTTP/1.1 request over TLS so we can test arbitrary forged `Host` headers.
async fn raw_tls_http1_status(port: u16, raw_request: &str) -> (u16, String) {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;
    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::ED25519,
            ]
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(raw_request.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tls.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let status: u16 = text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[tokio::test]
async fn unauthenticated_access_bootstrap_setup_cookie_and_static_assets() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();

    // 1. Public auth/status returns 200 with security & no-store headers
    let status_resp = client
        .get(format!("{}/api/v1/auth/status", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        status_resp.headers().get("x-frame-options").unwrap(),
        "DENY"
    );
    assert_eq!(
        status_resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert!(status_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert!(status_resp
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let auth_status_text = status_resp.text().await.unwrap();
    assert!(
        !auth_status_text.contains(h.state_dir.to_str().unwrap()),
        "/auth/status leaked state_dir: {auth_status_text}"
    );
    assert!(!auth_status_text.contains("PRIVATE KEY"));
    let auth_status: Value = serde_json::from_str(&auth_status_text).unwrap();
    assert_eq!(auth_status["initialized"], false);
    assert_eq!(auth_status["authenticated"], false);
    assert_eq!(auth_status["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(auth_status["tlsSelfSigned"], true);
    let status_fp = auth_status["tlsFingerprint"]
        .as_str()
        .expect("tlsFingerprint missing from /api/v1/auth/status");
    assert_eq!(status_fp.len(), 64);
    assert!(auth_status.get("hostname").is_some());

    // 2. All protected endpoints & /api/v1/events reject unauthenticated access with 401 + no-store
    for (method, path) in [
        ("GET", "/api/v1/status"),
        ("GET", "/api/v1/capabilities"),
        ("GET", "/api/v1/telemetry"),
        ("GET", "/api/v1/profiles"),
        ("GET", "/api/v1/profiles/active"),
        ("GET", "/api/v1/modules"),
        ("GET", "/api/v1/resources"),
        ("GET", "/api/v1/mitm/ca"),
        ("GET", "/api/v1/mitm/ca/pem"),
        ("GET", "/api/v1/gateway"),
        ("GET", "/api/v1/server/tls"),
        ("GET", "/api/v1/server/preferences"),
        ("GET", "/api/v1/events"),
        ("POST", "/api/v1/engine/start"),
    ] {
        let req = match method {
            "POST" => client.post(format!("{}{path}", h.base_url)),
            _ => client.get(format!("{}{path}", h.base_url)),
        };
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        assert!(
            resp.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("no-store"),
            "{method} {path} must return Cache-Control: no-store"
        );
    }

    // 3. Bootstrap CLI + setup validation (wrong token -> 403, weak password -> 400, ok -> 200, replay -> 409)
    let out = h.run_web_cli(&["bootstrap-token"]);
    assert!(out.status.success());
    let token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    let bootstrap_path = h.state_dir.join("bootstrap.json");
    assert_eq!(
        std::fs::metadata(&bootstrap_path).unwrap().mode() & 0o777,
        0o600
    );
    assert!(!std::fs::read_to_string(&bootstrap_path)
        .unwrap()
        .contains(&token));

    let bad_tok = client
        .post(format!("{}/api/v1/auth/setup", h.base_url))
        .json(&json!({ "bootstrapToken": "0000000000000000", "password": "ValidPassword1234!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::FORBIDDEN);

    let weak_pw = client
        .post(format!("{}/api/v1/auth/setup", h.base_url))
        .json(&json!({ "bootstrapToken": token, "password": "short" }))
        .send()
        .await
        .unwrap();
    assert_eq!(weak_pw.status(), StatusCode::BAD_REQUEST);

    let ok_setup = client
        .post(format!("{}/api/v1/auth/setup", h.base_url))
        .json(&json!({ "bootstrapToken": token, "password": "StrongAdminPassword!1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_setup.status(), StatusCode::OK);
    let set_cookie = ok_setup
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.starts_with("__Host-surge_session="));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(!bootstrap_path.exists());
    assert_eq!(
        std::fs::metadata(h.state_dir.join("auth.json"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );

    // Replay setup -> permanently 409 Conflict
    let replay = client
        .post(format!("{}/api/v1/auth/setup", h.base_url))
        .json(&json!({ "bootstrapToken": token, "password": "StrongAdminPassword!1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);

    // 4. Verify TLS cert isolation, permissions, leaf CA=false, and CLI cert-info
    let cert_path = h.state_dir.join("tls/mgmt-cert.pem");
    let key_path = h.state_dir.join("tls/mgmt-key.pem");
    assert_eq!(std::fs::metadata(&cert_path).unwrap().mode() & 0o777, 0o644);
    assert_eq!(std::fs::metadata(&key_path).unwrap().mode() & 0o777, 0o600);
    let cert_info_out = h.run_web_cli(&["cert-info", "--json"]);
    assert!(cert_info_out.status.success());
    let cert_info: Value = serde_json::from_slice(&cert_info_out.stdout).unwrap();
    let live_fp = fetch_server_tls_fingerprint(h.port).await;
    assert_eq!(cert_info["sha256Fingerprint"].as_str().unwrap(), live_fp);
    assert_eq!(status_fp, live_fp);

    // 5. Static WebUI serving rules
    let asset = client
        .get(format!("{}/assets/main.js", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(
        asset.headers().get("cache-control").unwrap(),
        "public, max-age=31536000, immutable"
    );

    let spa = client
        .get(format!("{}/settings/gateway", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(spa.status(), StatusCode::OK);
    assert_eq!(spa.headers().get("cache-control").unwrap(), "no-cache");
    assert!(spa.text().await.unwrap().contains("<title>Surge</title>"));

    let unknown_api = client
        .get(format!("{}/api/unknown-v0", h.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_api.status(), StatusCode::NOT_FOUND);
    assert!(unknown_api
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("application/json"));
}

#[tokio::test]
async fn host_origin_sec_fetch_site_csrf_and_sse_query_guards() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();
    let (cookie, csrf) = h.setup_admin(&client, "StrongAdminPassword!2").await;

    // 1. Forged Host header (DNS rebinding) -> 421 Misdirected Request
    let (status, _) = raw_tls_http1_status(
        h.port,
        &format!(
            "GET /api/v1/auth/status HTTP/1.1\r\nHost: evil-rebind.example:{}\r\nConnection: close\r\n\r\n",
            h.port
        ),
    )
    .await;
    assert_eq!(status, 421);

    // 2. Cross-origin Origin on write -> 403
    let cross_write = client
        .post(format!("{}/api/v1/status/clear-error", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .header(ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_write.status(), StatusCode::FORBIDDEN);

    // 3. Sec-Fetch-Site: cross-site on write & SSE -> 403
    let cross_sfs_write = client
        .post(format!("{}/api/v1/status/clear-error", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_sfs_write.status(), StatusCode::FORBIDDEN);

    let cross_sfs_sse = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie, None))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_sfs_sse.status(), StatusCode::FORBIDDEN);

    let cross_origin_sse = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie, None))
        .header(ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin_sse.status(), StatusCode::FORBIDDEN);

    // 4. Missing or wrong X-Surge-Csrf on write -> 403
    let no_csrf = client
        .post(format!("{}/api/v1/status/clear-error", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let bad_csrf = client
        .post(format!("{}/api/v1/status/clear-error", h.base_url))
        .headers(authed_headers(&cookie, Some("wrong-csrf-token")))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // 5. SSE query-string token rejected (403)
    let raw_session_val = cookie.split_once('=').unwrap().1;
    let query_sse = client
        .get(format!(
            "{}/api/v1/events?token={raw_session_val}",
            h.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(query_sse.status(), StatusCode::FORBIDDEN);

    let query_sse_with_cookie = client
        .get(format!(
            "{}/api/v1/events?session={raw_session_val}",
            h.base_url
        ))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap();
    assert_eq!(query_sse_with_cookie.status(), StatusCode::FORBIDDEN);

    // 6. Same-origin + valid CSRF succeeds
    let ok = client
        .post(format!("{}/api/v1/status/clear-error", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .header(ORIGIN, &h.base_url)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn logout_password_change_and_logout_all_revoke_sessions_and_close_sse() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();
    let (cookie1, csrf1) = h.setup_admin(&client, "InitialAdminPass!12").await;

    // 1. Open SSE stream on session 1, logout, verify stream closes immediately and API returns 401
    let sse1 = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie1, None))
        .send()
        .await
        .unwrap();
    assert_eq!(sse1.status(), StatusCode::OK);
    let mut stream1 = sse1.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(3), stream1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("connected"));

    let logout = client
        .post(format!("{}/api/v1/auth/logout", h.base_url))
        .headers(authed_headers(&cookie1, Some(&csrf1)))
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::OK);

    // SSE stream must close promptly
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(chunk) = stream1.next().await {
            if chunk.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "SSE stream did not close on logout");

    let after_logout = client
        .get(format!("{}/api/v1/status", h.base_url))
        .headers(authed_headers(&cookie1, None))
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    // 2. Login again, open SSE stream, change password -> stream closes & cookie returns 401
    let (cookie2, csrf2) = h.login(&client, "InitialAdminPass!12").await;
    let sse2 = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie2, None))
        .send()
        .await
        .unwrap();
    assert_eq!(sse2.status(), StatusCode::OK);
    let mut stream2 = sse2.bytes_stream();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream2.next())
        .await
        .unwrap();

    let chpw = client
        .post(format!("{}/api/v1/auth/password", h.base_url))
        .headers(authed_headers(&cookie2, Some(&csrf2)))
        .json(&json!({
            "currentPassword": "InitialAdminPass!12",
            "newPassword": "RotatedAdminPass!99"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chpw.status(), StatusCode::OK);
    let chpw_cookie = chpw
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("password change must clear session cookie")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(chpw_cookie.contains("Max-Age=0"), "got: {chpw_cookie}");
    let chpw_body: Value = chpw.json().await.unwrap();
    assert_eq!(chpw_body["ok"], true);
    assert_eq!(chpw_body["requiresReauth"], true);

    let closed2 = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(chunk) = stream2.next().await {
            if chunk.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(
        closed2.is_ok(),
        "SSE stream did not close on password change"
    );

    let after_chpw = client
        .get(format!("{}/api/v1/status", h.base_url))
        .headers(authed_headers(&cookie2, None))
        .send()
        .await
        .unwrap();
    assert_eq!(after_chpw.status(), StatusCode::UNAUTHORIZED);

    // 3. Login with new password, open SSE stream, call logout-all -> closes & 401
    let (cookie3, csrf3) = h.login(&client, "RotatedAdminPass!99").await;
    let sse3 = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie3, None))
        .send()
        .await
        .unwrap();
    assert_eq!(sse3.status(), StatusCode::OK);
    let mut stream3 = sse3.bytes_stream();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream3.next())
        .await
        .unwrap();

    let logout_all = client
        .post(format!("{}/api/v1/auth/logout-all", h.base_url))
        .headers(authed_headers(&cookie3, Some(&csrf3)))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_all.status(), StatusCode::OK);

    let closed3 = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(chunk) = stream3.next().await {
            if chunk.is_err() {
                break;
            }
        }
    })
    .await;
    assert!(closed3.is_ok(), "SSE stream did not close on logout-all");

    let after_logout_all = client
        .get(format!("{}/api/v1/status", h.base_url))
        .headers(authed_headers(&cookie3, None))
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout_all.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_rate_limiting_triggers_429_and_ignores_x_forwarded_for() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();
    let _ = h.setup_admin(&client, "RateLimitAdminPass!1").await;

    for attempt in 1..=5 {
        let resp = client
            .post(format!("{}/api/v1/auth/login", h.base_url))
            .header("x-forwarded-for", format!("203.0.113.{attempt}"))
            .json(&json!({ "password": "WrongPassword9999!" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }

    // 6th attempt must trigger 429 Too Many Requests + Retry-After despite spoofed X-Forwarded-For
    let limited = client
        .post(format!("{}/api/v1/auth/login", h.base_url))
        .header("x-forwarded-for", "198.51.100.99")
        .json(&json!({ "password": "WrongPassword9999!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = limited
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .expect("Retry-After header missing")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let body: Value = limited.json().await.unwrap();
    assert_eq!(body["code"], "rate_limited");
    assert!(body["retryAfterSecs"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn optimistic_concurrency_409_gateway_trial_and_tls_hot_reload() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();
    let (cookie, csrf) = h.setup_admin(&client, "ContractAdminPass!1").await;

    // 1. Profile save 409 Conflict
    let active: Value = client
        .get(format!("{}/api/v1/profiles/active", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let profile_rev = active["profileRevision"].as_u64().unwrap();

    let stale_save = client
        .put(format!("{}/api/v1/profiles/default.conf", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "rawContent": "[Rule]\nFINAL,DIRECT\n",
            "expectedRevision": profile_rev + 99
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_save.status(), StatusCode::CONFLICT);
    let conflict_body: Value = stale_save.json().await.unwrap();
    assert_eq!(conflict_body["code"], "revision_conflict");
    assert_eq!(conflict_body["currentRevision"], profile_rev);
    assert_eq!(conflict_body["expectedRevision"], profile_rev + 99);

    let ok_save = client
        .put(format!("{}/api/v1/profiles/default.conf", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "rawContent": "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n",
            "expectedRevision": profile_rev
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_save.status(), StatusCode::OK);
    let saved: Value = ok_save.json().await.unwrap();
    let rev2 = saved["profileRevision"].as_u64().unwrap();
    assert!(rev2 > profile_rev);

    // 2. Module apply + toggle 409 Conflict
    let module_text =
        "#!name=TestBlock\n#!desc=Block sample\n[Rule]\nDOMAIN,ads.example.test,REJECT\n";
    let apply_mod = client
        .post(format!("{}/api/v1/modules", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "moduleText": module_text,
            "args": {},
            "expectedRevision": rev2
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(apply_mod.status(), StatusCode::OK);
    let after_mod: Value = apply_mod.json().await.unwrap();
    let rev3 = after_mod["profileRevision"].as_u64().unwrap();

    let mod_list: Value = client
        .get(format!("{}/api/v1/modules", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mod_id = mod_list["modules"][0]["id"].as_str().unwrap().to_owned();

    let stale_toggle = client
        .patch(format!("{}/api/v1/modules/{mod_id}", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "enabled": false, "expectedRevision": rev2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_toggle.status(), StatusCode::CONFLICT);

    let ok_toggle = client
        .patch(format!("{}/api/v1/modules/{mod_id}", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "enabled": false, "expectedRevision": rev3 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_toggle.status(), StatusCode::OK);

    // 3. Gateway update 409 Conflict + trial confirm + trial rollback
    let gw: Value = client
        .get(format!("{}/api/v1/gateway", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let net_rev = gw["networkRevision"].as_u64().unwrap();
    let mut candidate = gw["config"].clone();
    candidate["enabled"] = json!(true);

    let stale_gw = client
        .put(format!("{}/api/v1/gateway/config", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "candidate": candidate,
            "trialSeconds": 30,
            "expectedRevision": net_rev + 5
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_gw.status(), StatusCode::CONFLICT);
    let gw_conflict: Value = stale_gw.json().await.unwrap();
    assert_eq!(gw_conflict["code"], "revision_conflict");
    assert_eq!(gw_conflict["currentRevision"], net_rev);

    let start_trial = client
        .put(format!("{}/api/v1/gateway/config", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "candidate": candidate,
            "trialSeconds": 30,
            "expectedRevision": net_rev
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_trial.status(), StatusCode::OK);
    let trial_body: Value = start_trial.json().await.unwrap();
    let trial_id = trial_body["trialId"].as_str().unwrap().to_owned();

    let confirm = client
        .post(format!("{}/api/v1/gateway/trial/confirm", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "trialId": trial_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirmed: Value = confirm.json().await.unwrap();
    assert_eq!(confirmed["confirmed"], true);
    let net_rev2 = confirmed["networkRevision"].as_u64().unwrap();
    assert!(net_rev2 > net_rev);

    // Start another trial and roll it back
    let start_trial2 = client
        .put(format!("{}/api/v1/gateway/config", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "candidate": candidate,
            "trialSeconds": 30,
            "expectedRevision": net_rev2
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_trial2.status(), StatusCode::OK);

    let rollback = client
        .post(format!("{}/api/v1/gateway/trial/rollback", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(rollback.status(), StatusCode::OK);
    assert_eq!(rollback.json::<Value>().await.unwrap()["rolledBack"], true);

    // 3b. Exercise explicit-proxy, server preferences (with webuiAllowedCidrs trial), fallback, ipv6-confirm,
    //     validate profile, delete module, delete profile, and script store delete contracts.
    let ep_resp = client
        .put(format!("{}/api/v1/network/explicit-proxy", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "lanEnabled": true,
            "listenInterface": "eth0",
            "listenIp": "192.168.1.2",
            "httpPort": 6152,
            "socksPort": 6153,
            "allowedCidrs": ["192.168.1.0/24"],
            "expectedRevision": net_rev2,
            "trialSeconds": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ep_resp.status(), StatusCode::OK);
    let ep_json: Value = ep_resp.json().await.unwrap();
    let ep_trial_id = ep_json["trialId"].as_str().unwrap().to_owned();
    let ep_confirm = client
        .post(format!("{}/api/v1/gateway/trial/confirm", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "trialId": ep_trial_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(ep_confirm.status(), StatusCode::OK);

    let prefs_before: Value = client
        .get(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefs_before["webuiAllowedCidrs"], json!(["192.168.1.0/24"]));
    assert_eq!(prefs_before["telemetryEnabled"], false);
    let prefs_rev = prefs_before["serverPrefsRevision"].as_u64().unwrap();
    let prefs_update = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "sessionIdleMinutes": 45,
            "allowedHosts": ["panel.home.arpa"],
            "webuiAllowedCidrs": ["192.168.1.0/24", "10.0.0.0/24"],
            "telemetryEnabled": true,
            "expectedRevision": prefs_rev,
            "trialSeconds": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prefs_update.status(), StatusCode::OK);
    let prefs_updated: Value = prefs_update.json().await.unwrap();
    assert_eq!(prefs_updated["sessionIdleMinutes"], 45);
    assert_eq!(prefs_updated["telemetryEnabled"], true);
    assert_eq!(
        prefs_updated["webuiAllowedCidrs"],
        json!(["192.168.1.0/24"]),
        "webuiAllowedCidrs must NOT be persisted before trial confirmation"
    );
    assert!(prefs_updated["serverPrefsRevision"].as_u64().unwrap() > prefs_rev);
    let prefs_trial_id = prefs_updated["pendingTrial"]["trialId"]
        .as_str()
        .expect("updating webuiAllowedCidrs with netd online must return pendingTrial")
        .to_owned();
    let prefs_confirm = client
        .post(format!("{}/api/v1/gateway/trial/confirm", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "trialId": prefs_trial_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(prefs_confirm.status(), StatusCode::OK);
    let prefs_after_confirm: Value = client
        .get(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prefs_after_confirm["webuiAllowedCidrs"],
        json!(["192.168.1.0/24", "10.0.0.0/24"])
    );
    assert_eq!(prefs_after_confirm["telemetryEnabled"], true);

    // Updating telemetryEnabled alone persists immediately without starting a 60s network trial.
    let prefs_rev_after_confirm = prefs_after_confirm["serverPrefsRevision"].as_u64().unwrap();
    let telemetry_off = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "telemetryEnabled": false,
            "expectedRevision": prefs_rev_after_confirm
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(telemetry_off.status(), StatusCode::OK);
    let telemetry_off_json: Value = telemetry_off.json().await.unwrap();
    assert_eq!(telemetry_off_json["telemetryEnabled"], false);
    assert!(telemetry_off_json.get("pendingTrial").is_none());
    let prefs_rev_telemetry_off = telemetry_off_json["serverPrefsRevision"].as_u64().unwrap();
    assert!(prefs_rev_telemetry_off > prefs_rev_after_confirm);

    let telemetry_on = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "telemetryEnabled": true,
            "expectedRevision": prefs_rev_telemetry_off
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(telemetry_on.status(), StatusCode::OK);
    let telemetry_on_json: Value = telemetry_on.json().await.unwrap();
    assert_eq!(telemetry_on_json["telemetryEnabled"], true);
    assert!(telemetry_on_json.get("pendingTrial").is_none());
    let prefs_rev_telemetry_on = telemetry_on_json["serverPrefsRevision"].as_u64().unwrap();

    let telemetry_reset = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "telemetryEnabled": false,
            "expectedRevision": prefs_rev_telemetry_on
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(telemetry_reset.status(), StatusCode::OK);
    assert_eq!(telemetry_reset.json::<Value>().await.unwrap()["telemetryEnabled"], false);

    let fb_on = client
        .post(format!("{}/api/v1/gateway/fallback", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "action": "activate_direct", "fallbackDns": "223.5.5.5" }))
        .send()
        .await
        .unwrap();
    assert_eq!(fb_on.status(), StatusCode::OK);
    assert_eq!(
        fb_on.json::<Value>().await.unwrap()["ipv4GatewayState"],
        "direct_fallback"
    );

    let fb_off = client
        .post(format!("{}/api/v1/gateway/fallback", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "action": "restore_fail_closed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(fb_off.status(), StatusCode::OK);
    assert_eq!(
        fb_off.json::<Value>().await.unwrap()["ipv4GatewayState"],
        "fail_closed"
    );

    let ipv6_ok = client
        .post(format!("{}/api/v1/gateway/ipv6-confirm", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "confirmedIpv4Only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(ipv6_ok.status(), StatusCode::OK);
    assert_eq!(
        ipv6_ok.json::<Value>().await.unwrap()["ipv6Coverage"],
        "ipv4_only_confirmed"
    );

    let val_resp = client
        .post(format!("{}/api/v1/profiles/validate", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "rawContent": "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n" }))
        .send()
        .await
        .unwrap();
    assert_eq!(val_resp.status(), StatusCode::OK);
    let val_json: Value = val_resp.json().await.unwrap();
    assert_eq!(val_json["valid"], true);
    assert!(val_json["compatibilityIssues"].is_array());

    // Delete module via DELETE /api/v1/modules/{id} with expectedRevision
    let rev_before_del_mod = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["profileRevision"]
        .as_u64()
        .unwrap();
    let del_mod = client
        .delete(format!(
            "{}/api/v1/modules/{mod_id}?expectedRevision={rev_before_del_mod}",
            h.base_url
        ))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "expectedRevision": rev_before_del_mod }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_mod.status(), StatusCode::OK);
    let rev_after_del_mod = del_mod.json::<Value>().await.unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    // Create a second profile, switch back to default.conf, then delete the second profile
    let save_extra = client
        .put(format!("{}/api/v1/profiles/extra.conf", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "rawContent": "[General]\ndns-server = 223.5.5.5\n[Rule]\nFINAL,DIRECT\n",
            "expectedRevision": rev_after_del_mod
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_extra.status(), StatusCode::OK);
    let rev_extra = save_extra.json::<Value>().await.unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    let switch_back = client
        .post(format!("{}/api/v1/profiles/active", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "profileName": "default.conf", "expectedRevision": rev_extra }))
        .send()
        .await
        .unwrap();
    assert_eq!(switch_back.status(), StatusCode::OK);
    let rev_switched = switch_back.json::<Value>().await.unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    let del_prof = client
        .delete(format!(
            "{}/api/v1/profiles/extra.conf?expectedRevision={rev_switched}",
            h.base_url
        ))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "expectedRevision": rev_switched }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_prof.status(), StatusCode::OK);
    let del_prof_json: Value = del_prof.json().await.unwrap();
    assert!(del_prof_json["profileRevision"].as_u64().unwrap() > rev_switched);
    assert!(!del_prof_json["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "extra.conf"));

    let store_del = client
        .post(format!("{}/api/v1/scripts/store/delete", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "key": "nonexistent_key" }))
        .send()
        .await
        .unwrap();
    assert_eq!(store_del.status(), StatusCode::OK);
    assert_eq!(store_del.json::<Value>().await.unwrap()["deleted"], false);

    // 4. MITM hostname rejects localhost / management addresses
    let cur_rev = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    for forbidden in ["localhost", "127.0.0.1", "*"] {
        let resp = client
            .post(format!("{}/api/v1/mitm/hostnames", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({ "hostname": forbidden, "expectedRevision": cur_rev }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{forbidden}");
    }

    // 5. Management TLS hot-reload (ResolvesServerCert) without echoing private key
    let old_fp = fetch_server_tls_fingerprint(h.port).await;
    let mut params = CertificateParams::new(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "panel.example.internal".to_owned(),
    ])
    .unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    let new_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let new_cert = params.self_signed(&new_key).unwrap();
    let new_key_pem = new_key.serialize_pem();

    let put_tls = client
        .put(format!("{}/api/v1/server/tls", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "certPem": new_cert.pem(), "keyPem": new_key_pem }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_tls.status(), StatusCode::OK);
    let tls_text = put_tls.text().await.unwrap();
    assert!(!tls_text.contains("PRIVATE KEY"));
    let tls_json: Value = serde_json::from_str(&tls_text).unwrap();
    assert_eq!(tls_json["selfSigned"], false);
    let new_fp = tls_json["sha256Fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(new_fp, old_fp);

    let live_fp_after = fetch_server_tls_fingerprint(h.port).await;
    assert_eq!(live_fp_after, new_fp);
}

#[tokio::test]
async fn sse_last_event_id_incremental_replay_and_snapshot_required() {
    // Configure small ring buffer (4) so we can cleanly test both incremental replay and overflow.
    let h = WebdHarness::start(true, 4).await;
    let client = build_client();
    let (cookie, csrf) = h.setup_admin(&client, "SseReplayAdminPass!1").await;

    // Emit 3 events via POST /api/v1/status/clear-error (each publishes runtimeStatus).
    for _ in 0..3 {
        let resp = client
            .post(format!("{}/api/v1/status/clear-error", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Reconnect with Last-Event-ID: 1 -> should incrementally replay IDs 2 and 3 without snapshotRequired.
    let sse_replay = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie, None))
        .header("last-event-id", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_replay.status(), StatusCode::OK);
    let collected = read_sse_until(sse_replay, |buf| buf.contains("id: 3\n")).await;
    assert!(collected.contains("id: 2\n"), "got: {collected}");
    assert!(collected.contains("id: 3\n"), "got: {collected}");
    assert!(
        !collected.contains("event: snapshotRequired"),
        "got: {collected}"
    );

    // Emit 6 more events to overflow ring buffer of size 4 (IDs 1..=3 evicted).
    for _ in 0..6 {
        let resp = client
            .post(format!("{}/api/v1/status/clear-error", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Reconnect with stale Last-Event-ID: 1 -> must receive event: snapshotRequired.
    let sse_overflow = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie, None))
        .header("last-event-id", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_overflow.status(), StatusCode::OK);
    let overflow_text =
        read_sse_until(sse_overflow, |buf| buf.contains("event: snapshotRequired")).await;
    assert!(
        overflow_text.contains("event: snapshotRequired"),
        "expected snapshotRequired, got: {overflow_text}"
    );
}

async fn read_sse_until(resp: reqwest::Response, predicate: impl Fn(&str) -> bool) -> String {
    let mut stream = resp.bytes_stream();
    let mut acc = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(Ok(chunk)) = stream.next().await {
            let chunk: Bytes = chunk;
            acc.push_str(&String::from_utf8_lossy(&chunk));
            if predicate(&acc) {
                break;
            }
        }
    })
    .await;
    acc
}

#[tokio::test]
async fn redaction_desktop_404_and_ssrf_negative_matrix() {
    let h = WebdHarness::start(true, 64).await;
    let client = build_client();
    let (cookie, csrf) = h.setup_admin(&client, "RedactionAdminPass!1").await;

    // 1. Save a profile with proxy password & MITM CA secrets, and generate MITM CA
    let profile_rev = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    let secret_profile = r#"
[General]
dns-server = 223.5.5.5
[Proxy]
Relay = ss, 198.51.100.10, 8388, encrypt-method=aes-128-gcm, password=SUPER_SECRET_SS_PASSWORD_123
[Proxy Group]
Proxy = select, Relay, DIRECT
[MITM]
enable = false
ca-p12 = MIIK_SUPER_SECRET_CA_P12_BLOB
ca-passphrase = SUPER_SECRET_CA_PASSPHRASE
[Rule]
FINAL,Proxy
"#;
    let save = client
        .put(format!("{}/api/v1/profiles/default.conf", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "rawContent": secret_profile,
            "expectedRevision": profile_rev
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save.status(), StatusCode::OK);

    let gen_ca = client
        .post(format!("{}/api/v1/mitm/ca/generate", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "forceReset": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(gen_ca.status(), StatusCode::OK);
    let ca_info: Value = gen_ca.json().await.unwrap();
    assert_eq!(ca_info["exists"], true);
    assert_eq!(ca_info["certPemPath"], "");
    assert_eq!(ca_info["trustStatus"], "manual-required");

    // 2. Check /api/v1/status hides all server local paths
    let status_text = client
        .get(format!("{}/api/v1/status", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !status_text.contains(h.state_dir.to_str().unwrap()),
        "/status leaked state_dir: {status_text}"
    );
    let status_json: Value = serde_json::from_str(&status_text).unwrap();
    assert!(status_json["kernel"]["binaryPath"].is_null());
    assert_eq!(status_json["mitm"]["ca"]["certPemPath"], "");

    // 3. Check /api/v1/mitm/ca/pem contains ONLY public cert, NO private key
    let pem = client
        .get(format!("{}/api/v1/mitm/ca/pem", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));

    // 4. Check /api/v1/profiles/active redacts node credentials & CA secrets
    let active_json: Value = client
        .get(format!("{}/api/v1/profiles/active", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!active_json["rawContent"]
        .as_str()
        .unwrap()
        .contains("MIIK_SUPER_SECRET_CA_P12_BLOB"));
    assert!(!active_json["rawContent"]
        .as_str()
        .unwrap()
        .contains("SUPER_SECRET_CA_PASSPHRASE"));
    assert!(!active_json["compiledSingboxJson"]
        .as_str()
        .unwrap()
        .contains("SUPER_SECRET_SS_PASSWORD_123"));
    let parsed_proxies_str = serde_json::to_string(&active_json["parsed"]["proxies"]).unwrap();
    assert!(!parsed_proxies_str.contains("SUPER_SECRET_SS_PASSWORD_123"));

    // Export and backup redact EVERYTHING including proxy passwords
    let exported = client
        .get(format!(
            "{}/api/v1/profiles/default.conf/export",
            h.base_url
        ))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!exported.contains("SUPER_SECRET_SS_PASSWORD_123"));
    assert!(!exported.contains("MIIK_SUPER_SECRET_CA_P12_BLOB"));

    let backup = client
        .get(format!("{}/api/v1/system/backup", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!backup.contains("SUPER_SECRET_SS_PASSWORD_123"));
    assert!(!backup.contains("PRIVATE KEY"));

    // 5. All 5 desktop-only commands & unknown /api/* return JSON 404
    for (method, path) in [
        ("POST", "/api/v1/download_app_update"),
        ("POST", "/api/v1/cancel_app_update_download"),
        ("POST", "/api/v1/install_downloaded_update"),
        ("POST", "/api/v1/relaunch_as_admin"),
        ("POST", "/api/v1/set_demo_mode"),
        ("POST", "/api/v1/updater/download"),
        ("POST", "/api/v1/updater/cancel"),
        ("POST", "/api/v1/updater/install"),
        ("POST", "/api/v1/system/relaunch-admin"),
        ("PUT", "/api/v1/runtime/demo-mode"),
        ("GET", "/api/v1/does-not-exist"),
    ] {
        let req = match method {
            "POST" => client
                .post(format!("{}{path}", h.base_url))
                .headers(authed_headers(&cookie, Some(&csrf)))
                .json(&json!({})),
            "PUT" => client
                .put(format!("{}{path}", h.base_url))
                .headers(authed_headers(&cookie, Some(&csrf)))
                .json(&json!({})),
            _ => client
                .get(format!("{}{path}", h.base_url))
                .headers(authed_headers(&cookie, None)),
        };
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} {path}");
        assert!(resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/json"));
    }

    // 6. Start engine so internal_fetch points to trap proxy, then run SSRF negative matrix
    let start_resp = client
        .post(format!("{}/api/v1/engine/start", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);

    let cur_rev = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["profileRevision"]
        .as_u64()
        .unwrap();

    let ssrf_targets = [
        format!("https://127.0.0.1:{}/api/v1/status", h.port),
        "http://[::1]:19090/version".to_owned(),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "http://100.100.100.200/latest/meta-data/".to_owned(),
        "http://10.0.0.1/internal.conf".to_owned(),
        "http://172.16.0.1/internal.conf".to_owned(),
        "http://192.168.1.1/internal.conf".to_owned(),
        "http://192.88.99.1/internal.conf".to_owned(),
        format!("http://localhost:{}/sub.conf", h.port),
    ];

    for target in &ssrf_targets {
        let resp = client
            .post(format!("{}/api/v1/profiles/import-url", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({ "url": target, "expectedRevision": cur_rev }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "SSRF target {target} must be blocked"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "ssrf_blocked", "SSRF target {target}");
    }

    // Confirm ZERO requests fell back through the trap internal fetch proxy!
    assert_eq!(
        h.trap_hits.as_ref().unwrap().load(Ordering::SeqCst),
        0,
        "Blocked SSRF requests must NEVER fall back through the proxy"
    );
}

#[tokio::test]
async fn webd_starts_and_degrades_gracefully_when_netd_is_offline() {
    let h = WebdHarness::start(false, 32).await;
    let client = build_client();
    let (cookie, _csrf) = h.setup_admin(&client, "OfflineNetdPass!12").await;

    let status: Value = client
        .get(format!("{}/api/v1/status", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["dataPlaneState"], "degraded");
    assert_eq!(status["engineRunning"], false);

    let caps: Value = client
        .get(format!("{}/api/v1/capabilities", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["platform"], "linux-server");
    assert_eq!(caps["gatewayHostReady"], false);

    let diag: Value = client
        .get(format!("{}/api/v1/system/diagnostics", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!diag["firewallWarnings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn webd_round1_security_and_contract_regressions() {
    let h = WebdHarness::start(true, 32).await;
    let client = build_client();

    // 1. P1-8: Concurrent POST /api/v1/auth/setup race — strictly ONE succeeds, peer gets 409.
    let out = h.run_web_cli(&["bootstrap-token"]);
    assert!(out.status.success());
    let token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    let (s1, s2) = tokio::join!(
        client
            .post(format!("{}/api/v1/auth/setup", h.base_url))
            .json(&json!({ "bootstrapToken": token, "password": "RacePasswordAlpha1!" }))
            .send(),
        client
            .post(format!("{}/api/v1/auth/setup", h.base_url))
            .json(&json!({ "bootstrapToken": token, "password": "RacePasswordBeta2!" }))
            .send(),
    );
    let s1 = s1.unwrap();
    let s2 = s2.unwrap();
    let statuses = [s1.status(), s2.status()];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
        "concurrent setup must yield one 200 and one 409: {statuses:?}"
    );
    let (winner, winner_pass) = if s1.status() == StatusCode::OK {
        (s1, "RacePasswordAlpha1!")
    } else {
        (s2, "RacePasswordBeta2!")
    };
    let cookie = extract_cookie_pair(winner.headers());
    let csrf = winner.json::<Value>().await.unwrap()["csrfToken"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. P1-1: webuiAllowedCidrs rejects IPv6, does not overwrite server-prefs.json on rollback,
    //    and syncs cleanly on confirm.
    let prefs_init: Value = client
        .get(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prefs_init["webuiAllowedCidrs"], json!(["192.168.1.0/24"]));
    let prefs_rev = prefs_init["serverPrefsRevision"].as_u64().unwrap();

    let ipv6_bad = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "webuiAllowedCidrs": ["fe80::/64"],
            "expectedRevision": prefs_rev,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ipv6_bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        ipv6_bad.json::<Value>().await.unwrap()["code"],
        "invalid_cidr"
    );

    let trial_start = client
        .put(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "webuiAllowedCidrs": ["192.168.50.0/24"],
            "expectedRevision": prefs_rev,
            "trialSeconds": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(trial_start.status(), StatusCode::OK);
    let trial_body: Value = trial_start.json().await.unwrap();
    let tid = trial_body["pendingTrial"]["trialId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        trial_body["webuiAllowedCidrs"],
        json!(["192.168.1.0/24"]),
        "unconfirmed trial must not alter returned webuiAllowedCidrs"
    );
    let prefs_on_disk_raw =
        std::fs::read_to_string(h.state_dir.join("server-prefs.json")).unwrap_or_default();
    assert!(
        !prefs_on_disk_raw.contains("192.168.50.0/24"),
        "server-prefs.json must not contain unconfirmed trial CIDR: {prefs_on_disk_raw}"
    );
    let rb = client
        .post(format!("{}/api/v1/gateway/trial/rollback", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({ "trialId": tid }))
        .send()
        .await
        .unwrap();
    assert_eq!(rb.status(), StatusCode::OK);
    let prefs_after_rb: Value = client
        .get(format!("{}/api/v1/server/preferences", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prefs_after_rb["webuiAllowedCidrs"],
        json!(["192.168.1.0/24"])
    );

    // 3. P1-4: PUT /api/v1/profiles/{name} rejects forbidden MITM hostnames.
    let mut prof_rev = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["profileRevision"]
        .as_u64()
        .unwrap();
    for bad_host in ["localhost", "127.0.0.1:8443", "*"] {
        let resp = client
            .put(format!("{}/api/v1/profiles/default.conf", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({
                "rawContent": format!("[MITM]\nenable = true\nhostname = {bad_host}\n[Rule]\nFINAL,DIRECT\n"),
                "expectedRevision": prof_rev,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "forbidden MITM hostname `{bad_host}` must be rejected on PUT /profiles"
        );
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "forbidden_mitm_hostname"
        );
    }

    // 4. P1-7 & P0-4: Save valid credentialed profile covering all protocol types + comment headers;
    //    verify GET /profiles/active reports ZERO false-positive compatibilityIssues AND
    //    both /export and /system/backup strip every secret!
    let rich_profile = "\
#!MANAGED-CONFIG https://subu:subp@sub.example.com/p.conf?token=M_TOK_99&keep=yes
[General]
loglevel = info

[Proxy] # prod
SSNode = ss, 198.51.100.1, 8388, encrypt-method=aes-256-gcm, password=SS_SECRET_11
CustomSS = custom, 198.51.100.2, 8388, aes-256-gcm, POS_SS_SECRET_22, http://example.com/ss.module
HttpNode = http, 198.51.100.3, 8080, HTTP_U_33, HTTP_P_44
SocksNode = socks5, 198.51.100.4, 1080, SOCKS_U_55, SOCKS_P_66
TrojanNode = trojan, 198.51.100.5, 443, password=TROJAN_SEC_77, sni=t.example.com
VmessNode = vmess, 198.51.100.6, 443, username=11111111-1111-1111-1111-111111111111, ws=true
VlessNode = vless, 198.51.100.7, 443, username=22222222-2222-2222-2222-222222222222, tls=true, sni=v.example.com
Hy2Node = hysteria2, 198.51.100.8, 443, password=HY2_SEC_88, sni=h.example.com
AnyTlsNode = anytls, 198.51.100.9, 443, password=ANYTLS_SEC_99, sni=a.example.com

[Proxy Group] # groups
Proxy = select, SSNode, TrojanNode, VmessNode, VlessNode, Hy2Node, AnyTlsNode

[WireGuard Corp] # wg
private-key = WG_PRIV_SECRET_00=
self-ip = 10.77.0.2
peer = (public-key = WG_PUB_KEEP, allowed-ips = \"0.0.0.0/0\", endpoint = 198.51.100.20:51820, preshared-key = WG_PSK_SECRET_01=)

[Keystore] # k
cert1 = type=pkcs12, base64=P12_B64_SECRET_02, private-key-passphrase=P12_PASS_SECRET_03

[Header Rewrite] # hdr
http-request ^https://api\\.example\\.com header-replace Authorization \"Bearer HDR_BEARER_04\"
http-request ^https://api\\.example\\.com header-add Cookie \"sid=HDR_COOKIE_05\"

[Rule] # rules
DOMAIN-SUFFIX,example.com,Proxy
FINAL,DIRECT
";
    let save_rich = client
        .put(format!("{}/api/v1/profiles/rich.conf", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "rawContent": rich_profile,
            "expectedRevision": prof_rev,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_rich.status(), StatusCode::OK);
    let saved_body: Value = save_rich.json().await.unwrap();
    prof_rev = saved_body["profileRevision"].as_u64().unwrap();
    assert_eq!(
        saved_body["compatibilityIssues"].as_array().unwrap().len(),
        0,
        "valid credentialed nodes must not trigger false-positive compatibilityIssues: {}",
        saved_body["compatibilityIssues"]
    );

    let active_body: Value = client
        .get(format!("{}/api/v1/profiles/active", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        active_body["compatibilityIssues"].as_array().unwrap().len(),
        0,
        "GET /profiles/active must evaluate unredacted config: {}",
        active_body["compatibilityIssues"]
    );

    let exported = client
        .get(format!("{}/api/v1/profiles/rich.conf/export", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let backup = client
        .get(format!("{}/api/v1/system/backup", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for secret in [
        "subu:subp",
        "M_TOK_99",
        "SS_SECRET_11",
        "POS_SS_SECRET_22",
        "HTTP_U_33",
        "HTTP_P_44",
        "SOCKS_U_55",
        "SOCKS_P_66",
        "TROJAN_SEC_77",
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
        "HY2_SEC_88",
        "ANYTLS_SEC_99",
        "WG_PRIV_SECRET_00",
        "WG_PSK_SECRET_01",
        "P12_B64_SECRET_02",
        "P12_PASS_SECRET_03",
        "HDR_BEARER_04",
        "HDR_COOKIE_05",
    ] {
        assert!(!exported.contains(secret), "export leaked {secret}");
        assert!(!backup.contains(secret), "backup leaked {secret}");
    }

    // 5. P2-2: POST /api/v1/system/restore rejects invalid allowedHosts BEFORE mutating profiles.
    let bad_restore = client
        .post(format!("{}/api/v1/system/restore", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "profiles": { "should-not-exist.conf": "[Rule]\nFINAL,DIRECT\n" },
            "serverPreferences": {
                "sessionIdleMinutes": 30,
                "allowedHosts": ["evil.example/path"],
                "webuiAllowedCidrs": [],
                "serverPrefsRevision": 1
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_restore.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_restore.json::<Value>().await.unwrap()["code"],
        "invalid_allowed_host"
    );
    let profiles_after_bad: Value = client
        .get(format!("{}/api/v1/profiles", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !profiles_after_bad["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "should-not-exist.conf"),
        "invalid restore must not partially save profiles"
    );
    let _ = prof_rev;

    // 6. P2-3: Duplicate Origin / Sec-Fetch-Site / X-Surge-Csrf headers rejected with 403.
    let dup_origin_req = format!(
        "POST /api/v1/status/clear-error HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://127.0.0.1:{}\r\nOrigin: https://evil.example\r\nCookie: {cookie}\r\nX-Surge-Csrf: {csrf}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        h.port, h.port
    );
    let (st, _) = raw_tls_http1_status(h.port, &dup_origin_req).await;
    assert_eq!(st, 403, "duplicate Origin header must be rejected");

    let dup_sfs_req = format!(
        "POST /api/v1/status/clear-error HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\nCookie: {cookie}\r\nX-Surge-Csrf: {csrf}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        h.port
    );
    let (st, _) = raw_tls_http1_status(h.port, &dup_sfs_req).await;
    assert_eq!(st, 403, "duplicate Sec-Fetch-Site header must be rejected");

    let dup_csrf_req = format!(
        "POST /api/v1/status/clear-error HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://127.0.0.1:{}\r\nCookie: {cookie}\r\nX-Surge-Csrf: {csrf}\r\nX-Surge-Csrf: forged-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        h.port, h.port
    );
    let (st, _) = raw_tls_http1_status(h.port, &dup_csrf_req).await;
    assert_eq!(st, 403, "duplicate X-Surge-Csrf header must be rejected");

    // 7. P1-3: Slow SSE consumers over HTTPS release slots cleanly upon logout-all revocation.
    let mut held_sse = Vec::new();
    for _ in 0..4 {
        let resp = client
            .get(format!("{}/api/v1/events", h.base_url))
            .headers(authed_headers(&cookie, None))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        held_sse.push(resp);
    }
    // 5th connection on same session hits per-session limit 429.
    let fifth = client
        .get(format!("{}/api/v1/events", h.base_url))
        .headers(authed_headers(&cookie, None))
        .send()
        .await
        .unwrap();
    assert_eq!(fifth.status(), StatusCode::TOO_MANY_REQUESTS);

    // Revoke all sessions while the 4 slow SSE responses are still held unread.
    let logout_all = client
        .post(format!("{}/api/v1/auth/logout-all", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_all.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Re-login and verify fresh SSE slots are immediately available (slow consumers released!).
    let (cookie2, _csrf2) = h.login(&client, winner_pass).await;
    let mut fresh_sse = Vec::new();
    for _ in 0..4 {
        let resp = client
            .get(format!("{}/api/v1/events", h.base_url))
            .headers(authed_headers(&cookie2, None))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "SSE slot must be freed promptly after session revocation even for unread consumers"
        );
        fresh_sse.push(resp);
    }
    drop(held_sse);
    drop(fresh_sse);

    // 8. P1-8: Concurrent login burst from same IP triggers 429 via per-IP in-flight cap.
    let burst_futs: Vec<_> = (0..6)
        .map(|_| {
            client
                .post(format!("{}/api/v1/auth/login", h.base_url))
                .json(&json!({ "password": "WrongBurstPassword1!" }))
                .send()
        })
        .collect();
    let burst_resps = futures_util::future::join_all(burst_futs).await;
    assert!(
        burst_resps.iter().any(|r| r
            .as_ref()
            .is_ok_and(|resp| resp.status() == StatusCode::TOO_MANY_REQUESTS)),
        "expected per-IP concurrent burst cap to return 429"
    );
}

#[tokio::test]
async fn webd_ssrf_redirects_fallback_and_webui_port_443_regressions() {
    // Configure gateway with `webuiPort = 443`, `explicitProxy.httpPort = 8080`, and simulated
    // host public IP `93.184.216.34` to verify P1-2, P1-4, and P2-4 end-to-end through webd.
    let h = WebdHarness::start_with_mock(
        Some((
            443,
            8080,
            "93.184.216.34",
            MockProxyMode::SsrfRegressionSuite,
        )),
        32,
    )
    .await;
    let client = build_client();
    let (cookie, csrf) = h.setup_admin(&client, "SsrfPort443Pass!99").await;

    let start_resp = client
        .post(format!("{}/api/v1/engine/start", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);

    let get_rev = || async {
        client
            .get(format!("{}/api/v1/profiles", h.base_url))
            .headers(authed_headers(&cookie, None))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["profileRevision"]
            .as_u64()
            .unwrap()
    };

    // 1. P1-2: Public subscription import on :443 and :8080 SUCCEEDS even when webuiPort=443 &
    //    explicitProxy.httpPort=8080!
    for (name, url) in [
        ("sub-443.conf", "http://sub-ok.invalid:443/p.conf"),
        ("sub-8080.conf", "http://sub-ok.invalid:8080/p.conf"),
    ] {
        let rev = get_rev().await;
        let resp = client
            .post(format!("{}/api/v1/profiles/import-url", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({
                "url": url,
                "profileName": name,
                "expectedRevision": rev,
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "public import {url} must NOT be blocked when webuiPort=443 / explicitProxy=8080: {text}"
        );
    }

    // 2. Host public IP on :443 is blocked directly BEFORE touching internal-fetch-in!
    let hits_before_host = h.trap_hits.as_ref().unwrap().load(Ordering::SeqCst);
    for blocked in [
        "http://93.184.216.34:443/secret.conf",
        "http://[::ffff:93.184.216.34]:443/secret.conf",
    ] {
        let rev = get_rev().await;
        let resp = client
            .post(format!("{}/api/v1/profiles/import-url", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({ "url": blocked, "expectedRevision": rev }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{blocked}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "ssrf_blocked",
            "{blocked}"
        );
    }
    assert_eq!(
        h.trap_hits.as_ref().unwrap().load(Ordering::SeqCst),
        hits_before_host,
        "direct host public IP SSRF must never fall back to internal-fetch-in"
    );

    // 3. P2-4: Public URL returning 302 redirect to private/loopback/metadata/host-public IP
    //    must be rejected with `ssrf_blocked` and NEVER followed!
    for redir_url in [
        "http://redir-lan.invalid/p.conf",
        "http://redir-loop.invalid/p.conf",
        "http://redir-meta.invalid/p.conf",
        "http://redir-host.invalid/p.conf",
        "http://redir-host-mapped.invalid/p.conf",
    ] {
        let rev = get_rev().await;
        let resp = client
            .post(format!("{}/api/v1/profiles/import-url", h.base_url))
            .headers(authed_headers(&cookie, Some(&csrf)))
            .json(&json!({ "url": redir_url, "expectedRevision": rev }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "302 SSRF redirect from {redir_url} must be rejected"
        );
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "ssrf_blocked",
            "302 SSRF redirect from {redir_url} must return ssrf_blocked"
        );
    }

    // 4. P2-4: Direct failure falling back to `internal-fetch-in` where sing-box blocks the
    //    host public IP returns 400 and does NOT import any profile.
    let rev = get_rev().await;
    let fallback_resp = client
        .post(format!("{}/api/v1/profiles/import-url", h.base_url))
        .headers(authed_headers(&cookie, Some(&csrf)))
        .json(&json!({
            "url": "http://fallback-host-rebind.invalid/p.conf",
            "profileName": "should-not-import.conf",
            "expectedRevision": rev,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fallback_resp.status(), StatusCode::BAD_REQUEST);

    // Inspect proxy request log: confirm `fallback-host-rebind.invalid` actually fell back to
    // `internal-fetch-in`, while NONE of the 302 targets (10.0.0.1, 127.0.0.1, 169.254.169.254,
    // 93.184.216.34) were ever requested through the proxy!
    let logged = h.trap_requests.as_ref().unwrap().lock().await.clone();
    assert!(
        logged
            .iter()
            .any(|line| line.contains("fallback-host-rebind.invalid")),
        "expected fallback request to reach internal-fetch-in: {logged:?}"
    );
    for forbidden in ["10.0.0.1", "127.0.0.1", "169.254.169.254", "93.184.216.34"] {
        assert!(
            !logged.iter().any(|line| line.contains(forbidden)),
            "302 redirect target `{forbidden}` must NEVER be followed via internal-fetch-in: {logged:?}"
        );
    }
}

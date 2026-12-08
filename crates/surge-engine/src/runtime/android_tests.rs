use super::*;
use crate::{AndroidPlatformHooks, AndroidVpnBridge, ExternalKernelBridge, ExternalKernelDriver};
use futures_util::SinkExt;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread::{self, ThreadId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::task::JoinSet;
use tokio_tungstenite::{
    tungstenite::{handshake::derive_accept_key, protocol::Role, Message},
    WebSocketStream,
};

const SECRET: &str = "android-controller-secret";

struct MockAndroidVpnBridge {
    worker: ThreadId,
    prepared: AtomicBool,
    fd_requests: AtomicUsize,
    package_lookups: AtomicUsize,
}

impl AndroidVpnBridge for MockAndroidVpnBridge {
    fn is_vpn_prepared(&self) -> bool {
        assert_ne!(thread::current().id(), self.worker);
        self.prepared.load(SeqCst)
    }

    fn establish_vpn_fd(&self, _descriptor: &TunDescriptor) -> Result<i32> {
        self.fd_requests.fetch_add(1, SeqCst);
        anyhow::bail!("libbox owns Android's TUN")
    }

    fn protect_fd(&self, _fd: i32) -> Result<()> {
        Ok(())
    }

    fn resolve_package_by_uid(&self, uid: u32) -> Option<String> {
        assert_ne!(thread::current().id(), self.worker);
        self.package_lookups.fetch_add(1, SeqCst);
        match uid {
            1000 => Some("android".into()),
            1001 => Some("com.Resolved".into()),
            _ => None,
        }
    }
}

struct MockExternalKernel {
    worker: ThreadId,
    running: AtomicBool,
    reject_tun: AtomicBool,
    operations: parking_lot::Mutex<Vec<&'static str>>,
    checked_config: parking_lot::Mutex<Option<String>>,
}

impl MockExternalKernel {
    fn assert_blocking(&self) {
        assert_ne!(thread::current().id(), self.worker);
    }

    fn record(&self, operation: &'static str) {
        self.assert_blocking();
        self.operations.lock().push(operation);
    }
}

impl ExternalKernelBridge for MockExternalKernel {
    fn is_available(&self) -> bool {
        self.assert_blocking();
        true
    }

    fn kernel_version(&self) -> Option<String> {
        self.assert_blocking();
        Some("1.12.0".into())
    }

    fn check_config(&self, config_json: &str) -> Result<()> {
        self.record("check");
        let config: serde_json::Value = serde_json::from_str(config_json)?;
        assert_eq!(config["experimental"]["clash_api"]["secret"], SECRET);
        if self.reject_tun.load(SeqCst)
            && config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|inbound| inbound["type"] == "tun")
        {
            anyhow::bail!("mock kernel rejected TUN config");
        }
        *self.checked_config.lock() = Some(config_json.to_owned());
        Ok(())
    }

    fn start_box(&self, config_json: &str) -> Result<()> {
        self.record("start");
        assert_eq!(self.checked_config.lock().as_deref(), Some(config_json));
        assert!(!self.running.swap(true, SeqCst));
        Ok(())
    }

    fn stop_box(&self) -> Result<()> {
        self.record("stop");
        self.running.store(false, SeqCst);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.assert_blocking();
        self.running.load(SeqCst)
    }

    fn last_exit_error(&self) -> Option<String> {
        self.assert_blocking();
        None
    }

    fn reset_network(&self) -> Result<()> {
        self.record("reset");
        Ok(())
    }

    fn pause(&self) -> Result<()> {
        self.record("pause");
        Ok(())
    }

    fn wake(&self) -> Result<()> {
        self.record("wake");
        Ok(())
    }
}

fn runtime(
    dir: &Path,
    profile: &str,
    options: SurgeRuntimeOptions,
) -> (
    Arc<SurgeRuntime>,
    Arc<MockExternalKernel>,
    Arc<MockAndroidVpnBridge>,
) {
    let worker = thread::current().id();
    let vpn = Arc::new(MockAndroidVpnBridge {
        worker,
        prepared: AtomicBool::new(true),
        fd_requests: AtomicUsize::new(0),
        package_lookups: AtomicUsize::new(0),
    });
    let kernel = Arc::new(MockExternalKernel {
        worker,
        running: AtomicBool::new(false),
        reject_tun: AtomicBool::new(false),
        operations: parking_lot::Mutex::new(Vec::new()),
        checked_config: parking_lot::Mutex::new(None),
    });
    let runtime = SurgeRuntime::with_platform_and_driver(
        dir.to_owned(),
        profile,
        options,
        Arc::new(AndroidPlatformHooks::new(Some(vpn.clone()))),
        Arc::new(ExternalKernelDriver::new(
            dir.to_owned(),
            CompileTarget::android_libbox(),
            kernel.clone(),
        )),
    )
    .unwrap();
    (runtime, kernel, vpn)
}

#[tokio::test]
async fn offline_tun_toggle_only_checks_vpn_permission() {
    let data = tempfile::tempdir().unwrap();
    let (runtime, _, vpn) = runtime(
        data.path(),
        "[Rule]\nFINAL,DIRECT",
        SurgeRuntimeOptions {
            controller_addr: Some("127.0.0.1:0".into()),
            ..Default::default()
        },
    );
    let status = runtime.status().await;
    assert!(status.is_elevated);
    assert_ne!(
        status.controller_addr.parse::<SocketAddr>().unwrap().port(),
        0
    );
    assert_eq!(runtime.controller_secret.len(), 64);
    assert!(runtime
        .controller_secret
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
    let preview = runtime.current_profile_summary().compiled_singbox_json;
    assert!(preview.contains("<redacted>"));
    assert!(!preview.contains(&runtime.controller_secret));
    vpn.prepared.store(false, SeqCst);
    assert!(!runtime.status().await.is_elevated);
    assert!(runtime.set_tun_enabled(true).await.is_err());
    assert!(!runtime.status().await.tun_enabled);
    vpn.prepared.store(true, SeqCst);
    assert!(runtime.set_tun_enabled(true).await.unwrap().tun_enabled);
    assert_eq!(vpn.fd_requests.load(SeqCst), 0);
}

#[tokio::test]
async fn external_kernel_lifecycle_authenticates_clash_and_traces_packages() {
    let data = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (runtime, kernel, vpn) = runtime(data.path(),
        "[Proxy]\nNode = socks5, node.example, 1080\n[Proxy Group]\nChoice = select, DIRECT, Node\n\
         [MITM]\nhostname = *.mitm.example\n\
         [Rule]\nPACKAGE-NAME,android,DIRECT\nFINAL,Choice",
        SurgeRuntimeOptions {
            controller_addr: Some(addr.clone()),
            controller_secret: Some(SECRET.into()),
        },
    );
    let (events, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve_clash(listener, events));

    let status = runtime.start_engine().await.unwrap();
    assert!(status.engine_running && status.mitm.active);
    assert_eq!(status.kernel.version.as_deref(), Some("1.12.0"));
    assert_eq!(status.kernel.binary_path, None);
    assert_eq!(status.controller_addr, addr);
    assert_eq!(
        status.mitm.ca.trust_status,
        crate::CaTrustStatus::ManualRequired
    );
    assert_eq!(*kernel.operations.lock(), ["check", "start"]);
    assert!(runtime.install_kernel().await.is_err());
    assert!(fs::read_dir(data.path())
        .unwrap()
        .flatten()
        .all(|file| !file.file_name().to_string_lossy().starts_with("sing-box.")));

    assert_eq!(next_request(&mut received).await, "/version");
    assert_eq!(
        next_request(&mut received).await,
        "/connections?interval=100"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = runtime.telemetry_snapshot();
            if let Some(request) = snapshot
                .requests
                .iter()
                .find(|request| request.id == "resolved" && request.download_bytes == 2)
            {
                assert_eq!(request.package_name.as_deref(), Some("android"));
                assert_eq!(request.process_name, "android");
                assert_eq!(request.matched_rule_line, Some(8));
                assert_eq!(request.matched_rule_raw, "PACKAGE-NAME,android,DIRECT");
                for (id, expected) in [
                    ("metadata", Some("com.Explicit")),
                    ("path", Some("com.Fallback")),
                    ("absolute-path", None),
                ] {
                    let request = snapshot
                        .requests
                        .iter()
                        .find(|request| request.id == id)
                        .unwrap();
                    assert_eq!(request.package_name.as_deref(), expected);
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(vpn.package_lookups.load(SeqCst), 2);
    assert_eq!(vpn.fd_requests.load(SeqCst), 0);

    kernel.reject_tun.store(true, SeqCst);
    assert!(runtime.set_tun_enabled(true).await.is_err());
    let unchanged = runtime.status().await;
    assert!(unchanged.engine_running && unchanged.mitm.active);
    assert!(!unchanged.tun_enabled);
    assert_eq!(vpn.fd_requests.load(SeqCst), 0);

    assert_eq!(
        runtime
            .select_policy("Choice", "Node")
            .await
            .unwrap()
            .selected_policies["Choice"],
        "Node"
    );
    assert_eq!(next_request(&mut received).await, "/proxies/Choice");
    runtime.reset_network().await.unwrap();
    runtime.pause_engine().await.unwrap();
    runtime.wake_engine().await.unwrap();
    assert_eq!(
        *kernel.operations.lock(),
        ["check", "start", "check", "reset", "pause", "wake"]
    );

    kernel.running.store(false, SeqCst);
    runtime
        .handle_external_kernel_stop("libbox exited".into())
        .await;
    runtime
        .handle_external_kernel_stop("duplicate notification".into())
        .await;
    let stopped = runtime.status().await;
    assert!(!stopped.engine_running && !stopped.mitm.active);
    assert_eq!(stopped.last_error.as_deref(), Some("libbox exited"));
    assert_eq!(runtime.telemetry_snapshot().active_connections, 0);
    {
        let supervisor = runtime.supervisor.lock().await;
        assert!(supervisor.ws_tasks.is_empty() && supervisor.mitm.is_none());
        assert!(supervisor.config_json.is_none() && supervisor.controller_addr.is_none());
    }
    assert_eq!(next_request(&mut received).await, "websocket closed");
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

async fn next_request(events: &mut mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn serve_clash(listener: TcpListener, events: UnboundedSender<String>) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.unwrap();
                clients.spawn(handle_request(stream, events.clone()));
            }
            joined = clients.join_next(), if !clients.is_empty() => {
                joined.unwrap().unwrap();
            }
        }
    }
}

async fn handle_request(mut stream: TcpStream, events: UnboundedSender<String>) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    let request = std::str::from_utf8(&bytes).unwrap();
    let request_line = request.lines().next().unwrap();
    let path = request_line.split_whitespace().nth(1).unwrap();
    let header = |name: &str| {
        request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, val)| val.trim())
            .unwrap()
    };
    assert_eq!(header("authorization"), format!("Bearer {SECRET}"));
    assert!(!path.contains("token="));
    events.send(path.to_owned()).unwrap();
    match path {
        "/version" => {
            assert!(request_line.starts_with("GET "));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        "/proxies/Choice" => {
            assert!(request_line.starts_with("PUT "));
            let mut body = vec![0; header("content-length").parse::<usize>().unwrap()];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                json!({"name": "Node"})
            );
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        "/connections?interval=100" => {
            let accept = derive_accept_key(header("sec-websocket-key").as_bytes());
            let upgrade = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
            stream.write_all(upgrade.as_bytes()).await.unwrap();
            let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
            for download in [1, 2] {
                let connection = |id: &str, metadata: serde_json::Value| {
                    json!({
                        "id": id, "metadata": metadata, "start": "2026-01-01T00:00:00Z",
                        "download": download,
                        "rule": if id == "resolved" { "package_name=android => route(DIRECT)" } else { "final" },
                    })
                };
                let frame = json!({
                    "downloadTotal": download,
                    "connections": [
                        connection("resolved", json!({"host": "example.test", "user_id": 1000, "processPath": "com.LowerPriority"})),
                        connection("metadata", json!({"package_name": "com.Explicit", "uid": 1001})),
                        connection("path", json!({"processPath": "com.Fallback", "userId": 1002})),
                        connection("absolute-path", json!({"processPath": "/system/bin/app", "uid": 1002})),
                    ],
                });
                ws.send(Message::text(frame.to_string())).await.unwrap();
            }
            let _ = ws.next().await;
            events.send("websocket closed".into()).unwrap();
        }
        _ => panic!("Unexpected mock Clash API request: {path}"),
    }
}

#[tokio::test]
async fn failed_profile_validation_restores_existing_file_and_removes_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = "[MITM]\nenable=false\n[Proxy Group]\nOuter=select,DIRECT,Inner\nInner=select,REJECT\n[Rule]\nFINAL,Outer";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (events, _received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve_clash(listener, events));
    let (runtime, kernel, vpn) = runtime(
        dir.path(),
        baseline,
        SurgeRuntimeOptions {
            controller_secret: Some(SECRET.into()),
            controller_addr: Some(address),
            ..Default::default()
        },
    );
    vpn.prepared.store(true, SeqCst);
    runtime.state.write().tun_enabled = true;
    runtime.start_engine().await.unwrap();
    kernel.reject_tun.store(true, SeqCst);
    for name in ["default.conf", "new.conf"] {
        let result = runtime
            .save_and_apply_profile(name, "[Rule]\nFINAL,REJECT")
            .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("mock kernel rejected TUN config"));
    }
    assert_eq!(
        fs::read_to_string(dir.path().join("profiles/default.conf")).unwrap(),
        baseline
    );
    assert!(!dir.path().join("profiles/new.conf").exists());
    assert_eq!(runtime.current_profile_summary().raw_content, baseline);
    assert!(runtime.status().await.engine_running);
    let preferences = dir.path().join(SELECTED_POLICIES_FILE);
    assert!(runtime
        .select_policy("Outer", "Inner")
        .await
        .unwrap_err()
        .to_string()
        .contains("mock kernel rejected TUN config"));
    assert!(!preferences.exists());
    let state = runtime.state.read();
    assert!(state.preferred_policies.is_empty());
    assert_eq!(state.selected_policies["Outer"], "DIRECT");
    drop(state);
    runtime.stop_engine().await.unwrap();
    server.abort();
}

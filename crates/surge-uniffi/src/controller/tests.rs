use super::*;
use parking_lot::Mutex;
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering::SeqCst},
    thread::{self, ThreadId},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

const PROFILE: &str = "[Proxy]\nNode = socks5, node.example, 1080\n\
    [Proxy Group]\nChoice = select, Node, DIRECT\n\
    [Rule]\nPACKAGE-NAME,com.example.android,Choice\nFINAL,DIRECT\n";

fn config(path: &Path, addr: &str) -> FfiControllerConfig {
    FfiControllerConfig {
        data_dir: path.to_str().unwrap().into(),
        default_conf_text: PROFILE.into(),
        controller_addr: Some(addr.into()),
        tun_stack: None,
        tun_mtu: Some(1400),
        strict_route: true,
        enable_http_proxy: false,
        find_process: true,
        include_packages: vec!["com.example.android".into()],
        exclude_packages: vec![],
        initial_tun_enabled: true,
        initial_mitm_enabled: false,
    }
}

#[test]
fn controller_configuration_rejects_non_loopback_addresses() {
    let data = tempfile::tempdir().unwrap();
    for address in ["127.0.0.1:0", "[::1]:0"] {
        validate_config(&config(data.path(), address)).unwrap();
    }
    for address in ["0.0.0.0:0", "[::]:19090", "192.0.2.1:19090"] {
        assert!(matches!(
            validate_config(&config(data.path(), address)),
            Err(SurgeFfiError::InvalidArgument { .. })
        ));
    }
}

struct Vpn {
    worker: ThreadId,
    prepared: AtomicBool,
    fingerprints: Mutex<Vec<String>>,
    installed: Mutex<Option<String>>,
    _owner: Option<Arc<SurgeAndroidController>>,
}

impl AndroidVpnCallback for Vpn {
    fn is_vpn_prepared(&self) -> bool {
        assert_ne!(thread::current().id(), self.worker);
        self.prepared.load(SeqCst)
    }

    fn protect_fd(&self, _fd: i32) -> Result<(), PlatformCallbackError> {
        assert_ne!(thread::current().id(), self.worker);
        Ok(())
    }

    fn resolve_package_by_uid(&self, uid: u32) -> Option<String> {
        assert_ne!(thread::current().id(), self.worker);
        (uid == 1000).then(|| "com.example.android".into())
    }

    fn is_ca_cert_installed(&self, fingerprint: String) -> bool {
        assert_ne!(thread::current().id(), self.worker);
        self.fingerprints.lock().push(fingerprint.clone());
        self.installed.lock().as_ref() == Some(&fingerprint)
    }
}

struct Libbox {
    worker: ThreadId,
    running: AtomicBool,
    operations: Mutex<Vec<&'static str>>,
    secret: Arc<Mutex<Option<String>>>,
    _owner: Option<Arc<SurgeAndroidController>>,
}

impl Libbox {
    fn assert_blocking(&self) {
        assert_ne!(thread::current().id(), self.worker);
    }

    fn record(&self, operation: &'static str) {
        self.assert_blocking();
        self.operations.lock().push(operation);
    }
}

impl LibboxBridgeCallback for Libbox {
    fn is_available(&self) -> bool {
        self.assert_blocking();
        true
    }

    fn kernel_version(&self) -> Option<String> {
        self.assert_blocking();
        // Exercise free-text redaction for a foreign implementation that echoes config diagnostics.
        self.secret
            .lock()
            .as_ref()
            .map(|secret| format!("1.12.0 ({secret})"))
    }

    fn check_config(&self, config_json: String) -> Result<(), PlatformCallbackError> {
        self.record("check");
        let cfg: serde_json::Value = serde_json::from_str(&config_json).unwrap();
        let secret = cfg["experimental"]["clash_api"]["secret"].as_str().unwrap();
        assert_eq!(secret.len(), 64);
        *self.secret.lock() = Some(secret.to_owned());
        Ok(())
    }

    fn start_box(&self, _config_json: String) -> Result<(), PlatformCallbackError> {
        self.record("start");
        assert!(!self.running.swap(true, SeqCst));
        Ok(())
    }

    fn stop_box(&self) -> Result<(), PlatformCallbackError> {
        self.record("stop");
        assert!(self.running.swap(false, SeqCst));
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

    fn reset_network(&self) -> Result<(), PlatformCallbackError> {
        self.record("reset");
        Ok(())
    }

    fn pause(&self) -> Result<(), PlatformCallbackError> {
        self.record("pause");
        Ok(())
    }

    fn wake(&self) -> Result<(), PlatformCallbackError> {
        self.record("wake");
        Ok(())
    }
}

struct Events {
    worker: ThreadId,
    tx: mpsc::UnboundedSender<FfiRuntimeEvent>,
    _owner: Option<Arc<SurgeAndroidController>>,
}

impl RuntimeEventCallback for Events {
    fn on_event(&self, event: FfiRuntimeEvent) {
        assert_ne!(thread::current().id(), self.worker);
        let _ = self.tx.send(event);
    }
}

fn attach(
    controller: &Arc<SurgeAndroidController>,
    retain_controller: bool,
) -> (
    Arc<Vpn>,
    Arc<Libbox>,
    Arc<Events>,
    mpsc::UnboundedReceiver<FfiRuntimeEvent>,
) {
    let owner = retain_controller.then(|| controller.clone());
    let worker = thread::current().id();
    let vpn = Arc::new(Vpn {
        worker,
        prepared: AtomicBool::new(true),
        fingerprints: Mutex::default(),
        installed: Mutex::default(),
        _owner: owner.clone(),
    });
    let libbox = Arc::new(Libbox {
        worker,
        running: AtomicBool::new(false),
        operations: Mutex::default(),
        secret: Arc::default(),
        _owner: owner.clone(),
    });
    let (tx, rx) = mpsc::unbounded_channel();
    let events = Arc::new(Events {
        worker,
        tx,
        _owner: owner,
    });
    controller.attach_bridges(vpn.clone(), libbox.clone());
    controller.set_event_callback(Some(events.clone()));
    (vpn, libbox, events, rx)
}

#[test]
fn constructor_and_rule_trace_work_without_a_tokio_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let controller = SurgeAndroidController::new(config(dir.path(), "127.0.0.1:0")).unwrap();
    let trace = controller
        .test_rule(FfiRuleEvalInput {
            url_or_host: "https://example.org/path".into(),
            dest_port: None,
            protocol: None,
            resolved_ip: None,
            src_ip: None,
            process_name: None,
            process_path: None,
            package_name: Some("com.example.android".into()),
        })
        .unwrap();
    let matched = trace.matched_rule.unwrap();
    assert_eq!(matched.kind, "PACKAGE-NAME");
    assert_eq!(matched.line_number, 6);
    assert_eq!(trace.policy_chain, ["Choice", "Node"]);
    assert_eq!(trace.final_leaf_policy, "Node");
}

#[tokio::test]
async fn detach_and_shutdown_release_every_callback_even_when_it_owns_the_controller() {
    let dir = tempfile::tempdir().unwrap();
    let controller = SurgeAndroidController::new(config(dir.path(), "127.0.0.1:0")).unwrap();
    let owner = Arc::downgrade(&controller);
    for shutdown in [false, true] {
        let (vpn, libbox, events, _) = attach(&controller, true);
        let (weak_vpn, weak_libbox, weak_events) = (
            Arc::downgrade(&vpn),
            Arc::downgrade(&libbox),
            Arc::downgrade(&events),
        );
        drop((vpn, libbox, events));
        assert_eq!(
            (
                weak_vpn.strong_count(),
                weak_libbox.strong_count(),
                weak_events.strong_count()
            ),
            (1, 1, 1)
        );
        if shutdown {
            controller.shutdown().await.unwrap();
        } else {
            controller.detach_bridges();
        }
        assert_eq!(
            (
                weak_vpn.strong_count(),
                weak_libbox.strong_count(),
                weak_events.strong_count()
            ),
            (0, 0, 0)
        );
    }
    controller.shutdown().await.unwrap();
    drop(controller);
    assert_eq!(owner.strong_count(), 0);
}

#[tokio::test]
async fn public_ca_pem_is_valid_and_profile_preview_is_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let controller = SurgeAndroidController::new(config(dir.path(), "127.0.0.1:0")).unwrap();
    assert!(controller.get_mitm_ca_cert_pem().await.is_err());
    let ca = controller.generate_mitm_ca(false).await.unwrap();
    assert_eq!(ca.trust_status, FfiCaTrustStatus::ManualRequired);
    let pem = controller.get_mitm_ca_cert_pem().await.unwrap();
    assert!(!pem.contains("PRIVATE KEY"));
    let (rest, cert) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    assert!(rest.iter().all(u8::is_ascii_whitespace));
    assert_eq!(cert.label, "CERTIFICATE");
    assert!(cert.parse_x509().unwrap().is_ca());

    let profile = controller.get_profile_summary().await.unwrap();
    let preview: serde_json::Value = serde_json::from_str(&profile.compiled_singbox_json).unwrap();
    assert_eq!(preview["experimental"]["clash_api"]["secret"], "<redacted>");
}

#[test]
fn http_detail_masks_sensitive_headers_even_if_the_source_marks_them_public() {
    let entry = FfiHeaderEntry::from(surge_mitm::HttpHeaderSummary {
        index: 1,
        name: "Authorization".into(),
        value: "Bearer example".into(),
        sensitive: false,
        value_length: 14,
        modified_by: None,
    });
    assert_eq!(entry.index, 1);
    assert_eq!(entry.value, "<redacted>");
    assert!(entry.redacted);
}

#[tokio::test]
async fn android_bridges_run_end_to_end_and_stop_on_revocation_and_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller = SurgeAndroidController::new(config(
        dir.path(),
        &listener.local_addr().unwrap().to_string(),
    ))
    .unwrap();
    let (vpn, libbox, _, mut events) = attach(&controller, false);
    let server = tokio::spawn(serve_clash(listener, libbox.secret.clone()));

    controller.start_background_services().await.unwrap();
    controller.start_background_services().await.unwrap();
    vpn.prepared.store(false, SeqCst);
    assert!(matches!(
        controller.start_engine().await,
        Err(SurgeFfiError::VpnNotReady { .. })
    ));
    vpn.prepared.store(true, SeqCst);
    controller.start_engine().await.unwrap();
    let status = controller.get_status().await;
    assert!(status.engine_running && status.tun_enabled && !status.mitm.enabled);
    assert_eq!(
        status.kernel_version.as_deref(),
        Some("1.12.0 (<redacted>)")
    );

    controller
        .set_outbound_mode(FfiOutboundMode::Direct)
        .await
        .unwrap();
    controller.reset_network().await.unwrap();
    controller.pause_engine().await.unwrap();
    controller.wake_engine().await.unwrap();
    let ca = controller.generate_mitm_ca(false).await.unwrap();
    assert_eq!(ca.trust_status, FfiCaTrustStatus::ManualRequired);
    *vpn.installed.lock() = ca.sha256_fingerprint.clone();
    assert_eq!(
        controller.get_mitm_ca_info().await.unwrap().trust_status,
        FfiCaTrustStatus::Trusted
    );
    assert_eq!(
        *vpn.fingerprints.lock(),
        vec![ca.sha256_fingerprint.unwrap(); 2]
    );

    let secret = libbox.secret.lock().clone().unwrap();
    controller
        .notify_vpn_revoked(format!("VPN revoked ({secret})"))
        .await
        .unwrap();
    let stopped = controller.get_status().await;
    assert!(!stopped.engine_running);
    assert_eq!(
        stopped.last_error.as_deref(),
        Some("VPN revoked (<redacted>)")
    );
    assert!(!libbox.running.load(SeqCst));

    tokio::time::timeout(Duration::from_secs(3), async {
        let mut saw_start = false;
        let mut saw_mode = false;
        let mut saw_revocation = false;
        let mut saw_trust = false;
        let mut saw_vpn_error = false;
        while !(saw_start && saw_mode && saw_revocation && saw_trust && saw_vpn_error) {
            let event = events.recv().await.unwrap();
            assert!(!format!("{event:?}").contains(&secret));
            match event {
                FfiRuntimeEvent::EngineStatusChanged { status } => {
                    saw_start |= status.engine_running;
                    saw_mode |=
                        status.engine_running && status.outbound_mode == FfiOutboundMode::Direct;
                    saw_revocation |=
                        status.last_error.as_deref() == Some("VPN revoked (<redacted>)");
                }
                FfiRuntimeEvent::MitmStatusChanged { mitm } => {
                    saw_trust |= mitm.ca.trust_status == FfiCaTrustStatus::Trusted
                }
                FfiRuntimeEvent::Error {
                    error: SurgeFfiError::VpnNotReady { .. },
                    ..
                } => saw_vpn_error = true,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    controller.start_engine().await.unwrap();
    controller.shutdown().await.unwrap();
    assert!(!libbox.running.load(SeqCst));
    assert!(!controller.get_status().await.engine_running);
    assert_eq!(
        *libbox.operations.lock(),
        [
            "check", "start", "check", "stop", "start", "reset", "pause", "wake", "stop", "check",
            "start", "stop"
        ]
    );
    server.abort();
}

async fn serve_clash(listener: TcpListener, secret: Arc<Mutex<Option<String>>>) {
    loop {
        let (mut socket, _) = listener.accept().await.unwrap();
        let secret = secret.clone();
        tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let Ok(byte) = socket.read_u8().await else {
                    return;
                };
                request.push(byte);
            }
            let request = String::from_utf8(request).unwrap();
            let secret = secret.lock().clone().unwrap();
            let authorization = format!("authorization: bearer {secret}");
            let authorized = request
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&authorization));
            let status = if authorized && request.starts_with("GET /version ") {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let _ = socket
                .write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await;
        });
    }
}

#[tokio::test]
async fn lagged_pump_skips_dropped_events_and_preserves_remaining_order() {
    let (_engine, engine_rx) = broadcast::channel(2);
    let (local, local_rx) = broadcast::channel(2);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let slot = Arc::new(CallbackSlot::<dyn RuntimeEventCallback>::default());
    slot.replace(Some(Arc::new(Events {
        worker: thread::current().id(),
        tx,
        _owner: None,
    })));
    for revision in 0..5 {
        local
            .send(FfiRuntimeEvent::ScriptLogsUpdated {
                revision,
                error_count: 0,
            })
            .unwrap();
    }
    let pump = tokio::spawn(forward_events(engine_rx, local_rx, slot));
    for expected in [3, 4] {
        let event = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(event, FfiRuntimeEvent::ScriptLogsUpdated { revision, .. } if revision == expected)
        );
    }
    drop(local);
    pump.await.unwrap();
}

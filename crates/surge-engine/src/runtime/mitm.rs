use super::*;
use crate::{compiler::MitmCompileBridge, platform::CaTrustStatus};
use chrono::DateTime;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Component;
use surge_mitm::{
    CaInfo, CompiledMitmPlan, MitmControlHandle, MitmCredentials, MitmEngineHandle,
    MitmEngineOptions, MitmEventSink, MitmRequestEvent, PersistentStoreEntrySummary,
    QuickJsExecutor, QuickJsLimits, RawHeaderEntry, ScriptLogsSnapshot, ScriptNotificationRecord,
    ScriptNotificationSink, Socks5UpstreamDialer,
};

const MITM_STATE_FILE: &str = "mitm-enabled.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmCaInfo {
    pub exists: bool,
    pub common_name: Option<String>,
    pub sha256_fingerprint: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub remaining_days: Option<i64>,
    pub key_algorithm: String,
    pub cert_pem_path: PathBuf,
    pub trust_status: CaTrustStatus,
    pub trust_store_location: Option<String>,
}

impl MitmCaInfo {
    pub(super) fn new(
        info: CaInfo,
        trust_status: CaTrustStatus,
        platform: &dyn PlatformNetworkHooks,
    ) -> Self {
        Self {
            exists: info.exists,
            common_name: info.common_name,
            sha256_fingerprint: info.sha256_fingerprint,
            not_before: info.not_before,
            not_after: info.not_after,
            remaining_days: info.remaining_days,
            key_algorithm: info.key_algorithm,
            cert_pem_path: info.cert_pem_path,
            trust_status,
            trust_store_location: platform.trust_store_location().map(str::to_owned),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmRuntimeStatus {
    pub enabled: bool,
    pub active: bool,
    pub listen_port: Option<u16>,
    pub reinject_port: Option<u16>,
    pub ca: MitmCaInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaExportPayload {
    pub path: PathBuf,
}

#[derive(Clone)]
pub(super) struct ActiveMitmControl {
    pub handle: MitmControlHandle,
    pub executor: Arc<QuickJsExecutor>,
    pub base_blocked_ports: Vec<u16>,
    pub base_config: SurgeConfig,
    pub enforce_mandatory_exclusions: bool,
}

pub(super) struct ActiveMitm {
    pub handle: MitmEngineHandle,
    pub bridge: MitmCompileBridge,
    pub executor: Arc<QuickJsExecutor>,
    pub traffic_baseline: (u64, u64),
    pub control: ActiveMitmControl,
}

impl ActiveMitm {
    pub fn preview(&self) -> MitmCompileBridge {
        MitmCompileBridge {
            mitm_listen_port: self.bridge.mitm_listen_port,
            mitm_reinject_port: self.bridge.mitm_reinject_port,
            mitm_out_user: String::new(),
            mitm_out_pass: String::new(),
            mitm_in_user: String::new(),
            mitm_in_pass: String::new(),
            redact_secrets_for_preview: true,
        }
    }
}

#[derive(Clone)]
pub(super) struct EngineTraceContext {
    pub config: SurgeConfig,
    pub rulesets: Arc<BTreeMap<String, CachedRuleSet>>,
    pub selections: BTreeMap<String, String>,
    pub mode: OutboundMode,
    pub revision: u64,
    pub generation: u64,
}

impl EngineTraceContext {
    pub fn from_state(state: &StateData) -> Self {
        Self {
            config: state.parsed_conf.clone(),
            rulesets: state.cached_rulesets.clone(),
            selections: state.selected_policies.clone(),
            mode: state.outbound_mode,
            revision: state.profile_revision,
            generation: state.config_generation,
        }
    }

    pub fn selections(&self, state: &StateData) -> BTreeMap<String, String> {
        if state.profile_revision == self.revision || state.config_generation == self.generation {
            state.selected_policies.clone()
        } else {
            self.selections.clone()
        }
    }
}

struct RequestSink {
    state: Arc<RwLock<StateData>>,
    telemetry: Arc<TelemetryStore>,
    trace: Arc<EngineTraceContext>,
}

impl MitmEventSink for RequestSink {
    fn on_request_event(&self, event: MitmRequestEvent) {
        let selections = self.trace.selections(&self.state.read());
        self.telemetry.record_mitm_event_in_mode(
            event,
            &self.trace.config,
            &selections,
            &self.trace.rulesets,
            self.trace.mode,
        );
    }
}

struct NotificationSink(broadcast::Sender<RuntimeEvent>);

impl ScriptNotificationSink for NotificationSink {
    fn on_script_notification(
        &self,
        script_name: &str,
        notification: &ScriptNotificationRecord,
        timestamp: DateTime<Utc>,
    ) {
        let _ = self.0.send(RuntimeEvent::ScriptNotification {
            script_name: script_name.to_owned(),
            title: notification.title.clone(),
            subtitle: notification.subtitle.clone(),
            body: notification.body.clone(),
            timestamp,
        });
    }

    fn on_script_logs_updated(&self, revision: u64, error_count: usize) {
        let _ = self.0.send(RuntimeEvent::ScriptLogsUpdated {
            revision,
            error_count,
        });
    }
}

enum CaOperation {
    Check,
    Generate(bool),
    Install,
    Uninstall,
}

impl StateData {
    pub(super) fn mitm_status(&self) -> MitmRuntimeStatus {
        MitmRuntimeStatus {
            enabled: self.mitm_enabled,
            active: self.mitm_preview.is_some(),
            listen_port: self
                .mitm_preview
                .as_ref()
                .map(|bridge| bridge.mitm_listen_port),
            reinject_port: self
                .mitm_preview
                .as_ref()
                .map(|bridge| bridge.mitm_reinject_port),
            ca: self.mitm_ca.clone(),
        }
    }
}

pub(super) fn load_mitm_override(data_dir: &Path) -> Option<bool> {
    serde_json::from_slice::<Option<bool>>(&fs::read(data_dir.join(MITM_STATE_FILE)).ok()?)
        .ok()
        .flatten()
}

impl SurgeRuntime {
    pub async fn set_mitm_enabled(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let (previous, previous_override, was_active) = {
            let state = self.state.read();
            (
                state.mitm_enabled,
                state.mitm_override,
                state.mitm_preview.is_some(),
            )
        };
        let file = self.data_dir.join(MITM_STATE_FILE);
        write_atomic(&file, &serde_json::to_vec(&Some(enabled))?)?;
        {
            let mut state = self.state.write();
            state.mitm_enabled = enabled;
            state.mitm_override = Some(enabled);
        }
        let running = self.engine_is_running().await;
        if running && previous != enabled {
            if let Err(error) = self.load_engine_locked().await {
                {
                    let mut state = self.state.write();
                    state.mitm_enabled = previous;
                    state.mitm_override = previous_override;
                }
                write_atomic(&file, &serde_json::to_vec(&previous_override)?)
                    .context("Could not restore the persisted MITM setting")?;
                return Err(error);
            }
        }
        if previous != enabled && !was_active && self.state.read().mitm_preview.is_none() {
            self.emit_mitm_status();
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn get_mitm_ca_status(&self) -> Result<MitmCaInfo> {
        self.ca_operation(CaOperation::Check).await
    }

    pub async fn generate_mitm_ca(self: &Arc<Self>, force_reset: bool) -> Result<MitmCaInfo> {
        self.ca_operation(CaOperation::Generate(force_reset)).await
    }

    pub async fn install_mitm_ca_trust(&self) -> Result<MitmCaInfo> {
        self.ca_operation(CaOperation::Install).await
    }

    pub async fn uninstall_mitm_ca_trust(&self) -> Result<MitmCaInfo> {
        self.ca_operation(CaOperation::Uninstall).await
    }

    pub async fn export_mitm_ca_pem(&self, destination_path: Option<&Path>) -> Result<PathBuf> {
        let ca = self.ca.clone();
        let lock = self.ca_op_lock.clone();
        let data_dir = self.data_dir.clone();
        let destination_path = destination_path.map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || {
            let _lock = lock.lock();
            let custom = destination_path.is_some();
            let path =
                destination_path.unwrap_or_else(|| data_dir.join("mitm/surge-root-ca-export.pem"));
            if custom {
                anyhow::ensure!(
                    !path.as_os_str().to_string_lossy().trim().is_empty()
                        && path.is_absolute()
                        && !path.components().any(|part| part == Component::ParentDir),
                    "CA export requires an absolute path without parent traversal"
                );
                let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
                anyhow::ensure!(
                    ["pem", "crt", "cer"]
                        .iter()
                        .any(|allowed| extension.eq_ignore_ascii_case(allowed)),
                    "CA export extension must be .pem, .crt or .cer"
                );
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.contains([':', '\0']))
                .context("Invalid CA export file name")?;
            anyhow::ensure!(ca.is_present_on_disk()?, "MITM CA has not been generated");
            let parent = path
                .parent()
                .context("Missing CA export directory")?
                .canonicalize()?;
            if custom {
                anyhow::ensure!(
                    !parent.starts_with(data_dir.canonicalize()?),
                    "CA export path is inside the application data directory"
                );
            }
            let target = parent.join(name);
            match fs::symlink_metadata(&target) {
                Ok(metadata) => anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "CA export cannot overwrite a symbolic link"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            ca.ensure_or_load()?;
            let pem = ca.cert_pem().context("Missing MITM CA certificate")?;
            write_atomic(&target, pem.as_bytes())?;
            Ok(path)
        })
        .await?
    }

    pub async fn mitm_ca_cert_pem(&self) -> Result<String> {
        let ca = self.ca.clone();
        let lock = self.ca_op_lock.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = lock.lock();
            anyhow::ensure!(ca.is_present_on_disk()?, "MITM CA has not been generated");
            ca.ensure_or_load()?;
            ca.cert_pem().context("Missing MITM CA certificate")
        })
        .await?
    }

    pub fn get_script_logs(&self, script_name: Option<&str>) -> ScriptLogsSnapshot {
        self.script_logs.snapshot(script_name)
    }

    pub fn clear_script_logs(&self) {
        let (revision, error_count) = self.script_logs.clear();
        let _ = self.events.send(RuntimeEvent::ScriptLogsUpdated {
            revision,
            error_count,
        });
    }

    pub fn list_persistent_store_entries(&self) -> Vec<PersistentStoreEntrySummary> {
        self.persistent_store.list_entries()
    }

    pub fn delete_persistent_store_key(&self, key: &str) -> Result<bool> {
        Ok(self.persistent_store.delete(key)?)
    }

    pub fn clear_persistent_store(&self) -> Result<()> {
        Ok(self.persistent_store.clear()?)
    }

    pub fn reveal_request_header(
        &self,
        request_id: &str,
        phase: &str,
        header_index: usize,
    ) -> Option<RawHeaderEntry> {
        self.telemetry
            .reveal_request_header(request_id, phase, header_index)
    }

    pub(super) fn emit_mitm_status(&self) {
        let _ = self.events.send(RuntimeEvent::MitmStatusChanged {
            mitm: self.state.read().mitm_status(),
        });
    }

    async fn ca_operation(&self, operation: CaOperation) -> Result<MitmCaInfo> {
        let ca = self.ca.clone();
        let platform = self.platform.clone();
        let lock = self.ca_op_lock.clone();
        let state = self.state.clone();
        let events = self.events.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = lock.lock();
            let generating = matches!(operation, CaOperation::Generate(_));
            let exists = ca.is_present_on_disk()?;
            if exists && !matches!(operation, CaOperation::Generate(true)) {
                ca.ensure_or_load()?;
            }
            if exists && matches!(operation, CaOperation::Generate(true)) {
                // A reset is also the recovery path for an unreadable key or an incomplete pair.
                let prior = ca
                    .ensure_or_load()
                    .ok()
                    .and_then(|_| ca.cert_der())
                    .or_else(|| ca.persisted_cert_der().ok());
                if let Some(der) = prior {
                    use sha2::Digest;
                    let fingerprint: String = sha2::Sha256::digest(der.as_ref())
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect();
                    platform.uninstall_ca_trust(der.as_ref(), &fingerprint)?;
                }
            }
            if generating {
                ca.generate(matches!(operation, CaOperation::Generate(true)))?;
            }
            let info = ca.info();
            let fingerprint = info.sha256_fingerprint.as_deref().unwrap_or_default();
            let trust = if let Some(der) = ca.cert_der() {
                match operation {
                    CaOperation::Install => platform.install_ca_trust(der.as_ref())?,
                    CaOperation::Uninstall => {
                        platform.uninstall_ca_trust(der.as_ref(), fingerprint)?;
                        platform.check_ca_trust(der.as_ref(), fingerprint)?
                    }
                    _ => platform.check_ca_trust(der.as_ref(), fingerprint)?,
                }
            } else {
                CaTrustStatus::Missing
            };
            let info = MitmCaInfo::new(info, trust, platform.as_ref());
            let mut state = state.write();
            let changed = state.mitm_ca.trust_status != info.trust_status
                || state.mitm_ca.sha256_fingerprint != info.sha256_fingerprint;
            state.mitm_ca = info.clone();
            if changed {
                let _ = events.send(RuntimeEvent::MitmStatusChanged {
                    mitm: state.mitm_status(),
                });
            }
            Ok(info)
        })
        .await?
    }

    pub(super) async fn prepare_mitm(
        &self,
        enabled: bool,
        trace: &Arc<EngineTraceContext>,
        sources: BTreeMap<String, String>,
        opts: &CompileOptions,
    ) -> Result<Option<ActiveMitm>> {
        if !enabled {
            return Ok(None);
        }
        let enforce_mandatory_exclusions = matches!(opts.target, CompileTarget::LinuxServer)
            || !self.mandatory_mitm_exclusions.read().is_empty();
        let mut base_config = trace.config.clone();
        base_config.mitm.enable = true;
        let effective_config = if enforce_mandatory_exclusions {
            self.apply_mandatory_mitm_exclusions(&base_config)
        } else {
            base_config.clone()
        };
        let plan = Arc::new(CompiledMitmPlan::new(&effective_config)?);
        if plan.matcher().compiled_rules().0.is_empty() && !plan.has_http_handlers() {
            return Ok(None);
        }
        self.ca_operation(CaOperation::Generate(false)).await?;
        let mut base_blocked = Vec::new();
        if !matches!(opts.target, CompileTarget::LinuxServer) {
            base_blocked.push(opts.mixed_port);
            base_blocked.extend(opts.socks_port);
        }
        base_blocked.extend(
            opts.controller_addr
                .parse::<SocketAddr>()
                .ok()
                .map(|addr| addr.port()),
        );
        let extra_ports = self.extra_blocked_ports.read().clone();
        let extra_ips = self.extra_blocked_ips.read().clone();
        let mut all_blocked = base_blocked.clone();
        for &port in &extra_ports {
            if !all_blocked.contains(&port) {
                all_blocked.push(port);
            }
        }
        let reserved = loop {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            if !all_blocked.contains(&listener.local_addr()?.port()) {
                break listener;
            }
        };
        let upstream_socks5_addr = reserved.local_addr()?;
        base_blocked.push(upstream_socks5_addr.port());
        all_blocked.push(upstream_socks5_addr.port());
        let listen_credentials = MitmCredentials::generate()?;
        let upstream_credentials = MitmCredentials::generate()?;
        let dialer = Socks5UpstreamDialer::new(upstream_socks5_addr, upstream_credentials.clone())?;
        let executor = Arc::new(QuickJsExecutor::new_with_limits(
            sources,
            self.persistent_store.clone(),
            self.script_logs.clone(),
            Some(Arc::new(NotificationSink(self.events.clone()))),
            dialer,
            QuickJsLimits {
                blocked_ips: extra_ips.clone(),
                blocked_ports: all_blocked.clone(),
                ..QuickJsLimits::default()
            },
        )?);
        let handle = MitmEngineHandle::start(MitmEngineOptions {
            plan,
            ca: self.ca.clone(),
            listen_credentials: listen_credentials.clone(),
            upstream_socks5_addr,
            upstream_credentials: upstream_credentials.clone(),
            blocked_loop_ports: base_blocked.clone(),
            blocked_ips: extra_ips.clone(),
            enforce_ssrf_guard: matches!(opts.target, CompileTarget::LinuxServer),
            script_executor: executor.clone(),
            event_sink: Arc::new(RequestSink {
                state: self.state.clone(),
                telemetry: self.telemetry.clone(),
                trace: trace.clone(),
            }),
        })
        .await?;
        handle.set_extra_blocked_endpoints(extra_ports, extra_ips);
        handle.set_capture_enabled(
            self.http_capture_enabled
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        let listen_port = handle.listen_addr().port();
        base_blocked.push(listen_port);
        executor.block_control_port(listen_port);
        let control = ActiveMitmControl {
            handle: handle.control_handle(),
            executor: executor.clone(),
            base_blocked_ports: base_blocked,
            base_config,
            enforce_mandatory_exclusions,
        };
        drop(reserved);
        Ok(Some(ActiveMitm {
            handle,
            executor,
            traffic_baseline: (0, 0),
            control,
            bridge: MitmCompileBridge {
                mitm_listen_port: listen_port,
                mitm_out_user: listen_credentials.username.to_string(),
                mitm_out_pass: listen_credentials.password.to_string(),
                mitm_reinject_port: upstream_socks5_addr.port(),
                mitm_in_user: upstream_credentials.username.to_string(),
                mitm_in_pass: upstream_credentials.password.to_string(),
                redact_secrets_for_preview: false,
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn restricts_ca_export_to_external_certificate_paths() {
        let data = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().to_owned(), "[Rule]\nFINAL,DIRECT").unwrap();
        let generated = runtime.generate_mitm_ca(false).await.unwrap();
        let profile = data.path().join("profiles/default.conf");
        let original_profile = fs::read(&profile).unwrap();

        for invalid in [
            PathBuf::new(),
            PathBuf::from("   "),
            PathBuf::from("relative.pem"),
            external.path().join("no-extension"),
            external.path().join("wrong.txt"),
            external.path().join("nested/../traversal.pem"),
            external.path().join("export:stream.pem"),
            external.path().join("null\0byte.pem"),
            profile.clone(),
        ] {
            assert!(
                runtime.export_mitm_ca_pem(Some(&invalid)).await.is_err(),
                "{invalid:?}"
            );
        }
        for internal in [
            data.path().join("managed.pem"),
            data.path().join("profiles/managed.pem"),
            data.path().join("mitm/CAKEYP~1.PEM"),
            data.path().join("mitm/surge-root-ca-export.pem"),
        ] {
            let error = runtime
                .export_mitm_ca_pem(Some(&internal))
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("application data directory"),
                "{internal:?}: {error}"
            );
        }
        assert_eq!(fs::read(profile).unwrap(), original_profile);
        assert!(fs::read_to_string(data.path().join("mitm/ca.key.pem"))
            .unwrap()
            .contains("PRIVATE KEY"));

        let cert = fs::read_to_string(&generated.cert_pem_path).unwrap();
        fs::write(
            &generated.cert_pem_path,
            format!("{cert}-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        drop(runtime);
        let runtime = SurgeRuntime::new(data.path().to_owned(), "[Rule]\nFINAL,DIRECT").unwrap();
        for name in ["external.pem", "external.CrT", "external.CER"] {
            let path = external.path().join(name);
            assert_eq!(runtime.export_mitm_ca_pem(Some(&path)).await.unwrap(), path);
            let exported = fs::read_to_string(path).unwrap();
            assert_eq!(exported, cert);
            assert!(!exported.contains("PRIVATE KEY"));
        }
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn rejects_ca_export_through_symbolic_links() {
        let data = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().to_owned(), "[Rule]\nFINAL,DIRECT").unwrap();
        let generated = runtime.generate_mitm_ca(false).await.unwrap();
        let target = external.path().join("link.pem");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&generated.cert_pem_path, &target).unwrap();
        #[cfg(windows)]
        match std::os::windows::fs::symlink_file(&generated.cert_pem_path, &target) {
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!(
                    "Skipping symbolic link assertion: Windows symlink privilege unavailable"
                );
                return;
            }
            outcome => outcome.unwrap(),
        }
        let error = runtime.export_mitm_ca_pem(Some(&target)).await.unwrap_err();
        assert!(error.to_string().contains("symbolic link"));
        assert!(fs::symlink_metadata(target).unwrap().is_symlink());

        let alias = external.path().join("profiles-alias");
        let profiles = data.path().join("profiles");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&profiles, &alias).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&profiles, &alias).unwrap();
        let error = runtime
            .export_mitm_ca_pem(Some(&alias.join("export.pem")))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("application data directory"));
        assert!(!profiles.join("export.pem").exists());
    }

    #[tokio::test]
    async fn manages_mitm_ca_and_storage_while_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(
            dir.path().to_owned(),
            "[MITM]\nenable=false\nhostname=example.test",
        )
        .unwrap();
        assert!(!runtime.status().await.mitm.enabled);
        assert_eq!(
            runtime.get_mitm_ca_status().await.unwrap().trust_status,
            CaTrustStatus::Missing
        );
        let status = runtime.set_mitm_enabled(true).await.unwrap();
        assert!(status.mitm.enabled);
        assert!(!status.mitm.active);
        let generated = runtime.generate_mitm_ca(false).await.unwrap();
        assert!(generated.exists);
        #[cfg(windows)]
        {
            assert_eq!(generated.trust_status, CaTrustStatus::Untrusted);
            assert_eq!(
                generated.trust_store_location.as_deref(),
                Some("CurrentUser\\Root")
            );
        }
        let public = runtime.export_mitm_ca_pem(None).await.unwrap();
        assert_eq!(
            serde_json::to_value(CaExportPayload {
                path: public.clone()
            })
            .unwrap(),
            serde_json::json!({"path": public})
        );
        let pem = fs::read_to_string(public).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(!pem.contains("PRIVATE KEY"));
        let key_path = dir.path().join("mitm/ca.key.pem");
        assert!(runtime.export_mitm_ca_pem(Some(&key_path)).await.is_err());
        assert!(fs::read_to_string(&key_path)
            .unwrap()
            .contains("PRIVATE KEY"));
        let reset = runtime.generate_mitm_ca(true).await.unwrap();
        assert_ne!(reset.sha256_fingerprint, generated.sha256_fingerprint);

        assert!(runtime.persistent_store.write("very-secret", "test"));
        let list = runtime.list_persistent_store_entries();
        assert_eq!(list[0].value_bytes, 11);
        assert!(!serde_json::to_string(&list)
            .unwrap()
            .contains("very-secret"));
        assert!(runtime.delete_persistent_store_key("test").unwrap());
        assert!(!runtime.delete_persistent_store_key("test").unwrap());
        assert!(runtime.persistent_store.write("another-secret", "clear"));
        runtime.clear_persistent_store().unwrap();
        let mut events = runtime.subscribe_events();
        let revision = runtime.get_script_logs(None).revision;
        runtime.clear_script_logs();
        assert_eq!(runtime.get_script_logs(None).revision, revision + 1);
        assert!(matches!(
            events.recv().await.unwrap(),
            RuntimeEvent::ScriptLogsUpdated { error_count: 0, .. }
        ));
        assert!(runtime
            .reveal_request_header("absent", "request", 0)
            .is_none());
        drop(runtime);
        let reopened = SurgeRuntime::new(dir.path().to_owned(), "").unwrap();
        assert!(reopened.status().await.mitm.enabled);
        assert!(reopened.list_persistent_store_entries().is_empty());
        assert_eq!(
            reopened
                .get_mitm_ca_status()
                .await
                .unwrap()
                .sha256_fingerprint,
            reset.sha256_fingerprint
        );
    }

    #[test]
    fn serializes_mitm_events_with_camel_case_fields_and_explicit_nulls() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(dir.path().to_owned(), "[MITM]\nenable=false").unwrap();
        let event = serde_json::to_value(RuntimeEvent::MitmStatusChanged {
            mitm: runtime.state.read().mitm_status(),
        })
        .unwrap();
        let ca = runtime.state.read().mitm_ca.clone();
        assert_eq!(
            event,
            serde_json::json!({
                "type": "mitmStatusChanged",
                "mitm": { "enabled": false, "active": false, "listenPort": null,
                    "reinjectPort": null, "ca": {
                        "exists": false, "commonName": null, "sha256Fingerprint": null,
                        "notBefore": null, "notAfter": null, "remainingDays": null,
                        "keyAlgorithm": "ECDSA P-256", "certPemPath": ca.cert_pem_path,
                        "trustStatus": "missing", "trustStoreLocation": ca.trust_store_location
                    }
                }
            })
        );
        let logs = serde_json::to_value(RuntimeEvent::ScriptLogsUpdated {
            revision: 2,
            error_count: 1,
        })
        .unwrap();
        assert_eq!(
            logs,
            serde_json::json!({"type": "scriptLogsUpdated", "revision": 2, "errorCount": 1})
        );
        let timestamp = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .to_utc();
        let notification = serde_json::to_value(RuntimeEvent::ScriptNotification {
            script_name: "fixture".into(),
            title: "Fixture".into(),
            subtitle: None,
            body: "body".into(),
            timestamp,
        })
        .unwrap();
        assert_eq!(
            notification,
            serde_json::json!({
                "type": "scriptNotification", "scriptName": "fixture", "title": "Fixture",
                "subtitle": null, "body": "body", "timestamp": "2026-01-01T00:00:00Z"
            })
        );
        assert_eq!(
            serde_json::to_value(crate::ExternalResourceKind::Script).unwrap(),
            "script"
        );
    }

    #[tokio::test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    async fn real_kernel_bridges_http_and_hides_both_legs() {
        let binary = std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary");
        let dir = tempfile::tempdir().unwrap();
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let mixed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let controller = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mixed_port = mixed.local_addr().unwrap().port();
        let controller_addr = controller.local_addr().unwrap().to_string();
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        let local_bin = dir.path().join("bin").join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        if fs::hard_link(&binary, &local_bin).is_err() {
            fs::copy(&binary, &local_bin).unwrap();
        }
        let scripts = dir.path().join("scripts/local");
        fs::create_dir_all(&scripts).unwrap();
        fs::write(
            scripts.join("bridge.js"),
            format!(
                r#"
            $persistentStore.write('runtime-secret', 'fixture');
            $notification.post('Fixture', '', 'HTTP hook ran');
            $done({{ url: 'http://127.0.0.1:{origin_port}/upstream' }});
        "#
            ),
        )
        .unwrap();
        let profile = format!(
            "[General]\nhttp-listen=127.0.0.1:{mixed_port}\nsocks5-listen=127.0.0.1:{mixed_port}\n\
            [MITM]\nenable=false\n\
            [Script]\nfixture = type=http-request, pattern=/bridge, script-path=bridge.js\n\
            [Rule]\nFINAL,DIRECT"
        );
        let (runtime, _) = super::super::tests::process_runtime(
            dir.path(),
            &profile,
            Arc::new(super::super::tests::TestProxy::default()),
        );
        runtime.state.write().controller_addr = controller_addr;
        drop(mixed);
        drop(controller);
        assert!(runtime.start_engine().await.unwrap().engine_running);
        let active = runtime.set_mitm_enabled(true).await.unwrap();
        assert!(active.mitm.active);
        assert!(!active.http_capture_enabled);
        let first_listen = active.mitm.listen_port.unwrap();
        let capture = runtime.set_http_capture_enabled(true).await;
        assert!(capture.http_capture_enabled);
        assert_eq!(capture.mitm.listen_port, Some(first_listen));
        let preview = runtime.current_profile_summary().compiled_singbox_json;
        assert_eq!(preview.matches("<redacted>").count(), 5);
        assert!(!preview.contains(&runtime.controller_secret));
        let generated = fs::read_to_string(dir.path().join("sing-box.generated.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&generated).unwrap();
        let mitm_in = json["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|inbound| inbound["tag"] == "mitm-in")
            .unwrap();
        let mitm_out = json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outbound| outbound["tag"] == "mitm-out")
            .unwrap();
        assert_ne!(mitm_in["users"][0]["username"], mitm_out["username"]);
        assert_ne!(mitm_in["users"][0]["password"], mitm_out["password"]);
        assert!(!preview.contains(mitm_out["password"].as_str().unwrap()));

        let server = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(stream.read_u8().await.unwrap());
            }
            assert!(headers.starts_with(b"GET /upstream HTTP/1.1"));
            tokio::time::sleep(Duration::from_millis(350)).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nSet-Cookie: session=fixture-secret\r\n\r\nlive").await.unwrap();
        });
        let mut events = runtime.subscribe_events();
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}")).unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert_eq!(
            client
                .get("http://www.fixture.test/bridge")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "live"
        );
        server.await.unwrap();
        let (snapshot, request) = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = runtime.telemetry_snapshot();
                if let Some(request) = snapshot
                    .requests
                    .iter()
                    .find(|request| {
                        request.http.is_some() && request.target_host == "www.fixture.test"
                    })
                    .cloned()
                {
                    break (snapshot, request);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(snapshot.requests.len(), 1);
        assert_eq!(request.policy_chain, ["DIRECT"]);
        assert_eq!(request.target_ip.as_deref(), Some("127.0.0.1"));
        assert!(!serde_json::to_string(&snapshot)
            .unwrap()
            .contains("fixture-secret"));
        let cookie = request
            .http
            .as_ref()
            .unwrap()
            .response_headers
            .iter()
            .find(|header| header.name == "set-cookie")
            .unwrap();
        assert_eq!(
            runtime
                .reveal_request_header(&request.id, "response", cookie.index)
                .unwrap()
                .value,
            "session=fixture-secret"
        );
        assert_eq!(runtime.get_script_logs(Some("fixture")).entries.len(), 1);
        assert_eq!(runtime.list_persistent_store_entries()[0].key, "fixture");
        let mut notified = false;
        while let Ok(event) = events.try_recv() {
            if let RuntimeEvent::ScriptNotification {
                script_name, title, ..
            } = event
            {
                notified = script_name == "fixture" && title == "Fixture";
            }
        }
        assert!(notified);

        let body = runtime.get_request_body(&request.id, "response").unwrap();
        assert_eq!(body.text_preview.as_deref(), Some("live"));
        assert_eq!(body.total_bytes, 4);
        assert!(request.http.as_ref().unwrap().timing_ttfb_ms.is_some());
        let capture = runtime.set_http_capture_enabled(false).await;
        assert!(!capture.http_capture_enabled);
        assert_eq!(capture.mitm.listen_port, Some(first_listen));

        // Check succeeds with a valid config, then the new kernel fails to bind its reinjection port.
        let (mut opts, trace) = {
            let state = runtime.state.read();
            (
                runtime.build_compile_opts(&state, None),
                Arc::new(EngineTraceContext::from_state(&state)),
            )
        };
        let candidate = runtime
            .prepare_mitm(true, &trace, BTreeMap::new(), &opts)
            .await
            .unwrap()
            .unwrap();
        let candidate_listen = candidate.bridge.mitm_listen_port;
        let reinject = candidate.bridge.mitm_reinject_port;
        assert_ne!(candidate_listen, first_listen);
        opts.mitm = Some(candidate.bridge.clone());
        let plan = compile_to_singbox(&trace.config, &opts);
        let config_json = serde_json::to_string_pretty(&plan.config_json).unwrap();
        runtime
            .driver
            .check_config(&config_json, trace.generation, trace.revision, None)
            .await
            .unwrap();
        let conflict = TcpListener::bind((Ipv4Addr::LOCALHOST, reinject)).unwrap();
        let reload_error = runtime
            .run_checked(
                &plan,
                &config_json,
                None,
                None,
                Some(EngineActivation {
                    trace,
                    mitm: Some(candidate),
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(reload_error.contains("bind"), "{reload_error}");
        assert!(!reload_error.contains(&runtime.controller_secret));
        drop(conflict);
        let restored = runtime.status().await;
        assert!(restored.engine_running && restored.mitm.active);
        assert_eq!(restored.mitm.listen_port, Some(first_listen));
        assert_eq!(restored.mitm.reinject_port, active.mitm.reinject_port);
        assert!(
            fs::read_to_string(dir.path().join("sing-box.generated.json")).unwrap() == generated
        );
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, candidate_listen))
                .await
                .is_err()
        );

        let disabled = runtime.set_mitm_enabled(false).await.unwrap();
        assert!(disabled.engine_running && !disabled.mitm.active);
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, first_listen))
                .await
                .is_err()
        );
        runtime.stop_engine_internal(false).await.unwrap();
    }
}

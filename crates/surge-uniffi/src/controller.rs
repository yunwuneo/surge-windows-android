use crate::callbacks::CallbackSlot;
use crate::*;
use parking_lot::Mutex;
use std::{collections::HashMap, future::Future, net::SocketAddr, path::PathBuf, sync::Arc};
use surge_engine::{
    platform::AndroidVpnNotReady, AndroidPlatformHooks, CompileTarget, ExternalKernelDriver,
    ExternalResourceKind, ExternalResourceRefreshTrigger, RefreshFilter, RuntimeEvent,
    RuntimeStatus, SurgeRuntime, SurgeRuntimeOptions,
};
use tokio::{
    sync::{broadcast, watch},
    task::JoinHandle,
};

type FfiResult<T> = Result<T, SurgeFfiError>;
type ShutdownResult = watch::Receiver<Option<FfiResult<()>>>;

#[derive(Default)]
struct Lifecycle {
    pump: Option<JoinHandle<()>>,
    shutdown: Option<ShutdownResult>,
}

struct ControllerState {
    vpn: Arc<CallbackSlot<dyn AndroidVpnCallback>>,
    libbox: Arc<CallbackSlot<dyn LibboxBridgeCallback>>,
    event_callback: Arc<CallbackSlot<dyn RuntimeEventCallback>>,
    lifecycle: Mutex<Lifecycle>,
    mutation: tokio::sync::Mutex<()>,
    events: broadcast::Sender<FfiRuntimeEvent>,
    published_status: Mutex<Option<FfiRuntimeStatus>>,
}

impl ControllerState {
    fn ensure_open(&self) -> FfiResult<()> {
        if self.lifecycle.lock().shutdown.is_some() {
            return Err(SurgeFfiError::Internal {
                message: "The Android controller has been shut down".into(),
            });
        }
        Ok(())
    }

    fn publish_status(&self, status: FfiRuntimeStatus) {
        let mut previous = self.published_status.lock();
        if previous.as_ref() != Some(&status) {
            *previous = Some(status.clone());
            let _ = self
                .events
                .send(FfiRuntimeEvent::EngineStatusChanged { status });
        }
    }
}

#[derive(uniffi::Object)]
pub struct SurgeAndroidController {
    runtime: Arc<SurgeRuntime>,
    state: Arc<ControllerState>,
}

#[uniffi::export]
impl SurgeAndroidController {
    #[uniffi::constructor]
    pub fn new(config: FfiControllerConfig) -> FfiResult<Arc<Self>> {
        validate_config(&config)?;
        let data_dir = PathBuf::from(config.data_dir);
        let state = Arc::new(ControllerState {
            vpn: Arc::default(),
            libbox: Arc::default(),
            event_callback: Arc::default(),
            lifecycle: Mutex::default(),
            mutation: tokio::sync::Mutex::default(),
            events: broadcast::channel(32).0,
            published_status: Mutex::default(),
        });
        let platform = Arc::new(AndroidPlatformHooks::new(Some(state.vpn.clone())));
        let driver = Arc::new(ExternalKernelDriver::new(
            data_dir.clone(),
            CompileTarget::AndroidLibbox {
                tun_stack: config.tun_stack.unwrap_or_else(|| "gvisor".into()),
                tun_mtu: config.tun_mtu.unwrap_or(9000),
                strict_route: config.strict_route,
                enable_http_proxy: config.enable_http_proxy,
                find_process: config.find_process,
                exclude_packages: config.exclude_packages,
                include_packages: config.include_packages,
            },
            state.libbox.clone(),
        ));
        let runtime = SurgeRuntime::with_initial_settings(
            data_dir,
            &config.default_conf_text,
            SurgeRuntimeOptions {
                controller_addr: config.controller_addr,
                ..Default::default()
            },
            platform,
            driver,
            config.initial_tun_enabled,
            Some(config.initial_mitm_enabled),
        )
        .map_err(|error| map_error(None, error, config_error))?;
        Ok(Arc::new(Self { runtime, state }))
    }

    pub fn attach_bridges(
        &self,
        vpn: Arc<dyn AndroidVpnCallback>,
        libbox: Arc<dyn LibboxBridgeCallback>,
    ) {
        let lifecycle = self.state.lifecycle.lock();
        if lifecycle.shutdown.is_some() {
            return;
        }
        let previous = (
            self.state.vpn.replace(Some(vpn)),
            self.state.libbox.replace(Some(libbox)),
        );
        drop(lifecycle);
        drop(previous);
    }

    pub fn detach_bridges(&self) {
        let lifecycle = self.state.lifecycle.lock();
        let previous = (
            self.state.vpn.replace(None),
            self.state.libbox.replace(None),
            self.state.event_callback.replace(None),
        );
        drop(lifecycle);
        drop(previous);
    }

    pub fn set_event_callback(&self, callback: Option<Arc<dyn RuntimeEventCallback>>) {
        let lifecycle = self.state.lifecycle.lock();
        if lifecycle.shutdown.is_some() {
            return;
        }
        let previous = self.state.event_callback.replace(callback);
        // A newly registered listener receives the next status observation even if it is unchanged.
        *self.state.published_status.lock() = None;
        drop(lifecycle);
        drop(previous);
    }

    pub fn get_telemetry_snapshot(&self) -> FfiTelemetrySnapshot {
        self.runtime.telemetry_snapshot().into()
    }

    pub fn get_request_http_detail(&self, request_id: String) -> Option<FfiHttpInspectionDetail> {
        self.runtime
            .request_http_inspection(&request_id)
            .map(Into::into)
    }

    pub fn reveal_request_header(
        &self,
        request_id: String,
        phase: FfiHttpPhase,
        index: u32,
    ) -> FfiResult<String> {
        self.runtime
            .reveal_request_header(&request_id, phase.as_str(), index as usize)
            .map(|header| header.value)
            .ok_or_else(|| {
                SurgeFfiError::invalid("No revealable header at this request, phase, and index")
            })
    }

    pub fn clear_requests(&self) {
        self.runtime.clear_requests();
    }

    pub fn test_rule(&self, input: FfiRuleEvalInput) -> FfiResult<FfiRuleTraceResult> {
        if input
            .package_name
            .as_deref()
            .is_some_and(|name| !surge_conf::is_valid_android_package_name(name))
        {
            return Err(SurgeFfiError::invalid("Invalid Android package name"));
        }
        Ok(self.runtime.test_rule(input.into()).into())
    }

    pub fn get_script_logs(
        &self,
        script_name: Option<String>,
        outcome_filter: Option<String>,
        limit: u32,
    ) -> Vec<FfiScriptLogEntry> {
        self.runtime
            .get_script_logs(script_name.as_deref())
            .entries
            .into_iter()
            .filter(|entry| {
                outcome_filter.as_deref().is_none_or(|outcome| {
                    script_outcome_label(entry.outcome).eq_ignore_ascii_case(outcome)
                })
            })
            .take(limit as usize)
            .map(Into::into)
            .collect()
    }

    pub fn clear_script_logs(&self) {
        self.runtime.clear_script_logs();
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SurgeAndroidController {
    pub async fn start_background_services(&self) -> FfiResult<()> {
        let mut lifecycle = self.state.lifecycle.lock();
        if lifecycle.shutdown.is_some() {
            return Err(SurgeFfiError::Internal {
                message: "The Android controller has been shut down".into(),
            });
        }
        if lifecycle.pump.is_none() {
            lifecycle.pump = Some(tokio::spawn(forward_events(
                self.runtime.subscribe_events(),
                self.state.events.subscribe(),
                self.state.event_callback.clone(),
            )));
            self.runtime.start_background_updater();
        }
        Ok(())
    }

    pub async fn shutdown(&self) -> FfiResult<()> {
        let mut completion = self.begin_shutdown();
        loop {
            if let Some(result) = completion.borrow_and_update().clone() {
                return result;
            }
            completion
                .changed()
                .await
                .map_err(|error| internal_error(error.to_string()))?;
        }
    }

    pub async fn start_engine(&self) -> FfiResult<()> {
        self.status_mutation("start_engine", |runtime| async move {
            runtime.start_engine().await
        })
        .await
    }

    pub async fn stop_engine(&self) -> FfiResult<()> {
        self.status_mutation("stop_engine", |runtime| async move {
            runtime.stop_engine().await
        })
        .await
    }

    pub async fn restart_engine(&self) -> FfiResult<()> {
        self.status_mutation("restart_engine", |runtime| async move {
            runtime.restart_engine().await
        })
        .await
    }

    pub async fn get_status(&self) -> FfiRuntimeStatus {
        let _op = self.state.mutation.lock().await;
        let status = FfiRuntimeStatus::from_runtime(self.runtime.status().await, &self.runtime);
        self.state.publish_status(status.clone());
        status
    }

    pub async fn reset_network(&self) -> FfiResult<()> {
        self.mutate("reset_network", kernel_error, |runtime| async move {
            runtime.reset_network().await
        })
        .await
    }

    pub async fn pause_engine(&self) -> FfiResult<()> {
        self.mutate("pause_engine", kernel_error, |runtime| async move {
            runtime.pause_engine().await
        })
        .await
    }

    pub async fn wake_engine(&self) -> FfiResult<()> {
        self.mutate("wake_engine", kernel_error, |runtime| async move {
            runtime.wake_engine().await
        })
        .await
    }

    pub async fn notify_vpn_revoked(&self, reason: String) -> FfiResult<()> {
        self.status_mutation("notify_vpn_revoked", move |runtime| async move {
            runtime
                .revoke_android_vpn(runtime.redact_controller_secret(reason))
                .await?;
            Ok(runtime.status().await)
        })
        .await
    }

    pub async fn set_outbound_mode(&self, mode: FfiOutboundMode) -> FfiResult<()> {
        self.status_mutation("set_outbound_mode", move |runtime| async move {
            runtime.set_outbound_mode(mode.into()).await
        })
        .await
    }

    pub async fn set_tun_enabled(&self, enabled: bool) -> FfiResult<()> {
        self.status_mutation("set_tun_enabled", move |runtime| async move {
            runtime.set_tun_enabled(enabled).await
        })
        .await
    }

    pub async fn set_demo_mode(&self, enabled: bool) -> FfiResult<()> {
        self.status_mutation("set_demo_mode", move |runtime| async move {
            runtime.set_demo_mode(enabled).await
        })
        .await
    }

    pub async fn list_policy_groups(&self) -> Vec<FfiPolicyGroupSummary> {
        self.runtime
            .policy_groups()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub async fn list_proxy_nodes(&self) -> Vec<FfiProxyNodeSummary> {
        self.runtime
            .proxy_nodes()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub async fn select_policy(&self, group: String, policy: String) -> FfiResult<()> {
        self.status_mutation("select_policy", move |runtime| async move {
            runtime.select_policy(&group, &policy).await
        })
        .await
    }

    pub async fn test_group_delays(&self, group: String) -> HashMap<String, Option<u64>> {
        match self.runtime.test_group_delays(&group).await {
            Ok(delays) => delays.into_iter().collect(),
            Err(error) => {
                self.report_error("test_group_delays", error, kernel_error);
                HashMap::new()
            }
        }
    }

    pub async fn close_connection(&self, conn_id: String) -> FfiResult<()> {
        // Clash IDs can only name a single connection path segment.
        if conn_id.is_empty()
            || conn_id == "."
            || conn_id == ".."
            || !conn_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(SurgeFfiError::invalid("Invalid connection ID"));
        }
        self.runtime
            .close_connection(&conn_id)
            .await
            .map_err(|error| self.report_error("close_connection", error, kernel_error))
    }

    pub async fn list_profiles(&self) -> Vec<String> {
        let runtime = self.runtime.clone();
        tokio::task::spawn_blocking(move || runtime.list_profiles())
            .await
            .unwrap_or_default()
    }

    pub async fn get_profile_summary(&self) -> FfiResult<FfiProfileSummary> {
        let runtime = self.runtime.clone();
        blocking(move || runtime.current_profile_summary().into()).await
    }

    pub async fn save_and_apply_profile(
        &self,
        name: String,
        raw_content: String,
    ) -> FfiResult<FfiProfileSummary> {
        self.mutate(
            "save_and_apply_profile",
            config_error,
            move |runtime| async move {
                Ok(runtime
                    .save_and_apply_profile(&name, &raw_content)
                    .await?
                    .into())
            },
        )
        .await
    }

    pub async fn switch_profile(&self, name: String) -> FfiResult<FfiProfileSummary> {
        self.mutate("switch_profile", config_error, move |runtime| async move {
            Ok(runtime.switch_profile(&name).await?.into())
        })
        .await
    }

    pub async fn apply_sgmodule(
        &self,
        module_text: String,
        args: HashMap<String, String>,
    ) -> FfiResult<FfiProfileSummary> {
        self.mutate("apply_sgmodule", config_error, move |runtime| async move {
            Ok(runtime
                .apply_sgmodule_to_active(&module_text, args.into_iter().collect())
                .await?
                .into())
        })
        .await
    }

    pub async fn get_external_resources_status(&self) -> FfiExternalResourcesSnapshot {
        self.runtime.external_resources_status().into()
    }

    pub async fn refresh_external_resources(
        &self,
        kind_filter: Option<Vec<String>>,
        resource_id: Option<String>,
        force: bool,
    ) -> FfiResult<FfiExternalResourcesSnapshot> {
        self.state.ensure_open()?;
        let (filter, trigger) = refresh_filter(kind_filter, resource_id)?;
        Ok(self
            .runtime
            .refresh_external_resources(filter, force, trigger)
            .await
            .snapshot
            .into())
    }

    pub async fn set_mitm_enabled(&self, enabled: bool) -> FfiResult<()> {
        self.status_mutation("set_mitm_enabled", move |runtime| async move {
            runtime.set_mitm_enabled(enabled).await
        })
        .await
    }

    pub async fn get_mitm_ca_info(&self) -> FfiResult<FfiMitmCaInfo> {
        self.runtime
            .get_mitm_ca_status()
            .await
            .map(Into::into)
            .map_err(|error| self.report_error("get_mitm_ca_info", error, io_error))
    }

    pub async fn generate_mitm_ca(&self, force_reset: bool) -> FfiResult<FfiMitmCaInfo> {
        self.mutate("generate_mitm_ca", io_error, move |runtime| async move {
            Ok(runtime.generate_mitm_ca(force_reset).await?.into())
        })
        .await
    }

    pub async fn get_mitm_ca_cert_pem(&self) -> FfiResult<String> {
        let pem = self
            .runtime
            .mitm_ca_cert_pem()
            .await
            .map_err(|error| self.report_error("get_mitm_ca_cert_pem", error, io_error))?;
        if pem.contains("PRIVATE KEY") {
            return Err(internal_error(
                "CA export must only contain a public certificate".into(),
            ));
        }
        Ok(pem)
    }

    pub async fn list_persistent_store(&self) -> FfiResult<Vec<FfiPersistentStoreEntry>> {
        let runtime = self.runtime.clone();
        blocking(move || {
            runtime
                .list_persistent_store_entries()
                .into_iter()
                .map(Into::into)
                .collect()
        })
        .await
    }

    pub async fn delete_persistent_store_key(&self, key: String) -> FfiResult<()> {
        self.mutate(
            "delete_persistent_store_key",
            io_error,
            move |runtime| async move {
                tokio::task::spawn_blocking(move || runtime.delete_persistent_store_key(&key))
                    .await??;
                Ok(())
            },
        )
        .await
    }

    pub async fn clear_persistent_store(&self) -> FfiResult<()> {
        self.mutate("clear_persistent_store", io_error, |runtime| async move {
            tokio::task::spawn_blocking(move || runtime.clear_persistent_store()).await?
        })
        .await
    }
}

impl SurgeAndroidController {
    fn begin_shutdown(&self) -> ShutdownResult {
        let mut lifecycle = self.state.lifecycle.lock();
        if let Some(completion) = &lifecycle.shutdown {
            return completion.clone();
        }

        let (finished, completion) = watch::channel(None);
        lifecycle.shutdown = Some(completion.clone());
        let vpn = self.state.vpn.replace(None);
        let libbox = self.state.libbox.replace(None);
        let events = self.state.event_callback.replace(None);
        if let Some(pump) = lifecycle.pump.take() {
            pump.abort();
        }
        self.runtime.shutdown_background_updater();
        drop(lifecycle);
        drop((vpn, events));

        let runtime = self.runtime.clone();
        let state = self.state.clone();
        tokio::spawn(async move {
            let _op = state.mutation.lock().await;
            // The draining callback is only held for the final external stop, after any active mutation.
            let external = stop_detached_libbox(libbox).await;
            let demo = runtime.set_demo_mode(false).await;
            let engine = runtime.stop_engine().await;
            let result = external
                .and(demo.map(|_| ()))
                .and(engine.map(|_| ()))
                .map_err(|error| map_error(Some(&runtime), error, kernel_error));
            let _ = finished.send(Some(result));
        });
        completion
    }

    async fn mutate<T, F>(
        &self,
        operation: &'static str,
        fallback: fn(String) -> SurgeFfiError,
        action: impl FnOnce(Arc<SurgeRuntime>) -> F + Send + 'static,
    ) -> FfiResult<T>
    where
        T: Send + 'static,
        F: Future<Output = anyhow::Result<T>> + Send + 'static,
    {
        let state = self.state.clone();
        let runtime = self.runtime.clone();
        // A cancelled Kotlin coroutine may abandon the result while a kernel mutation is in progress.
        tokio::spawn(async move {
            let _op = state.mutation.lock().await;
            state.ensure_open()?;
            action(runtime.clone())
                .await
                .map_err(|error| publish_error(&state, &runtime, operation, error, fallback))
        })
        .await
        .map_err(|err| internal_error(err.to_string()))?
    }

    async fn status_mutation<F>(
        &self,
        operation: &'static str,
        action: impl FnOnce(Arc<SurgeRuntime>) -> F + Send + 'static,
    ) -> FfiResult<()>
    where
        F: Future<Output = anyhow::Result<RuntimeStatus>> + Send + 'static,
    {
        let state = self.state.clone();
        self.mutate(operation, kernel_error, move |runtime| async move {
            let status = action(runtime.clone()).await?;
            state.publish_status(FfiRuntimeStatus::from_runtime(status, &runtime));
            Ok(())
        })
        .await
    }

    fn report_error(
        &self,
        operation: &str,
        error: anyhow::Error,
        fallback: fn(String) -> SurgeFfiError,
    ) -> SurgeFfiError {
        publish_error(&self.state, &self.runtime, operation, error, fallback)
    }
}

impl Drop for SurgeAndroidController {
    fn drop(&mut self) {
        if let Some(pump) = self.state.lifecycle.lock().pump.take() {
            pump.abort();
        }
        self.runtime.shutdown_background_updater();
    }
}

async fn stop_detached_libbox(
    callback: Option<Arc<dyn LibboxBridgeCallback>>,
) -> anyhow::Result<()> {
    if let Some(callback) = callback {
        tokio::task::spawn_blocking(move || {
            if callback.is_running() {
                callback.stop_box()?;
            }
            Ok::<_, PlatformCallbackError>(())
        })
        .await??;
    }
    Ok(())
}

async fn forward_events(
    mut engine: broadcast::Receiver<RuntimeEvent>,
    mut local: broadcast::Receiver<FfiRuntimeEvent>,
    slot: Arc<CallbackSlot<dyn RuntimeEventCallback>>,
) {
    loop {
        let event = tokio::select! {
            result = engine.recv() => result.map(Into::into),
            result = local.recv() => result,
        };
        match event {
            Ok(event) => {
                let slot = slot.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(callback) = slot.get() {
                        callback.on_event(event);
                    }
                })
                .await;
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn publish_error(
    state: &ControllerState,
    runtime: &SurgeRuntime,
    operation: &str,
    error: anyhow::Error,
    fallback: fn(String) -> SurgeFfiError,
) -> SurgeFfiError {
    let error = map_error(Some(runtime), error, fallback);
    let _ = state.events.send(FfiRuntimeEvent::Error {
        operation: operation.into(),
        error: error.clone(),
    });
    error
}

fn map_error(
    runtime: Option<&SurgeRuntime>,
    error: anyhow::Error,
    fallback: fn(String) -> SurgeFfiError,
) -> SurgeFfiError {
    let message = format!("{error:#}");
    let message = match runtime {
        Some(runtime) => runtime.redact_controller_secret(message),
        None => message,
    };
    match error.downcast_ref::<PlatformCallbackError>() {
        Some(PlatformCallbackError::VpnNotPrepared { .. }) => {
            SurgeFfiError::VpnNotReady { message }
        }
        Some(PlatformCallbackError::ConfigInvalid { .. }) => config_error(message),
        Some(_) => kernel_error(message),
        None if error.is::<AndroidVpnNotReady>() => SurgeFfiError::VpnNotReady { message },
        None if error.is::<std::io::Error>() => io_error(message),
        None if error.is::<tokio::task::JoinError>() => internal_error(message),
        None => fallback(message),
    }
}

fn kernel_error(message: String) -> SurgeFfiError {
    SurgeFfiError::KernelError { message }
}
fn config_error(message: String) -> SurgeFfiError {
    SurgeFfiError::ConfigInvalid { message }
}
fn io_error(message: String) -> SurgeFfiError {
    SurgeFfiError::IoError { message }
}
fn internal_error(message: String) -> SurgeFfiError {
    SurgeFfiError::Internal { message }
}

async fn blocking<T: Send + 'static>(action: impl FnOnce() -> T + Send + 'static) -> FfiResult<T> {
    tokio::task::spawn_blocking(action)
        .await
        .map_err(|error| internal_error(error.to_string()))
}

fn validate_config(config: &FfiControllerConfig) -> FfiResult<()> {
    if config.data_dir.trim().is_empty() {
        return Err(SurgeFfiError::invalid(
            "Android data directory must be provided",
        ));
    }
    if let Some(address) = config.controller_addr.as_deref() {
        let socket = address
            .parse::<SocketAddr>()
            .map_err(|_| SurgeFfiError::invalid("Invalid Clash controller socket address"))?;
        if !socket.ip().is_loopback() {
            return Err(SurgeFfiError::invalid(
                "Clash controller address must be loopback",
            ));
        }
    }
    if !config.include_packages.is_empty() && !config.exclude_packages.is_empty() {
        return Err(SurgeFfiError::invalid(
            "Android TUN include_packages and exclude_packages are mutually exclusive",
        ));
    }
    if config
        .include_packages
        .iter()
        .chain(&config.exclude_packages)
        .any(|name| !surge_conf::is_valid_android_package_name(name))
    {
        return Err(SurgeFfiError::invalid(
            "Invalid Android package name in TUN configuration",
        ));
    }
    Ok(())
}

fn refresh_filter(
    kind_filter: Option<Vec<String>>,
    resource_id: Option<String>,
) -> FfiResult<(RefreshFilter, ExternalResourceRefreshTrigger)> {
    use ExternalResourceRefreshTrigger::{ManualAll, ManualKind, ManualSingle};
    match (kind_filter, resource_id) {
        (None, None) => Ok((RefreshFilter::All, ManualAll)),
        (None, Some(id)) if !id.trim().is_empty() => {
            Ok((RefreshFilter::ResourceId(id), ManualSingle))
        }
        (Some(kinds), None) => {
            let kinds = kinds
                .into_iter()
                .map(|kind| match kind.to_ascii_lowercase().as_str() {
                    "rule-set" => Ok(ExternalResourceKind::RuleSet),
                    "domain-set" => Ok(ExternalResourceKind::DomainSet),
                    "policy-path" => Ok(ExternalResourceKind::PolicyPath),
                    "script" => Ok(ExternalResourceKind::Script),
                    _ => Err(SurgeFfiError::invalid(format!(
                        "Unknown resource kind: {kind}"
                    ))),
                })
                .collect::<FfiResult<Vec<_>>>()?;
            Ok((RefreshFilter::Kinds(kinds), ManualKind))
        }
        _ => Err(SurgeFfiError::invalid(
            "Use either a kind filter or a non-empty resource ID",
        )),
    }
}

#[cfg(test)]
mod tests;

use crate::compiler::{
    compile_to_singbox, is_reject_policy, parse_listen_port, CompileOptions, CompiledSingBoxPlan,
    OutboundMode,
};
use crate::installer::{
    download_official_singbox, ensure_geoip_cn_srs, geoip_cn_srs_path, locate_singbox_binary,
    probe_kernel_status, KernelStatus,
};
use crate::platform::{
    default_platform_hooks, PlatformNetworkHooks, SystemProxyState, TunDescriptor, TunPreparation,
};
use crate::remote_cache::{
    self, CacheError, ExternalResourceRefreshResult, ExternalResourceRefreshTrigger,
    ExternalResourceSyncStatus, ExternalResourcesSnapshot, RefreshFilter, ResolvedResources,
    Resources, StagedResource,
};
use crate::telemetry::{ClashConnectionsFrame, TelemetrySnapshot, TelemetryStore};
use crate::write_atomic;
use anyhow::{Context, Result};
use chrono::Utc;
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;
use surge_conf::{
    evaluate_rules_with_rulesets, parse_surge_conf_raw, redact_mitm_ca_values,
    restore_mitm_ca_values, CachedRuleSet, RuleEvalInput, RuleKind, RuleTraceResult, SurgeConfig,
};
use surge_mitm::{CaManager, PersistentStore, ScriptLogStore};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, watch, Mutex};
use tokio::task::JoinHandle;

mod mitm;

use mitm::{ActiveMitm, EngineTraceContext};
pub use mitm::{CaExportPayload, MitmCaInfo, MitmRuntimeStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub engine_running: bool,
    pub demo_mode: bool,
    pub outbound_mode: OutboundMode,
    pub system_proxy: SystemProxyState,
    pub tun_enabled: bool,
    pub is_elevated: bool,
    pub platform: String,
    pub active_profile_name: String,
    pub mixed_listen: String,
    pub controller_addr: String,
    pub kernel: KernelStatus,
    pub last_error: Option<String>,
    pub selected_policies: BTreeMap<String, String>,
    pub profile_revision: u64,
    pub external_resources_revision: u64,
    pub mitm: MitmRuntimeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub name: String,
    pub raw_content: String,
    pub parsed: SurgeConfig,
    pub compiled_singbox_json: String,
    pub compiler_warnings: Vec<String>,
    pub profile_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RuntimeEvent {
    ProfileRevisionChanged {
        profile_revision: u64,
        active_profile_name: String,
        reason: String,
    },
    ExternalResourcesUpdated {
        snapshot: ExternalResourcesSnapshot,
        result: Option<ExternalResourceRefreshResult>,
    },
    MitmStatusChanged {
        mitm: MitmRuntimeStatus,
    },
    ScriptLogsUpdated {
        revision: u64,
        error_count: usize,
    },
    ScriptNotification {
        script_name: String,
        title: String,
        subtitle: Option<String>,
        body: String,
        timestamp: chrono::DateTime<Utc>,
    },
}

#[derive(Clone)]
struct StateData {
    active_profile_name: String,
    raw_conf: String,
    base_conf: SurgeConfig,
    parsed_conf: SurgeConfig,
    remote_ruleset_paths: BTreeMap<String, PathBuf>,
    cached_rulesets: Arc<BTreeMap<String, CachedRuleSet>>,
    outbound_mode: OutboundMode,
    tun_enabled: bool,
    demo_mode: bool,
    preferred_policies: BTreeMap<String, String>,
    selected_policies: BTreeMap<String, String>,
    mixed_port: u16,
    socks_port: Option<u16>,
    controller_addr: String,
    last_error: Option<String>,
    config_generation: u64,
    profile_revision: u64,
    external_resources_revision: u64,
    syncing_resource_ids: BTreeSet<String>,
    in_memory_resource_meta: Resources,
    resolved_scripts: BTreeMap<String, String>,
    mitm_enabled: bool,
    mitm_override: Option<bool>,
    mitm_ca: MitmCaInfo,
    mitm_preview: Option<crate::compiler::MitmCompileBridge>,
}

impl StateData {
    fn apply_resolved(&mut self, resolved: ResolvedResources) {
        self.selected_policies = selections_for_config(&resolved.config, &self.preferred_policies);
        self.parsed_conf = resolved.config;
        self.remote_ruleset_paths = resolved.remote_ruleset_paths;
        self.cached_rulesets = Arc::new(resolved.cached_rulesets);
        self.resolved_scripts = resolved.resolved_scripts;
    }

    fn external_snapshot(&self) -> ExternalResourcesSnapshot {
        remote_cache::snapshot(
            &self.in_memory_resource_meta,
            self.external_resources_revision,
            &self.syncing_resource_ids,
        )
    }
}

struct ProcessSupervisor {
    child: Option<Child>,
    active_outbound_tags: Vec<String>,
    ws_tasks: Vec<JoinHandle<()>>,
    demo_task: Option<JoinHandle<()>>,
    tun_fd: Option<i32>,
    mixed_port: Option<u16>,
    outbound_mode: OutboundMode,
    mitm: Option<ActiveMitm>,
    controller_addr: Option<String>,
    trace: Option<Arc<EngineTraceContext>>,
    config_bytes: Option<Vec<u8>>,
}

struct EngineActivation {
    trace: Arc<EngineTraceContext>,
    mitm: Option<ActiveMitm>,
}

impl ProcessSupervisor {
    fn running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    async fn stop_child(&mut self) -> Result<()> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill().await?;
            }
            self.child.take();
        }
        for handle in &self.ws_tasks {
            handle.abort();
        }
        for handle in self.ws_tasks.drain(..) {
            let _ = handle.await;
        }
        self.active_outbound_tags.clear();
        self.tun_fd = None;
        self.mixed_port = None;
        self.controller_addr = None;
        self.trace = None;
        self.config_bytes = None;
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct SchedulerSignal {
    config_generation: u64,
    updater_epoch: u64,
    background_running: bool,
    shutdown: bool,
}

pub struct SurgeRuntime {
    data_dir: PathBuf,
    profiles_dir: PathBuf,
    platform: Arc<dyn PlatformNetworkHooks>,
    state: Arc<RwLock<StateData>>,
    // When nested, acquire sync_lock, engine_op_lock, supervisor, then state.
    sync_lock: Arc<Mutex<()>>,
    engine_op_lock: Mutex<()>,
    supervisor: Mutex<ProcessSupervisor>,
    telemetry: Arc<TelemetryStore>,
    scheduler: watch::Sender<SchedulerSignal>,
    events: broadcast::Sender<RuntimeEvent>,
    ca: Arc<CaManager>,
    ca_op_lock: Arc<parking_lot::Mutex<()>>,
    persistent_store: Arc<PersistentStore>,
    script_logs: Arc<ScriptLogStore>,
}

impl SurgeRuntime {
    pub fn new(data_dir: PathBuf, default_conf_text: &str) -> Result<Arc<Self>> {
        let data_dir = std::path::absolute(data_dir)?;
        let profiles_dir = data_dir.join("profiles");
        fs::create_dir_all(&profiles_dir)?;

        let default_profile_path = profiles_dir.join("default.conf");
        if !default_profile_path.exists() {
            fs::write(&default_profile_path, default_conf_text)?;
        }

        let raw_conf = fs::read_to_string(&default_profile_path)
            .unwrap_or_else(|_| default_conf_text.to_string());
        let base_conf = parse_surge_conf_raw(&raw_conf);
        let resources = remote_cache::load_resources(&base_conf, &data_dir);
        let ResolvedResources {
            config: parsed_conf,
            remote_ruleset_paths,
            cached_rulesets,
            resolved_scripts,
        } = ResolvedResources::from_resources(&base_conf, &resources, &data_dir);
        let mixed_port = parse_listen_port(&parsed_conf.general.http_listen, 6152);
        let socks_port = Some(parse_listen_port(&parsed_conf.general.socks5_listen, 6153));

        let preferred_policies = load_selected_policies(&data_dir);
        let selected_policies = selections_for_config(&parsed_conf, &preferred_policies);
        let platform = default_platform_hooks();
        let file_protection = platform.clone();
        let ca = Arc::new(
            CaManager::new(&data_dir).with_private_file_protection(move |path| {
                file_protection.restrict_private_key_file(path)
            }),
        );
        let mitm_ca = MitmCaInfo::new(
            ca.info(),
            crate::platform::CaTrustStatus::Missing,
            platform.as_ref(),
        );
        let mitm_override = mitm::load_mitm_override(&data_dir);
        let mitm_enabled = mitm_override.unwrap_or(base_conf.mitm.enable);
        let store_protection = platform.clone();
        let persistent_store = Arc::new(PersistentStore::open_with_file_restriction(
            &data_dir,
            move |path| {
                store_protection
                    .restrict_private_key_file(path)
                    .map_err(std::io::Error::other)
            },
        )?);

        Ok(Arc::new(Self {
            data_dir,
            profiles_dir,
            platform,
            state: Arc::new(RwLock::new(StateData {
                active_profile_name: "default.conf".to_string(),
                raw_conf,
                base_conf,
                parsed_conf,
                remote_ruleset_paths,
                cached_rulesets: Arc::new(cached_rulesets),
                outbound_mode: OutboundMode::Rule,
                tun_enabled: false,
                demo_mode: false,
                preferred_policies,
                selected_policies,
                mixed_port,
                socks_port,
                controller_addr: "127.0.0.1:19090".to_string(),
                last_error: None,
                config_generation: 0,
                profile_revision: 1,
                external_resources_revision: 0,
                syncing_resource_ids: BTreeSet::new(),
                in_memory_resource_meta: resources,
                resolved_scripts,
                mitm_enabled,
                mitm_override,
                mitm_ca,
                mitm_preview: None,
            })),
            sync_lock: Arc::new(Mutex::new(())),
            engine_op_lock: Mutex::new(()),
            supervisor: Mutex::new(ProcessSupervisor {
                child: None,
                active_outbound_tags: Vec::new(),
                ws_tasks: Vec::new(),
                demo_task: None,
                tun_fd: None,
                mixed_port: None,
                outbound_mode: OutboundMode::Rule,
                mitm: None,
                controller_addr: None,
                trace: None,
                config_bytes: None,
            }),
            telemetry: TelemetryStore::new(),
            scheduler: watch::Sender::new(SchedulerSignal::default()),
            events: broadcast::channel(32).0,
            ca,
            ca_op_lock: Arc::new(parking_lot::Mutex::new(())),
            persistent_store,
            script_logs: Arc::new(ScriptLogStore::default()),
        }))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn telemetry_snapshot(&self) -> TelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn clear_requests(&self) {
        self.telemetry.clear_requests();
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events.subscribe()
    }

    pub fn external_resources_status(&self) -> ExternalResourcesSnapshot {
        self.state.read().external_snapshot()
    }

    pub fn start_background_updater(self: &Arc<Self>) {
        let mut epoch = 0;
        if !self.scheduler.send_if_modified(|signal| {
            if signal.background_running {
                return false;
            }
            signal.background_running = true;
            signal.shutdown = false;
            epoch = signal.updater_epoch;
            true
        }) {
            return;
        }
        let runtime = Arc::downgrade(self);
        let mut receiver = self.scheduler.subscribe();
        tokio::spawn(async move {
            loop {
                let signal = *receiver.borrow_and_update();
                if signal.shutdown || signal.updater_epoch != epoch {
                    break;
                }
                let Some(runtime) = runtime.upgrade() else {
                    break;
                };
                let now = Utc::now();
                let next = {
                    let state = runtime.state.read();
                    if state.config_generation == signal.config_generation {
                        state
                            .in_memory_resource_meta
                            .values()
                            .map(|resource| {
                                if resource.is_due(now) {
                                    now
                                } else {
                                    resource.next_check_at().unwrap_or(now)
                                }
                            })
                            .min()
                    } else {
                        None
                    }
                };
                if next.is_some_and(|next| next <= now) {
                    let weak = Arc::downgrade(&runtime);
                    drop(runtime);
                    Self::refresh_resources(
                        weak,
                        RefreshFilter::All,
                        false,
                        ExternalResourceRefreshTrigger::Background,
                        Some(signal.config_generation),
                    )
                    .await;
                    continue;
                }
                drop(runtime);
                if let Some(next) = next {
                    let wait = (next - now)
                        .to_std()
                        .unwrap_or_default()
                        .min(Duration::from_secs(remote_cache::MAX_UPDATE_INTERVAL_SECS));
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = receiver.changed() => {}
                    }
                } else if receiver.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    pub fn shutdown_background_updater(&self) {
        self.scheduler.send_modify(|signal| {
            signal.shutdown = true;
            signal.background_running = false;
            signal.updater_epoch += 1;
        });
    }

    pub async fn refresh_external_resources(
        self: &Arc<Self>,
        filter: RefreshFilter,
        force: bool,
        trigger: ExternalResourceRefreshTrigger,
    ) -> ExternalResourceRefreshResult {
        Self::refresh_resources(Arc::downgrade(self), filter, force, trigger, None).await
    }

    async fn refresh_resources(
        owner: Weak<Self>,
        filter: RefreshFilter,
        force: bool,
        trigger: ExternalResourceRefreshTrigger,
        expected_generation: Option<u64>,
    ) -> ExternalResourceRefreshResult {
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        let mut receiver = runtime.scheduler.subscribe();
        let sync_lock = Arc::clone(&runtime.sync_lock);
        drop(runtime);
        let initial = *receiver.borrow_and_update();
        let sync = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => return cancelled_refresh(&owner, trigger),
            lock = sync_lock.lock_owned() => lock,
        };
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        let (generation, resources) = {
            let mut state = runtime.state.write();
            let generation = state.config_generation;
            if initial.config_generation != generation
                || expected_generation.is_some_and(|expected| expected != generation)
                || initial.shutdown
            {
                drop(state);
                return runtime.refresh_result(trigger, &[], false, None);
            }
            let now = Utc::now();
            let resources: Vec<_> = state
                .in_memory_resource_meta
                .values()
                .filter(|resource| {
                    resource.spec.matches(&filter)
                        && (force
                            || match trigger {
                                ExternalResourceRefreshTrigger::Background => resource.is_due(now),
                                ExternalResourceRefreshTrigger::Startup => {
                                    !resource.has_cache() || resource.is_due(now)
                                }
                                _ => true,
                            })
                })
                .cloned()
                .collect();
            if !resources.is_empty() {
                state.syncing_resource_ids = resources
                    .iter()
                    .map(|resource| resource.spec.id.clone())
                    .collect();
                state.external_resources_revision += 1;
            }
            (generation, resources)
        };
        if resources.is_empty() {
            return runtime.refresh_result(trigger, &[], false, None);
        }
        let data_dir = runtime.data_dir.clone();
        let progress = RefreshProgress {
            runtime: owner.clone(),
            generation,
        };
        runtime.emit_external_update(None);
        drop(runtime);

        let staged: Vec<_> = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => {
                drop(progress);
                return cancelled_refresh(&owner, trigger);
            }
            staged = futures_util::stream::iter(resources)
                .map(|resource| remote_cache::fetch(&data_dir, resource, force, async {
                    let runtime = owner.upgrade()?;
                    let mut supervisor = runtime.supervisor.lock().await;
                    if supervisor.outbound_mode != OutboundMode::Direct && supervisor.running() {
                        supervisor.mixed_port
                    } else {
                        None
                    }
                }))
                .buffer_unordered(8)
                .collect() => staged,
        };

        // After staging, finish the transaction even if the caller stops awaiting its result.
        let Some(runtime) = owner.upgrade() else {
            return empty_refresh_result(trigger);
        };
        match tokio::spawn(async move {
            let _sync = sync;
            runtime
                .commit_resources(staged, receiver, initial, trigger, progress)
                .await
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                let mut result = cancelled_refresh(&owner, trigger);
                result.reload_error = Some(CacheError::CacheWrite.message().to_string());
                result
            }
        }
    }

    async fn commit_resources(
        &self,
        mut staged: Vec<StagedResource>,
        mut receiver: watch::Receiver<SchedulerSignal>,
        initial: SchedulerSignal,
        trigger: ExternalResourceRefreshTrigger,
        progress: RefreshProgress,
    ) -> ExternalResourceRefreshResult {
        let _op = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut receiver, initial) => {
                drop(progress);
                return self.refresh_result(trigger, &[], false, None);
            }
            lock = self.engine_op_lock.lock() => lock,
        };
        if self.state.read().config_generation != initial.config_generation {
            drop(progress);
            return self.refresh_result(trigger, &[], false, None);
        }
        let mut reload_error = None;
        let mut changed = staged.iter().any(|update| update.content_changed);
        let mut candidate = None;
        let mut replacement = None;
        if staged.iter().any(StagedResource::needs_resolution) {
            let (running, tun_fd) = {
                let mut sup = self.supervisor.lock().await;
                (sup.running(), sup.tun_fd)
            };
            let (resolved, opts, activation, enabled) = {
                let state = self.state.read();
                let mut resources = state.in_memory_resource_meta.clone();
                for update in &staged {
                    resources.insert(update.next.spec.id.clone(), update.next.clone());
                }
                let resolved =
                    ResolvedResources::from_resources(&state.base_conf, &resources, &self.data_dir);
                let mut opts = self.build_compile_opts(&state, tun_fd);
                opts.selected_policies =
                    selections_for_config(&resolved.config, &state.preferred_policies);
                opts.remote_rule_sets = resolved.remote_ruleset_paths.clone();
                let activation = EngineTraceContext {
                    config: resolved.config.clone(),
                    rulesets: Arc::new(resolved.cached_rulesets.clone()),
                    selections: opts.selected_policies.clone(),
                    mode: opts.outbound_mode,
                    revision: state.profile_revision + 1,
                    generation: state.config_generation,
                };
                (resolved, opts, Arc::new(activation), state.mitm_enabled)
            };
            let requires_restart = staged.iter().any(|update| {
                update.content_changed
                    && update.next.spec.kind != remote_cache::ExternalResourceKind::Script
            });
            if running && requires_restart {
                let check = async {
                    let bin =
                        locate_singbox_binary(&self.data_dir).context("sing-box unavailable")?;
                    let mut opts = opts;
                    let mitm = self
                        .prepare_mitm(
                            enabled,
                            &activation,
                            resolved.resolved_scripts.clone(),
                            &opts,
                        )
                        .await?;
                    opts.mitm = mitm.as_ref().map(|active| active.bridge.clone());
                    let plan = compile_to_singbox(&resolved.config, &opts);
                    let bytes = serde_json::to_vec_pretty(&plan.config_json)?;
                    if let Err(error) = self
                        .check_candidate(
                            &bin,
                            &bytes,
                            initial.config_generation,
                            activation.revision,
                        )
                        .await
                    {
                        if let Some(mitm) = mitm {
                            mitm.handle.shutdown().await;
                        }
                        return Err(error);
                    }
                    Ok::<_, anyhow::Error>((
                        bin,
                        plan,
                        bytes,
                        tun_fd,
                        EngineActivation {
                            trace: activation,
                            mitm,
                        },
                    ))
                };
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(&mut receiver, initial) => {
                        drop(progress);
                        return self.refresh_result(trigger, &[], false, None);
                    }
                    result = check => match result {
                        Ok(validated) => replacement = Some(validated),
                        Err(_) => {
                            reload_error = Some(CacheError::CheckFailed.message().to_string());
                            for update in staged.iter_mut().filter(|update| update.content_changed) {
                                update.reject(CacheError::CheckFailed);
                            }
                            changed = false;
                        }
                    }
                }
            }
            if reload_error.is_none() {
                candidate = Some(resolved);
            }
        }
        if cancelled(*receiver.borrow(), initial) {
            drop(progress);
            return self.refresh_result(trigger, &[], false, None);
        }
        if let Err(failed) = staged
            .iter()
            .enumerate()
            .try_for_each(|(index, update)| update.persist(&self.data_dir).map_err(|_| index))
        {
            for update in &mut staged[..failed] {
                if update.rollback(&self.data_dir).is_err() {
                    // The sidecar might still reference this payload.
                    update.keep_file();
                }
            }
            for update in &mut staged {
                update.reject(CacheError::CacheWrite);
                let _ = update.persist(&self.data_dir);
            }
            candidate = None;
            replacement = None;
            changed = false;
            reload_error = Some(CacheError::CacheWrite.message().to_string());
        }
        let mut reloaded_controller = None;
        if let Some((bin, plan, bytes, tun_fd, activation)) = replacement {
            if self.supervisor.lock().await.running() {
                match self
                    .run_checked(&plan, &bytes, tun_fd, Some(activation), |path| {
                        self.engine_command(&bin, path)
                    })
                    .await
                {
                    Ok(()) => reloaded_controller = Some(plan.controller_addr),
                    Err(_) => {
                        reload_error = Some(CacheError::ReloadFailed.message().to_string());
                        for update in staged.iter_mut().filter(|update| update.needs_resolution()) {
                            let _ = update.rollback(&self.data_dir);
                            update.reject(CacheError::ReloadFailed);
                            let _ = update.persist(&self.data_dir);
                        }
                        candidate = None;
                        changed = false;
                    }
                }
            }
        }
        for update in &mut staged {
            update.keep_file();
        }
        if let Some(resolved) = &candidate {
            if reloaded_controller.is_none() {
                if let Some(active) = &self.supervisor.lock().await.mitm {
                    active
                        .executor
                        .update_sources(resolved.resolved_scripts.clone());
                }
            }
        }
        {
            let mut state = self.state.write();
            for update in &staged {
                state
                    .in_memory_resource_meta
                    .insert(update.next.spec.id.clone(), update.next.clone());
            }
            if let Some(resolved) = candidate {
                state.apply_resolved(resolved);
            }
            if changed {
                state.profile_revision += 1;
            }
            state.syncing_resource_ids.clear();
            state.external_resources_revision += 1;
        }
        drop(progress);
        if let Some(controller) = &reloaded_controller {
            self.subscribe_to_engine(controller).await;
        }
        if changed {
            self.emit_profile_revision("external-resources");
        }
        let result = self.refresh_result(
            trigger,
            &staged,
            reloaded_controller.is_some(),
            reload_error,
        );
        self.emit_external_update(Some(result.clone()));
        if changed && result.reload_error.is_none() {
            for update in &staged {
                if update.content_changed {
                    update.next.gc(&self.data_dir);
                }
            }
        }
        self.scheduler.send_modify(|_| {});
        result
    }

    fn refresh_result(
        &self,
        trigger: ExternalResourceRefreshTrigger,
        updates: &[StagedResource],
        reloaded: bool,
        reload_error: Option<String>,
    ) -> ExternalResourceRefreshResult {
        let state = self.state.read();
        let mut result = ExternalResourceRefreshResult {
            trigger,
            profile_revision: state.profile_revision,
            checked_count: updates.len(),
            updated_count: 0,
            not_modified_count: 0,
            fallback_count: 0,
            error_count: 0,
            reloaded,
            reload_error,
            snapshot: state.external_snapshot(),
        };
        for update in updates {
            match update.status() {
                ExternalResourceSyncStatus::Updated => result.updated_count += 1,
                ExternalResourceSyncStatus::NotModified => result.not_modified_count += 1,
                ExternalResourceSyncStatus::StaleFallback => result.fallback_count += 1,
                ExternalResourceSyncStatus::Error => result.error_count += 1,
                _ => {}
            }
        }
        result
    }

    fn emit_profile_revision(&self, reason: &str) {
        let state = self.state.read();
        let _ = self.events.send(RuntimeEvent::ProfileRevisionChanged {
            profile_revision: state.profile_revision,
            active_profile_name: state.active_profile_name.clone(),
            reason: reason.to_string(),
        });
    }

    fn emit_external_update(&self, result: Option<ExternalResourceRefreshResult>) {
        let snapshot = result.as_ref().map_or_else(
            || self.external_resources_status(),
            |result| result.snapshot.clone(),
        );
        let _ = self
            .events
            .send(RuntimeEvent::ExternalResourcesUpdated { snapshot, result });
    }

    pub async fn status(&self) -> RuntimeStatus {
        let kernel = probe_kernel_status(&self.data_dir).await;
        let mut sup = self.supervisor.lock().await;
        if let Some(ref mut child) = sup.child {
            if let Ok(Some(exit_status)) = child.try_wait() {
                sup.child = None;
                sup.active_outbound_tags.clear();
                sup.mixed_port = None;
                sup.tun_fd = None;
                sup.trace = None;
                sup.controller_addr = None;
                sup.config_bytes = None;
                let was_mitm = sup.mitm.take().is_some();
                for t in sup.ws_tasks.drain(..) {
                    t.abort();
                }
                self.state.write().last_error =
                    Some(format!("sing-box 进程已退出 (状态码: {exit_status})"));
                self.telemetry.reset_on_stop();
                if was_mitm {
                    self.state.write().mitm_preview = None;
                    self.emit_mitm_status();
                }
                if self
                    .platform
                    .get_system_proxy()
                    .is_ok_and(|proxy| proxy.enabled)
                {
                    let _ = self.platform.set_system_proxy(false, "", &[]);
                }
            }
        }
        let running = sup.child.is_some();
        let sys_proxy = self.platform.get_system_proxy().unwrap_or_default();
        let is_elevated = self.platform.is_elevated();
        let platform_name = self.platform.platform_name().to_string();

        let guard = self.state.read();
        RuntimeStatus {
            engine_running: running,
            demo_mode: guard.demo_mode,
            outbound_mode: guard.outbound_mode,
            system_proxy: sys_proxy,
            tun_enabled: guard.tun_enabled,
            is_elevated,
            platform: platform_name,
            active_profile_name: guard.active_profile_name.clone(),
            mixed_listen: format!("127.0.0.1:{}", guard.mixed_port),
            controller_addr: guard.controller_addr.clone(),
            kernel,
            last_error: guard.last_error.clone(),
            selected_policies: guard.selected_policies.clone(),
            profile_revision: guard.profile_revision,
            external_resources_revision: guard.external_resources_revision,
            mitm: guard.mitm_status(),
        }
    }

    pub fn list_profiles(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("conf") {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        names.push(name.to_string());
                    }
                }
            }
        }
        names.sort();
        names
    }

    pub fn current_profile_summary(&self) -> ProfileSummary {
        let guard = self.state.read();
        let mut opts = self.build_compile_opts(&guard, None);
        opts.mitm = guard.mitm_preview.clone();
        let plan = compile_to_singbox(&guard.parsed_conf, &opts);
        let pretty_json = serde_json::to_string_pretty(&plan.config_json).unwrap_or_default();

        ProfileSummary {
            name: guard.active_profile_name.clone(),
            raw_content: redact_mitm_ca_values(&guard.raw_conf),
            parsed: guard.parsed_conf.clone(),
            compiled_singbox_json: pretty_json,
            compiler_warnings: plan.warnings,
            profile_revision: guard.profile_revision,
        }
    }

    pub async fn save_and_apply_profile(
        self: &Arc<Self>,
        profile_name: &str,
        raw_content: &str,
    ) -> Result<ProfileSummary> {
        validate_profile_name(profile_name)?;
        let name = if profile_name.ends_with(".conf") {
            profile_name.to_string()
        } else {
            format!("{profile_name}.conf")
        };
        let _op = self.engine_op_lock.lock().await;
        let raw_content = restore_mitm_ca_values(raw_content, &self.state.read().raw_conf)
            .context("无法恢复配置中的 MITM CA 占位符，请重新加载配置后保存")?;
        let base = parse_surge_conf_raw(&raw_content);
        write_atomic(&self.profiles_dir.join(&name), raw_content.as_bytes())?;
        self.apply_base_change(base, Some((name, raw_content)), "profile-saved")
            .await
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_name: &str) -> Result<ProfileSummary> {
        validate_profile_name(profile_name)?;
        let _op = self.engine_op_lock.lock().await;
        let path = self.profiles_dir.join(profile_name);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("读取配置文件 {} 失败", path.display()))?;
        let base = parse_surge_conf_raw(&content);
        self.apply_base_change(
            base,
            Some((profile_name.to_string(), content)),
            "profile-switched",
        )
        .await
    }

    pub async fn apply_sgmodule_to_active(
        self: &Arc<Self>,
        module_text: &str,
        args: BTreeMap<String, String>,
    ) -> Result<ProfileSummary> {
        let _op = self.engine_op_lock.lock().await;
        let mut base = self.state.read().base_conf.clone();
        base.apply_sgmodule_raw(module_text, &args);
        self.apply_base_change(base, None, "sgmodule-applied").await
    }

    async fn apply_base_change(
        &self,
        base: SurgeConfig,
        profile: Option<(String, String)>,
        reason: &str,
    ) -> Result<ProfileSummary> {
        let generation = self.state.read().config_generation + 1;
        self.scheduler
            .send_modify(|signal| signal.config_generation = generation);
        let resources = remote_cache::load_resources(&base, &self.data_dir);
        let resolved = ResolvedResources::from_resources(&base, &resources, &self.data_dir);
        let previous = self.state.read().clone();
        {
            let mut state = self.state.write();
            if let Some((name, content)) = profile {
                state.active_profile_name = name;
                state.raw_conf = content;
            }
            state.mixed_port = parse_listen_port(&base.general.http_listen, 6152);
            state.socks_port = Some(parse_listen_port(&base.general.socks5_listen, 6153));
            state.base_conf = base;
            state.mitm_enabled = state.mitm_override.unwrap_or(state.base_conf.mitm.enable);
            state.apply_resolved(resolved);
            state.in_memory_resource_meta = resources;
            state.last_error = None;
            state.config_generation = generation;
            state.profile_revision += 1;
            state.external_resources_revision += 1;
            state.syncing_resource_ids.clear();
        }
        let running = self.supervisor.lock().await.running();
        if running {
            if let Err(error) = self.load_engine_locked().await {
                let mut state = self.state.write();
                let restored = StateData {
                    config_generation: generation,
                    syncing_resource_ids: BTreeSet::new(),
                    mitm_preview: state.mitm_preview.clone(),
                    mitm_ca: state.mitm_ca.clone(),
                    last_error: state.last_error.clone(),
                    ..previous
                };
                *state = restored;
                self.scheduler.send_modify(|_| {});
                return Err(error);
            }
        } else if self.state.read().mitm_enabled != previous.mitm_enabled {
            self.emit_mitm_status();
        }
        self.emit_profile_revision(reason);
        self.emit_external_update(None);
        // Wake the scheduler again after the new resource inventory is visible.
        self.scheduler.send_modify(|_| {});
        Ok(self.current_profile_summary())
    }

    pub fn test_rule(&self, input: RuleEvalInput) -> RuleTraceResult {
        let guard = self.state.read();
        evaluate_rules_with_rulesets(
            &guard.parsed_conf,
            &input,
            &guard.selected_policies,
            &guard.cached_rulesets,
        )
    }

    pub async fn install_kernel(&self) -> Result<KernelStatus> {
        let status = download_official_singbox(&self.data_dir).await?;
        self.state.write().last_error = None;
        Ok(status)
    }

    pub async fn set_demo_mode(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        self.set_demo_mode_internal(enabled).await;
        drop(op);
        Ok(self.status().await)
    }

    async fn set_demo_mode_internal(&self, enabled: bool) {
        let mut sup = self.supervisor.lock().await;
        if let Some(handle) = sup.demo_task.take() {
            handle.abort();
        }
        self.state.write().demo_mode = enabled;
        if enabled {
            let state = Arc::clone(&self.state);
            let telemetry = Arc::clone(&self.telemetry);
            sup.demo_task = Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(900));
                loop {
                    interval.tick().await;
                    let (cfg, selections, rulesets) = {
                        let state = state.read();
                        if !state.demo_mode {
                            break;
                        }
                        (
                            state.parsed_conf.clone(),
                            state.selected_policies.clone(),
                            Arc::clone(&state.cached_rulesets),
                        )
                    };
                    telemetry.tick_demo_traffic_with_rulesets(&cfg, &selections, &rulesets);
                }
            }));
        } else {
            self.telemetry.reset_on_stop();
        }
    }

    pub async fn start_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        let generation = {
            let _op = self.engine_op_lock.lock().await;
            let bin = self.kernel_binary()?;
            self.set_demo_mode_internal(false).await;
            let needs_geoip = self.state.read().parsed_conf.rules.iter().any(|rule| {
                rule.kind == RuleKind::GeoIp && rule.pattern.eq_ignore_ascii_case("CN")
            }) && !geoip_cn_srs_path(&self.data_dir).is_file();
            if needs_geoip {
                ensure_geoip_cn_srs(&self.data_dir).await;
            }
            self.load_engine_from(&bin).await?;
            self.state.read().config_generation
        };
        let runtime = Arc::downgrade(self);
        tokio::spawn(async move {
            Self::refresh_resources(
                runtime,
                RefreshFilter::All,
                false,
                ExternalResourceRefreshTrigger::Startup,
                Some(generation),
            )
            .await;
        });
        // Give sing-box time to bind the mixed and Clash API listeners.
        tokio::time::sleep(Duration::from_millis(250)).await;
        Ok(self.status().await)
    }

    pub async fn stop_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        self.stop_engine_internal(true).await?;
        drop(op);
        Ok(self.status().await)
    }

    pub async fn restart_engine(self: &Arc<Self>) -> Result<RuntimeStatus> {
        self.start_engine().await
    }

    fn kernel_binary(&self) -> Result<PathBuf> {
        locate_singbox_binary(&self.data_dir).context(
            "未检测到 sing-box 内核。请先点击「一键下载官方 sing-box 内核」或将 sing-box.exe 放入环境变量 PATH。",
        )
    }

    async fn load_engine_locked(&self) -> Result<()> {
        self.load_engine_from(&self.kernel_binary()?).await
    }

    async fn load_engine_from(&self, bin: &Path) -> Result<()> {
        let tun_fd = if self.state.read().tun_enabled {
            match self.platform.prepare_tun(&TunDescriptor::default())? {
                TunPreparation::ManagedByCore => None,
                TunPreparation::ProvidedFd(fd) => Some(fd),
            }
        } else {
            None
        };
        let (mut opts, trace, generation, mut sources, enabled) = {
            let state = self.state.read();
            (
                self.build_compile_opts(&state, tun_fd),
                Arc::new(EngineTraceContext::from_state(&state)),
                state.config_generation,
                state.resolved_scripts.clone(),
                state.mitm_enabled,
            )
        };
        sources.retain(|path, _| path.starts_with("http://") || path.starts_with("https://"));
        sources.extend(remote_cache::local_script_sources(
            &trace.config,
            &self.data_dir,
        ));
        let mitm = self.prepare_mitm(enabled, &trace, sources, &opts).await?;
        opts.mitm = mitm.as_ref().map(|active| active.bridge.clone());
        let plan = compile_to_singbox(&trace.config, &opts);
        let bytes = serde_json::to_vec_pretty(&plan.config_json)?;
        if let Err(error) = self
            .check_candidate(bin, &bytes, generation, trace.revision)
            .await
        {
            if let Some(mitm) = mitm {
                mitm.handle.shutdown().await;
            }
            self.state.write().last_error = Some(CacheError::CheckFailed.message().to_string());
            return Err(error);
        }
        self.run_checked(
            &plan,
            &bytes,
            tun_fd,
            Some(EngineActivation { trace, mitm }),
            |path| self.engine_command(bin, path),
        )
        .await?;
        self.subscribe_to_engine(&plan.controller_addr).await;
        Ok(())
    }

    async fn check_candidate(
        &self,
        bin: &Path,
        bytes: &[u8],
        generation: u64,
        revision: u64,
    ) -> Result<()> {
        let path = self
            .data_dir
            .join(format!("sing-box.candidate.{generation}.{revision}.json"));
        self.write_engine_config(&path, bytes)?;
        let candidate = tempfile::TempPath::try_from_path(path)?;
        let mut check = singbox_command(bin);
        check
            .arg("check")
            .arg("-c")
            .arg(&candidate)
            .arg("-D")
            .arg(&self.data_dir);
        let output = tokio::time::timeout(Duration::from_secs(30), check.output()).await??;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            CacheError::CheckFailed.message()
        );
        Ok(())
    }

    async fn run_checked(
        &self,
        plan: &CompiledSingBoxPlan,
        bytes: &[u8],
        tun_fd: Option<i32>,
        activation: Option<EngineActivation>,
        command: impl Fn(&Path) -> Command,
    ) -> Result<()> {
        let runtime_config = self.data_dir.join("sing-box.generated.json");
        let (mixed_port, outbound_mode, controller_addr) = {
            let state = self.state.read();
            (
                state.mixed_port,
                state.outbound_mode,
                state.controller_addr.clone(),
            )
        };
        let mut sup = self.supervisor.lock().await;
        let previous = if sup.running() {
            sup.config_bytes
                .clone()
                .or_else(|| fs::read(&runtime_config).ok())
                .map(|config| {
                    (
                        config,
                        sup.mixed_port,
                        sup.tun_fd,
                        sup.outbound_mode,
                        sup.active_outbound_tags.clone(),
                        sup.controller_addr.clone(),
                        sup.trace.clone(),
                    )
                })
        } else {
            None
        };
        sup.stop_child().await?;
        self.telemetry.reset_on_stop();
        let wait_for_controller = activation.as_ref().map(|_| plan.controller_addr.as_str());
        let suppress_kernel_output = activation
            .as_ref()
            .is_some_and(|activation| activation.mitm.is_some());
        let start = async {
            self.write_engine_config(&runtime_config, bytes)?;
            start_engine_process_ready(
                command(&runtime_config),
                wait_for_controller,
                suppress_kernel_output,
            )
            .await
        }
        .await;
        match start {
            Ok(child) => {
                sup.child = Some(child);
                sup.tun_fd = tun_fd;
                sup.mixed_port = Some(mixed_port);
                sup.outbound_mode = outbound_mode;
                sup.active_outbound_tags
                    .clone_from(&plan.active_outbound_tags);
                sup.config_bytes = Some(bytes.to_vec());
                sup.controller_addr = Some(plan.controller_addr.clone());
                let activation = activation.unwrap_or_else(|| EngineActivation {
                    trace: Arc::new(EngineTraceContext::from_state(&self.state.read())),
                    mitm: None,
                });
                sup.trace = Some(activation.trace);
                let old = std::mem::replace(&mut sup.mitm, activation.mitm);
                let preview = sup.mitm.as_ref().map(ActiveMitm::preview);
                let should_emit = old.is_some() || preview.is_some();
                {
                    let mut state = self.state.write();
                    state.last_error = None;
                    state.mitm_preview = preview;
                }
                drop(sup);
                if let Some(old) = old {
                    old.handle.shutdown().await;
                }
                if should_emit {
                    self.emit_mitm_status();
                }
                Ok(())
            }
            Err(error) => {
                if let Some(mitm) = activation.and_then(|activation| activation.mitm) {
                    mitm.handle.shutdown().await;
                }
                let mut restored = false;
                if let Some((
                    config,
                    mixed_port,
                    tun_fd,
                    outbound_mode,
                    tags,
                    previous_controller,
                    trace,
                )) = previous
                {
                    let baseline = sup
                        .mitm
                        .as_ref()
                        .map(|mitm| mitm.handle.traffic_counters().total());
                    let controller = previous_controller.unwrap_or(controller_addr);
                    let restore = async {
                        if let Err(error) = self.write_engine_config(&runtime_config, &config) {
                            // An unsuccessful replace can leave the previous file intact.
                            if fs::read(&runtime_config).ok().as_deref() != Some(config.as_slice())
                            {
                                return Err(error);
                            }
                        }
                        start_engine_process_ready(
                            command(&runtime_config),
                            trace.as_ref().map(|_| controller.as_str()),
                            baseline.is_some(),
                        )
                        .await
                    }
                    .await;
                    if let Ok(child) = restore {
                        sup.child = Some(child);
                        sup.tun_fd = tun_fd;
                        sup.mixed_port = mixed_port;
                        sup.outbound_mode = outbound_mode;
                        sup.active_outbound_tags = tags;
                        sup.controller_addr = Some(controller.clone());
                        sup.trace = trace;
                        sup.config_bytes = Some(config);
                        if let (Some(mitm), Some(baseline)) = (sup.mitm.as_mut(), baseline) {
                            mitm.traffic_baseline = baseline;
                        }
                        sup.ws_tasks = self.spawn_clash_ws_subscribers(&controller, &sup);
                        restored = true;
                    }
                }
                if !restored {
                    let mitm = sup.mitm.take();
                    self.state.write().mitm_preview = None;
                    if let Some(mitm) = mitm {
                        mitm.handle.shutdown().await;
                        self.emit_mitm_status();
                    }
                    let _ = self.platform.set_system_proxy(false, "", &[]);
                    self.telemetry.reset_on_stop();
                }
                self.state.write().last_error =
                    Some(CacheError::ReloadFailed.message().to_string());
                Err(error)
            }
        }
    }

    fn engine_command(&self, bin: &Path, runtime_config: &Path) -> Command {
        let mut command = singbox_command(bin);
        command
            .arg("run")
            .arg("-c")
            .arg(runtime_config)
            .arg("-D")
            .arg(&self.data_dir);
        command
    }

    async fn subscribe_to_engine(&self, controller_addr: &str) {
        let mut sup = self.supervisor.lock().await;
        if sup.child.is_some() {
            sup.ws_tasks = self.spawn_clash_ws_subscribers(controller_addr, &sup);
        }
    }

    async fn stop_engine_internal(&self, disable_sys_proxy: bool) -> Result<()> {
        let mut sup = self.supervisor.lock().await;
        sup.stop_child().await?;
        let mitm = sup.mitm.take();
        if mitm.is_some() {
            self.state.write().mitm_preview = None;
        }
        drop(sup);
        if let Some(mitm) = mitm {
            mitm.handle.shutdown().await;
            self.emit_mitm_status();
        }

        if disable_sys_proxy {
            if let Ok(curr) = self.platform.get_system_proxy() {
                if curr.enabled {
                    let _ = self.platform.set_system_proxy(false, "", &[]);
                }
            }
        }
        self.telemetry.reset_on_stop();
        Ok(())
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<RuntimeStatus> {
        let (server, bypass) = {
            let guard = self.state.read();
            (
                format!("127.0.0.1:{}", guard.mixed_port),
                guard.parsed_conf.general.skip_proxy.clone(),
            )
        };
        self.platform.set_system_proxy(enabled, &server, &bypass)?;
        Ok(self.status().await)
    }

    pub async fn set_tun_enabled(self: &Arc<Self>, enabled: bool) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let running = self.supervisor.lock().await.running();
        if enabled && !running {
            let _ = self.platform.prepare_tun(&TunDescriptor::default())?;
        }
        self.state.write().tun_enabled = enabled;
        if running {
            self.load_engine_locked().await?;
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn set_outbound_mode(self: &Arc<Self>, mode: OutboundMode) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        self.state.write().outbound_mode = mode;
        let running = self.supervisor.lock().await.running();
        if running {
            self.load_engine_locked().await?;
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn select_policy(
        self: &Arc<Self>,
        group_name: &str,
        policy_name: &str,
    ) -> Result<RuntimeStatus> {
        let op = self.engine_op_lock.lock().await;
        let (previous, current, controller) = {
            let mut state = self.state.write();
            let previous = state.selected_policies.get(group_name).cloned();
            let mut preferences = state.preferred_policies.clone();
            preferences.insert(group_name.to_string(), policy_name.to_string());
            store_selected_policies(&self.data_dir, &preferences)?;
            state.preferred_policies = preferences;
            state.selected_policies =
                selections_for_config(&state.parsed_conf, &state.preferred_policies);
            (
                previous,
                state.selected_policies.get(group_name).cloned(),
                state.controller_addr.clone(),
            )
        };

        let running = self.supervisor.lock().await.running();
        if previous != current && running {
            if previous.as_deref().is_some_and(is_reject_policy)
                || current.as_deref().is_some_and(is_reject_policy)
            {
                // REJECT is a route action in sing-box rather than a selector outbound.
                self.load_engine_locked().await?;
            } else if let Some(current) = current {
                let url = format!(
                    "http://{controller}/proxies/{}",
                    urlencoding_segment(group_name)
                );
                let client = local_clash_client(5_000)?;
                let target = if current.eq_ignore_ascii_case("DIRECT") {
                    "DIRECT"
                } else {
                    current.as_str()
                };
                let _ = client
                    .put(&url)
                    .json(&serde_json::json!({ "name": target }))
                    .send()
                    .await;
            }
        }
        drop(op);
        Ok(self.status().await)
    }

    pub async fn test_group_delays(
        &self,
        group_name: &str,
    ) -> Result<BTreeMap<String, Option<u64>>> {
        let active_tags = {
            let supervisor = self.supervisor.lock().await;
            if supervisor.child.is_none() {
                anyhow::bail!("请先启动内核后再测试节点延迟");
            }
            supervisor.active_outbound_tags.clone()
        };
        let (targets, timeout_ms, controller) = {
            let guard = self.state.read();
            (
                group_delay_targets(&guard.parsed_conf, group_name, &active_tags),
                guard.parsed_conf.general.test_timeout_secs * 1000,
                guard.controller_addr.clone(),
            )
        };

        let client = local_clash_client(timeout_ms + 1_500)?;
        let telemetry = Arc::clone(&self.telemetry);

        let pairs: Vec<(String, Option<u64>)> = futures_util::stream::iter(targets)
            .map(|(member, tag, test_url)| {
                let client = client.clone();
                let controller = controller.clone();
                let telemetry = Arc::clone(&telemetry);
                async move {
                    let delay_url = format!(
                        "http://{controller}/proxies/{}/delay",
                        urlencoding_segment(&tag)
                    );
                    let resp = client
                        .get(&delay_url)
                        .query(&[
                            ("url", test_url.as_str()),
                            ("timeout", &timeout_ms.to_string()),
                        ])
                        .send()
                        .await;

                    let delay = match resp {
                        Ok(r) if r.status().is_success() => r
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|v| v.get("delay").and_then(|d| d.as_u64())),
                        _ => None,
                    };

                    telemetry.record_node_delay(member.clone(), delay);
                    (member, delay)
                }
            })
            .buffer_unordered(16)
            .collect()
            .await;

        let mut results = BTreeMap::new();
        for (member, delay) in pairs {
            results.insert(member, delay);
        }

        Ok(results)
    }

    pub async fn close_connection(&self, conn_id: &str) -> Result<()> {
        let controller = self.state.read().controller_addr.clone();
        let url = format!("http://{controller}/connections/{conn_id}");
        let client = local_clash_client(3_000)?;
        let _ = client.delete(&url).send().await;
        Ok(())
    }

    fn build_compile_opts(&self, guard: &StateData, tun_fd: Option<i32>) -> CompileOptions {
        let srs = geoip_cn_srs_path(&self.data_dir);
        CompileOptions {
            outbound_mode: guard.outbound_mode,
            tun_enabled: guard.tun_enabled,
            tun_file_descriptor: tun_fd,
            mixed_port: guard.mixed_port,
            socks_port: guard.socks_port,
            controller_addr: guard.controller_addr.clone(),
            controller_secret: String::new(),
            selected_policies: guard.selected_policies.clone(),
            local_geoip_cn_srs: srs.is_file().then_some(srs),
            remote_rule_sets: guard.remote_ruleset_paths.clone(),
            mitm: None,
        }
    }

    fn spawn_clash_ws_subscribers(
        &self,
        controller_addr: &str,
        supervisor: &ProcessSupervisor,
    ) -> Vec<JoinHandle<()>> {
        let traffic_url = format!("ws://{controller_addr}/traffic");
        let mut conn_url = format!("ws://{controller_addr}/connections");
        let mut tasks = Vec::new();
        let mitm_traffic = supervisor
            .mitm
            .as_ref()
            .map(|mitm| (mitm.handle.traffic_counters(), mitm.traffic_baseline));
        let connection_retry = if mitm_traffic.is_some() {
            Duration::from_millis(75)
        } else {
            Duration::from_millis(600)
        };
        if mitm_traffic.is_some() {
            conn_url.push_str("?interval=100");
        } else {
            let telemetry_for_traffic = Arc::clone(&self.telemetry);
            tasks.push(tokio::spawn(async move {
                loop {
                    if let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&traffic_url).await {
                        while let Some(Ok(msg)) = ws.next().await {
                            if let Ok(txt) = msg.into_text() {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                                    let up = val.get("up").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let down =
                                        val.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
                                    telemetry_for_traffic.record_traffic_rate(up, down);
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }));
        }

        let telemetry_for_conns = Arc::clone(&self.telemetry);
        let state_for_conns = Arc::clone(&self.state);
        let trace = supervisor
            .trace
            .clone()
            .unwrap_or_else(|| Arc::new(EngineTraceContext::from_state(&self.state.read())));
        tasks.push(tokio::spawn(async move {
            loop {
                if let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&conn_url).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(frame) = serde_json::from_str::<ClashConnectionsFrame>(&txt) {
                                let selections = trace.selections(&state_for_conns.read());
                                let wire = mitm_traffic.as_ref().map(
                                    |(counters, (base_up, base_down))| {
                                        let (up, down) = counters.total();
                                        (
                                            up.saturating_sub(*base_up),
                                            down.saturating_sub(*base_down),
                                        )
                                    },
                                );
                                telemetry_for_conns.ingest_clash_frame_with_mitm(
                                    frame,
                                    &trace.config,
                                    &selections,
                                    &trace.rulesets,
                                    wire,
                                );
                            }
                        }
                    }
                }
                tokio::time::sleep(connection_retry).await;
            }
        }));

        tasks
    }
}

impl Drop for SurgeRuntime {
    fn drop(&mut self) {
        self.shutdown_background_updater();
        let sup = self.supervisor.get_mut();
        for handle in sup.ws_tasks.drain(..).chain(sup.demo_task.take()) {
            handle.abort();
        }
    }
}

struct RefreshProgress {
    runtime: Weak<SurgeRuntime>,
    generation: u64,
}

fn empty_refresh_result(trigger: ExternalResourceRefreshTrigger) -> ExternalResourceRefreshResult {
    ExternalResourceRefreshResult {
        trigger,
        profile_revision: 0,
        checked_count: 0,
        updated_count: 0,
        not_modified_count: 0,
        fallback_count: 0,
        error_count: 0,
        reloaded: false,
        reload_error: None,
        snapshot: ExternalResourcesSnapshot::default(),
    }
}

fn cancelled_refresh(
    runtime: &Weak<SurgeRuntime>,
    trigger: ExternalResourceRefreshTrigger,
) -> ExternalResourceRefreshResult {
    runtime.upgrade().map_or_else(
        || empty_refresh_result(trigger),
        |runtime| runtime.refresh_result(trigger, &[], false, None),
    )
}

impl Drop for RefreshProgress {
    fn drop(&mut self) {
        let Some(runtime) = self.runtime.upgrade() else {
            return;
        };
        {
            let mut state = runtime.state.write();
            if state.config_generation != self.generation || state.syncing_resource_ids.is_empty() {
                return;
            }
            state.syncing_resource_ids.clear();
            state.external_resources_revision += 1;
        }
        runtime.emit_external_update(None);
    }
}

fn cancelled(current: SchedulerSignal, initial: SchedulerSignal) -> bool {
    current.shutdown
        || current.config_generation != initial.config_generation
        || current.updater_epoch != initial.updater_epoch
}

async fn wait_for_cancel(
    receiver: &mut watch::Receiver<SchedulerSignal>,
    initial: SchedulerSignal,
) {
    loop {
        if cancelled(*receiver.borrow_and_update(), initial) || receiver.changed().await.is_err() {
            return;
        }
    }
}

fn validate_profile_name(name: &str) -> Result<()> {
    anyhow::ensure!(
        !name.trim().is_empty()
            && name != "."
            && !name.contains("..")
            && !name.contains(['/', '\\', ':', '\0']),
        "配置文件名称无效"
    );
    Ok(())
}

fn singbox_command(bin: &Path) -> Command {
    let mut command = Command::new(bin);
    command.kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    command
}

async fn start_engine_process(mut command: Command) -> Result<Child> {
    let mut child = command.spawn().context("启动 sing-box 守护进程失败")?;
    let exit = tokio::select! {
        status = child.wait() => Some(status?),
        _ = tokio::time::sleep(Duration::from_millis(200)) => child.try_wait()?,
    };
    anyhow::ensure!(exit.is_none(), "sing-box 进程在启动后立即退出");
    Ok(child)
}

async fn start_engine_process_ready(
    mut command: Command,
    controller: Option<&str>,
    suppress_kernel_output: bool,
) -> Result<Child> {
    if suppress_kernel_output {
        // sing-box includes the authenticated inbound username in its connection logs.
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
    }
    let mut child = start_engine_process(command).await?;
    if let Some(controller) = controller {
        let client = local_clash_client(150)?;
        let version = format!("http://{controller}/version");
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                anyhow::ensure!(
                    child.try_wait()?.is_none(),
                    "sing-box exited before its controller became ready"
                );
                if client
                    .get(&version)
                    .send()
                    .await
                    .is_ok_and(|response| response.status().is_success())
                {
                    anyhow::ensure!(
                        child.try_wait()?.is_none(),
                        "sing-box exited during startup"
                    );
                    return Ok::<(), anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .context("sing-box controller failed to start")??;
    }
    Ok(child)
}
const SELECTED_POLICIES_FILE: &str = "selected-policies.json";

fn load_selected_policies(data_dir: &Path) -> BTreeMap<String, String> {
    fs::read(data_dir.join(SELECTED_POLICIES_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_selected_policies(data_dir: &Path, selections: &BTreeMap<String, String>) -> Result<()> {
    write_atomic(
        &data_dir.join(SELECTED_POLICIES_FILE),
        &serde_json::to_vec_pretty(selections)?,
    )
    .context("Could not save policy selections")
}

fn selections_for_config(
    config: &SurgeConfig,
    saved: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    config
        .proxy_groups
        .iter()
        .filter_map(|group| {
            let choice = saved
                .get(&group.name)
                .filter(|choice| group.proxies.contains(choice))
                .or_else(|| group.proxies.first())?;
            Some((group.name.clone(), choice.clone()))
        })
        .collect()
}

fn group_delay_targets(
    config: &SurgeConfig,
    group_name: &str,
    active_outbound_tags: &[String],
) -> Vec<(String, String, String)> {
    let Some(group) = config
        .proxy_groups
        .iter()
        .find(|group| group.name == group_name)
    else {
        return Vec::new();
    };
    let proxy_url = group
        .test_url
        .as_ref()
        .unwrap_or(&config.general.proxy_test_url);
    group
        .proxies
        .iter()
        .filter_map(|member| {
            let (tag, url) = if member.eq_ignore_ascii_case("DIRECT") {
                ("DIRECT", &config.general.internet_test_url)
            } else {
                (member.as_str(), proxy_url)
            };
            active_outbound_tags
                .iter()
                .any(|active| active == tag)
                .then(|| (member.clone(), tag.to_string(), url.clone()))
        })
        .collect()
}

fn local_clash_client(timeout_ms: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build()?)
}

fn urlencoding_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_cache::tests::{listener, reply, request};
    use crate::ruleset;
    use crate::ExternalResourceKind;
    use surge_conf::parse_surge_conf;
    use tokio::io::AsyncReadExt;

    async fn refresh(runtime: &Arc<SurgeRuntime>, force: bool) -> ExternalResourceRefreshResult {
        runtime
            .refresh_external_resources(
                RefreshFilter::All,
                force,
                ExternalResourceRefreshTrigger::ManualAll,
            )
            .await
    }

    fn fake_running_command() -> Command {
        #[cfg(windows)]
        let (program, args) = (
            "powershell.exe",
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ],
        );
        #[cfg(not(windows))]
        let (program, args) = ("sleep", vec!["30"]);
        let mut command = singbox_command(Path::new(program));
        command.args(args);
        command
    }

    fn fake_running_child() -> Child {
        fake_running_command().spawn().unwrap()
    }

    fn immediately_exiting_command() -> Command {
        #[cfg(windows)]
        {
            let mut command = singbox_command(Path::new("cmd.exe"));
            command.args(["/D", "/C", "exit", "1"]);
            command
        }
        #[cfg(not(windows))]
        singbox_command(Path::new("false"))
    }

    #[derive(Default)]
    struct TestProxy(std::sync::atomic::AtomicBool);

    impl PlatformNetworkHooks for TestProxy {
        fn platform_name(&self) -> &'static str {
            "test"
        }

        fn is_elevated(&self) -> bool {
            false
        }

        fn get_system_proxy(&self) -> Result<SystemProxyState> {
            Ok(SystemProxyState {
                enabled: self.0.load(std::sync::atomic::Ordering::Relaxed),
                ..Default::default()
            })
        }

        fn set_system_proxy(&self, enabled: bool, _server: &str, _bypass: &[String]) -> Result<()> {
            self.0.store(enabled, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }

        fn prepare_tun(&self, _descriptor: &TunDescriptor) -> Result<TunPreparation> {
            Ok(TunPreparation::ManagedByCore)
        }
    }

    fn runtime_with_test_proxy(data_dir: &Path) -> Arc<SurgeRuntime> {
        let mut runtime = SurgeRuntime::new(data_dir.into(), "[Rule]\nFINAL,DIRECT").unwrap();
        let proxy = TestProxy::default();
        proxy.set_system_proxy(true, "", &[]).unwrap();
        Arc::get_mut(&mut runtime).unwrap().platform = Arc::new(proxy);
        runtime
    }

    #[tokio::test]
    async fn failed_restart_restores_previous_config_and_keeps_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let runtime = runtime_with_test_proxy(data.path());
        let config_path = data.path().join("sing-box.generated.json");
        let previous = br#"{"previous":true}"#;
        fs::write(&config_path, previous).unwrap();
        {
            let mut supervisor = runtime.supervisor.lock().await;
            supervisor.child = Some(fake_running_child());
            supervisor.mixed_port = Some(16552);
            supervisor.tun_fd = Some(5);
            supervisor.active_outbound_tags = vec!["Previous".into()];
        }
        let plan = compile_to_singbox(
            &runtime.state.read().parsed_conf,
            &CompileOptions::default(),
        );
        let result = runtime
            .run_checked(&plan, b"{}", None, None, |path| {
                if fs::read(path).unwrap() == previous {
                    fake_running_command()
                } else {
                    singbox_command(&path.with_extension("missing-executable"))
                }
            })
            .await;
        assert!(result.is_err());
        assert_eq!(fs::read(config_path).unwrap(), previous);
        let mut supervisor = runtime.supervisor.lock().await;
        assert!(supervisor.running());
        assert_eq!(supervisor.mixed_port, Some(16552));
        assert_eq!(supervisor.tun_fd, Some(5));
        assert_eq!(supervisor.active_outbound_tags, ["Previous"]);
        assert!(runtime.platform.get_system_proxy().unwrap().enabled);
        drop(supervisor);
        runtime.stop_engine_internal(false).await.unwrap();
    }

    #[tokio::test]
    async fn failed_start_and_failed_rollback_disable_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let runtime = runtime_with_test_proxy(data.path());
        let config_path = data.path().join("sing-box.generated.json");
        let plan = compile_to_singbox(
            &runtime.state.read().parsed_conf,
            &CompileOptions::default(),
        );
        assert!(runtime
            .run_checked(&plan, b"{}", None, None, |_| {
                singbox_command(&data.path().join("missing-executable"))
            })
            .await
            .is_err());
        assert!(!runtime.platform.get_system_proxy().unwrap().enabled);

        fs::write(&config_path, br#"{"previous":true}"#).unwrap();
        runtime.supervisor.lock().await.child = Some(fake_running_child());
        runtime.platform.set_system_proxy(true, "", &[]).unwrap();
        runtime.telemetry.record_traffic_rate(100, 100);
        assert!(runtime
            .run_checked(&plan, b"{}", None, None, |path| {
                singbox_command(&path.with_extension("missing-executable"))
            })
            .await
            .is_err());
        assert!(!runtime.platform.get_system_proxy().unwrap().enabled);
        assert!(!runtime.supervisor.lock().await.running());
        assert_eq!(runtime.telemetry_snapshot().upload_bps, 0);
    }

    #[tokio::test]
    async fn status_clears_dead_child_and_disables_system_proxy() {
        let data = tempfile::tempdir().unwrap();
        let runtime = runtime_with_test_proxy(data.path());
        let mut child = immediately_exiting_command().spawn().unwrap();
        child.wait().await.unwrap();
        {
            let mut supervisor = runtime.supervisor.lock().await;
            supervisor.child = Some(child);
            supervisor.mixed_port = Some(6152);
            supervisor.tun_fd = Some(5);
            supervisor.active_outbound_tags = vec!["Previous".into()];
        }
        runtime.telemetry.record_traffic_rate(100, 100);
        let status = runtime.status().await;
        assert!(!status.engine_running);
        assert!(!status.system_proxy.enabled);
        assert!(status.last_error.is_some());
        assert_eq!(runtime.telemetry_snapshot().upload_bps, 0);
        let supervisor = runtime.supervisor.lock().await;
        assert!(supervisor.child.is_none());
        assert!(supervisor.mixed_port.is_none());
        assert!(supervisor.tun_fd.is_none());
        assert!(supervisor.active_outbound_tags.is_empty());
    }

    #[tokio::test]
    async fn profile_save_and_switch_reject_paths() {
        let data = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().into(), "[Rule]\nFINAL,DIRECT").unwrap();
        let outside = data.path().join("outside.conf");
        fs::write(&outside, "[Rule]\nFINAL,REJECT").unwrap();
        for name in [
            "../outside.conf",
            "..\\outside.conf",
            "nested/default.conf",
            "nested\\default.conf",
            "default.conf:stream",
        ] {
            assert!(
                runtime
                    .save_and_apply_profile(name, "[Rule]\nFINAL,DIRECT")
                    .await
                    .is_err(),
                "{name}"
            );
            assert!(runtime.switch_profile(name).await.is_err(), "{name}");
        }
        assert_eq!(fs::read_to_string(outside).unwrap(), "[Rule]\nFINAL,REJECT");
    }

    fn sidecar(data_dir: &Path, url: &str) -> serde_json::Value {
        let path = ruleset::remote_ruleset_dir(data_dir)
            .join(format!("{}.meta.json", ruleset::ruleset_tag_for_url(url)));
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn serializes_external_event_fields_for_ipc() {
        let revision = serde_json::to_value(RuntimeEvent::ProfileRevisionChanged {
            profile_revision: 3,
            active_profile_name: "default.conf".to_string(),
            reason: "external-resources".to_string(),
        })
        .unwrap();
        assert_eq!(
            revision,
            serde_json::json!({
                "type": "profileRevisionChanged", "profileRevision": 3,
                "activeProfileName": "default.conf", "reason": "external-resources"
            })
        );
        let update = serde_json::to_value(RuntimeEvent::ExternalResourcesUpdated {
            snapshot: ExternalResourcesSnapshot::default(),
            result: Some(empty_refresh_result(
                ExternalResourceRefreshTrigger::ManualSingle,
            )),
        })
        .unwrap();
        assert_eq!(update["type"], "externalResourcesUpdated");
        assert_eq!(update["result"]["trigger"], "manual-single");
        assert_eq!(update["result"]["checkedCount"], 0);
        let progress = serde_json::to_value(RuntimeEvent::ExternalResourcesUpdated {
            snapshot: ExternalResourcesSnapshot::default(),
            result: None,
        })
        .unwrap();
        assert_eq!(progress.get("result"), Some(&serde_json::Value::Null));
    }

    #[tokio::test]
    async fn masks_imported_ca_in_profile_ipc_and_preserves_it_when_saving_edits() {
        let data = tempfile::tempdir().unwrap();
        let profile = "\u{feff}[mItM] ; imported\r\n  CA-P12 = first-p12\r\n\
                       ca-p12 = second-p12\r\nca-passphrase = \"private # pass\" # keep comment\r\n\
                       hostname=before.example\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let runtime = SurgeRuntime::new(data.path().into(), profile).unwrap();
        let summary = runtime.current_profile_summary();
        let ipc = serde_json::to_value(&summary).unwrap();
        assert!(ipc["parsed"]["mitm"]["hasCaP12"].as_bool().unwrap());
        assert!(ipc["parsed"]["mitm"]["hasCaPassphrase"].as_bool().unwrap());
        for secret in ["first-p12", "second-p12", "private # pass"] {
            assert!(!ipc.to_string().contains(secret));
        }
        assert!(summary.raw_content.contains("  CA-P12 = <redacted:1>\r\n"));
        assert!(summary.raw_content.contains("ca-p12 = <redacted:2>\r\n"));
        assert!(summary
            .raw_content
            .contains("ca-passphrase = <redacted:1> # keep comment\r\n"));
        let edited = summary
            .raw_content
            .replace("before.example", "after.example");
        let updated = runtime
            .save_and_apply_profile("copy.conf", &edited)
            .await
            .unwrap();
        let path = data.path().join("profiles/copy.conf");
        let saved = profile.replace("before.example", "after.example");
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
        assert_eq!(updated.raw_content, edited);
        assert_eq!(updated.parsed.mitm.ca_p12.as_deref(), Some("second-p12"));
        assert!(runtime
            .save_and_apply_profile("copy.conf", &edited.replace("<redacted:2>", "<redacted:3>"))
            .await
            .is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }

    #[tokio::test]
    async fn uses_etag_and_last_modified_and_ignores_comment_only_changes() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let url = format!("{origin}/rules.list?target=surge&ver=4&udp=1");
        let profile = format!("[Rule]\nRULE-SET,{url},REJECT\nFINAL,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let mut events = runtime.subscribe_events();
        let server = tokio::spawn(async move {
            let (stream, initial) = request(&listener).await;
            assert!(!initial.contains("if-none-match:"));
            reply(
                stream,
                "200 OK",
                "ETag: W/\"v1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                "# first timestamp\nDOMAIN,remote.example",
            )
            .await;
            let (stream, conditional) = request(&listener).await;
            assert!(conditional.contains("if-none-match: w/\"v1\""));
            assert!(conditional.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"));
            reply(stream, "304 Not Modified", "ETag: \"v1\"\r\n", "").await;
            let (stream, after_304) = request(&listener).await;
            assert!(after_304.contains("if-none-match: \"v1\""));
            assert!(after_304.contains("if-modified-since: wed, 21 oct 2015 07:28:00 gmt"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v2\"\r\n",
                "# changed timestamp\nDOMAIN,remote.example\n",
            )
            .await;
            let (stream, missing) = request(&listener).await;
            assert!(!missing.contains("if-none-match:"));
            assert!(!missing.contains("if-modified-since:"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v3\"\r\n",
                "DOMAIN,remote.example",
            )
            .await;
            let (stream, corrupt) = request(&listener).await;
            assert!(!corrupt.contains("if-none-match:"));
            assert!(!corrupt.contains("if-modified-since:"));
            reply(
                stream,
                "200 OK",
                "ETag: \"v4\"\r\n",
                "DOMAIN,remote.example",
            )
            .await;
            let (stream, forced) = request(&listener).await;
            assert!(!forced.contains("if-none-match:"));
            reply(stream, "200 OK", "", "DOMAIN,remote.example").await;
        });
        let first = refresh(&runtime, false).await;
        assert_eq!(
            (first.updated_count, first.profile_revision, first.reloaded),
            (1, 2, false)
        );
        let first_item = &first.snapshot.items[0];
        let first_updated = first_item.last_updated_at;
        assert_eq!(first_item.entry_count, Some(1));
        assert_eq!(first_item.entry_breakdown.as_ref().unwrap().domains, 1);
        assert!(first_item.has_etag);
        assert!(first_item.etag_hint.as_ref().unwrap().len() <= 16);
        let first_meta = sidecar(data.path(), &url);
        let active = first_meta["active_canonical_sha256"].as_str().unwrap();
        assert_eq!(active.len(), 64);
        let path = runtime.state.read().remote_ruleset_paths[&url].clone();
        let initial_file = fs::read(&path).unwrap();
        let initial_modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains(&active[..12]));
        let mut revision_seen = false;
        let mut completion_seen = false;
        while let Ok(event) = events.try_recv() {
            match event {
                RuntimeEvent::ProfileRevisionChanged {
                    profile_revision: 2,
                    ..
                } => revision_seen = true,
                RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } => completion_seen |= result.checked_count == 1,
                _ => {}
            }
        }
        assert!(revision_seen && completion_seen);
        let child = fake_running_child();
        let pid = child.id();
        runtime.supervisor.lock().await.child = Some(child);
        let unchanged = refresh(&runtime, false).await;
        assert_eq!(
            (
                unchanged.not_modified_count,
                unchanged.profile_revision,
                unchanged.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(fs::read(&path).unwrap(), initial_file);
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            initial_modified
        );
        let comment_changed = refresh(&runtime, false).await;
        assert_eq!(
            (
                comment_changed.updated_count,
                comment_changed.profile_revision,
                comment_changed.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(
            comment_changed.snapshot.items[0].last_updated_at,
            first_updated
        );
        assert_eq!(
            runtime.supervisor.lock().await.child.as_ref().unwrap().id(),
            pid
        );
        let meta = sidecar(data.path(), &url);
        assert_eq!(meta["active_canonical_sha256"], active);
        assert_eq!(meta["etag"], "\"v2\"");
        assert_eq!(fs::read(&path).unwrap(), initial_file);
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            initial_modified
        );

        fs::remove_file(&path).unwrap();
        let restored = refresh(&runtime, false).await;
        assert!(restored.snapshot.items[0].has_valid_cache);
        assert_eq!(restored.profile_revision, 2);
        assert!(path.is_file());
        fs::write(&path, "corrupt").unwrap();
        let repaired = refresh(&runtime, false).await;
        assert_eq!(
            (
                repaired.updated_count,
                repaired.profile_revision,
                repaired.reloaded
            ),
            (1, 2, false)
        );
        let forced = refresh(&runtime, true).await;
        assert_eq!(forced.updated_count, 1);
        assert_eq!(
            runtime.supervisor.lock().await.child.as_ref().unwrap().id(),
            pid
        );
        assert_eq!(
            runtime
                .test_rule(RuleEvalInput {
                    url_or_host: "remote.example".into(),
                    ..Default::default()
                })
                .final_leaf_policy,
            "REJECT"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn preserves_cached_policy_path_when_foreign_payloads_arrive_and_redacts_metadata() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let authority = origin.trim_start_matches("http://");
        let url = format!("http://private-user:user-pass@{authority}/sub/shortkey/p.list?token=query-secret#fragment-secret");
        let profile = format!("[Proxy Group]\nSubscription = select, policy-path={url}, update-interval=1200\nShared = select, policy-path={url}\n[Rule]\nFINAL,Subscription");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = request(&listener).await;
            reply(
                stream,
                "200 OK",
                "ETag: \"query-secret\"\r\n",
                "Edge = trojan, edge.example, 443, password=node-password-999",
            )
            .await;
            let (stream, headers) = request(&listener).await;
            assert!(!headers.contains("if-none-match:"));
            reply(
                stream,
                "200 OK",
                "",
                "<html>\nFake = socks5, fake.example, 1080\n</html>",
            )
            .await;
            for (status, body) in [
                ("200 OK", "proxies:\nFake = socks5, fake.example, 1080"),
                (
                    "500 Internal Server Error",
                    "private-user query-secret node-password-999",
                ),
                ("200 OK", "# empty list"),
            ] {
                let (stream, _) = request(&listener).await;
                reply(stream, status, "", body).await;
            }
        });
        let first = runtime
            .refresh_external_resources(
                RefreshFilter::Kinds(vec![ExternalResourceKind::PolicyPath]),
                false,
                ExternalResourceRefreshTrigger::ManualKind,
            )
            .await;
        let item = &first.snapshot.items[0];
        assert_eq!(item.kind, ExternalResourceKind::PolicyPath);
        assert_eq!(item.associated_groups, ["Subscription", "Shared"]);
        assert_eq!(item.reference_count, 2);
        assert_eq!(item.update_interval_secs, 1200);
        assert_eq!(item.entry_count, Some(1));
        assert!(item.display_label.contains("•••"));
        assert_eq!(runtime.current_profile_summary().parsed.proxies.len(), 1);
        let cache_dir = data.path().join("subscriptions").join("policy-path");
        let meta_path = cache_dir.join(format!("{}.meta.json", item.id));
        let initial_meta: serde_json::Value =
            serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
        for (failures, backoff, http_status) in
            [(1, 60, 200), (2, 300, 200), (3, 900, 500), (4, 1200, 200)]
        {
            let invalid = runtime
                .refresh_external_resources(
                    RefreshFilter::ResourceId(item.id.clone()),
                    false,
                    ExternalResourceRefreshTrigger::ManualSingle,
                )
                .await;
            assert_eq!(
                (
                    invalid.fallback_count,
                    invalid.profile_revision,
                    invalid.error_count
                ),
                (1, 2, 0)
            );
            assert_eq!(
                invalid.snapshot.items[0].status,
                ExternalResourceSyncStatus::StaleFallback
            );
            let item = &invalid.snapshot.items[0];
            assert_eq!(item.http_status, Some(http_status));
            assert_eq!(
                (item.next_check_at.unwrap() - item.last_checked_at.unwrap()).num_seconds(),
                backoff
            );
            assert_eq!(
                runtime.current_profile_summary().parsed.proxy_groups[0].proxies,
                ["Edge"]
            );
            let current = fs::read_to_string(&meta_path).unwrap();
            let meta: serde_json::Value = serde_json::from_str(&current).unwrap();
            assert_eq!(meta["consecutive_failures"], failures);
            assert_eq!(
                meta["active_canonical_sha256"],
                initial_meta["active_canonical_sha256"]
            );
            let output = serde_json::to_string(&invalid).unwrap() + &current;
            for secret in [
                "private-user",
                "user-pass",
                "shortkey",
                "query-secret",
                "fragment-secret",
                "node-password-999",
            ] {
                assert!(!output.contains(secret));
            }
        }
        assert_eq!(fs::read_dir(&cache_dir).unwrap().count(), 2);
        drop(runtime);
        let reopened = SurgeRuntime::new(data.path().into(), "").unwrap();
        assert_eq!(
            reopened.current_profile_summary().parsed.proxy_groups[0].proxies,
            ["Edge"]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn profile_switch_cancels_requests_and_removes_uncommitted_payloads() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Rule]\nRULE-SET,{origin}/quick,DIRECT\nRULE-SET,{origin}/waiting,DIRECT\nFINAL,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        fs::write(
            data.path().join("profiles/next.conf"),
            "[Rule]\nFINAL,REJECT",
        )
        .unwrap();
        let job = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { refresh(&runtime, false).await })
        };
        let mut pending = None;
        for _ in 0..2 {
            let (stream, headers) = request(&listener).await;
            if headers.starts_with("get /quick ") {
                reply(stream, "200 OK", "", "DOMAIN,ready.example").await;
            } else {
                pending = Some(stream);
            }
        }
        let cachedir = ruleset::remote_ruleset_dir(data.path());
        tokio::time::timeout(Duration::from_secs(3), async {
            while fs::read_dir(&cachedir).map_or(true, |entries| entries.count() == 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let switched = runtime.switch_profile("next.conf").await.unwrap();
        assert_eq!(switched.profile_revision, 2);
        let result = tokio::time::timeout(Duration::from_secs(3), job)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.checked_count, 0);
        assert!(!result.snapshot.syncing);
        assert!(result.snapshot.items.is_empty());
        assert_eq!(fs::read_dir(cachedir).unwrap().count(), 0);
        assert!(
            tokio::time::timeout(Duration::from_secs(3), pending.unwrap().read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn stopped_engine_stays_stopped_and_preferred_subscription_member_returns() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Proxy Group]\nSubscribed = select, policy-path={origin}/nodes\n[Rule]\nFINAL,Subscribed");
        let mut runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        Arc::get_mut(&mut runtime).unwrap().platform =
            Arc::new(crate::AndroidPlatformHooks::new(None));
        runtime.select_policy("Subscribed", "Edge").await.unwrap();
        let store = data.path().join(SELECTED_POLICIES_FILE);
        let preferred = fs::read(&store).unwrap();
        assert_eq!(
            runtime.state.read().selected_policies["Subscribed"],
            "DIRECT"
        );
        runtime.supervisor.lock().await.child = Some(fake_running_child());
        let job = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { refresh(&runtime, false).await })
        };
        let (stream, _) = request(&listener).await;
        let stopped = tokio::time::timeout(Duration::from_secs(3), runtime.stop_engine())
            .await
            .unwrap()
            .unwrap();
        assert!(!stopped.engine_running);
        reply(stream, "200 OK", "", "Edge = socks5, edge.example, 1080").await;
        let result = job.await.unwrap();
        assert_eq!(
            (
                result.updated_count,
                result.profile_revision,
                result.reloaded
            ),
            (1, 2, false)
        );
        assert!(runtime.supervisor.lock().await.child.is_none());
        assert_eq!(runtime.state.read().selected_policies["Subscribed"], "Edge");
        assert_eq!(fs::read(store).unwrap(), preferred);
    }

    #[tokio::test]
    async fn failed_singbox_check_rolls_back_active_payload_and_keeps_process() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let url = format!("{origin}/rule.list");
        let profile = format!("[Rule]\nRULE-SET,{url},REJECT\nFINAL,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,old.example").await;
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,new.example").await;
            let (stream, _) = request(&listener).await;
            reply(stream, "200 OK", "", "DOMAIN,after-stop.example").await;
        });
        assert_eq!(refresh(&runtime, false).await.profile_revision, 2);
        let meta = sidecar(data.path(), &url);
        let bin_dir = crate::installer::managed_bin_dir(data.path());
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        // Libtest rejects the sing-box check arguments and exits with a failure status.
        fs::copy(std::env::current_exe().unwrap(), &bin).unwrap();
        let child = fake_running_child();
        let pid = child.id();
        runtime.supervisor.lock().await.child = Some(child);
        let result = refresh(&runtime, false).await;
        assert_eq!(
            (
                result.fallback_count,
                result.profile_revision,
                result.reloaded
            ),
            (1, 2, false)
        );
        assert_eq!(
            result.reload_error.as_deref(),
            Some(CacheError::CheckFailed.message())
        );
        assert_eq!(
            sidecar(data.path(), &url)["active_canonical_sha256"],
            meta["active_canonical_sha256"]
        );
        assert_eq!(
            runtime.supervisor.lock().await.child.as_ref().unwrap().id(),
            pid
        );
        let cached = runtime.state.read().cached_rulesets.clone();
        assert_eq!(cached[&url].domains, ["old.example"]);
        assert_eq!(
            fs::read_dir(ruleset::remote_ruleset_dir(data.path()))
                .unwrap()
                .count(),
            2
        );
        assert!(fs::read_dir(data.path())
            .unwrap()
            .flatten()
            .all(|file| !file
                .file_name()
                .to_string_lossy()
                .starts_with("sing-box.candidate.")));
        runtime.stop_engine_internal(false).await.unwrap();
        let committed = refresh(&runtime, false).await;
        assert_eq!(
            (committed.updated_count, committed.profile_revision),
            (1, 3)
        );
        assert_eq!(
            runtime.state.read().cached_rulesets[&url].domains,
            ["after-stop.example"]
        );
        assert_ne!(
            sidecar(data.path(), &url)["active_canonical_sha256"],
            meta["active_canonical_sha256"]
        );
        assert_eq!(
            fs::read_dir(ruleset::remote_ruleset_dir(data.path()))
                .unwrap()
                .count(),
            2
        );
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a local sing-box binary in SURGE_TEST_SING_BOX"]
    async fn real_kernel_reloads_after_check_and_reuses_etag() {
        let data = tempfile::tempdir().unwrap();
        let bin_dir = crate::installer::managed_bin_dir(data.path());
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        });
        fs::copy(
            std::env::var_os("SURGE_TEST_SING_BOX").expect("local sing-box binary"),
            bin,
        )
        .unwrap();
        let (listener, origin) = listener().await;
        let ports: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let (mixed, socks, controller) = (
            ports[0].local_addr().unwrap(),
            ports[1].local_addr().unwrap(),
            ports[2].local_addr().unwrap(),
        );
        let config = format!(
            "[General]\nhttp-listen={mixed}\nsocks5-listen={socks}\n\
             [Proxy Group]\nNodes = select, policy-path={origin}/nodes\n\
             [Rule]\nDOMAIN-SET,{origin}/rules,REJECT\nFINAL,Nodes"
        );
        let mut runtime = SurgeRuntime::new(data.path().into(), &config).unwrap();
        Arc::get_mut(&mut runtime).unwrap().platform = Arc::new(TestProxy::default());
        runtime.state.write().controller_addr = controller.to_string();
        let mut events = runtime.subscribe_events();
        drop(ports);
        let server = tokio::spawn(async move {
            for attempt in 0..if cfg!(windows) { 6 } else { 4 } {
                let (stream, headers) = request(&listener).await;
                let nodes = headers.starts_with("get /nodes ");
                let etag = if nodes { "nodes1" } else { "rules1" };
                if attempt < 2 {
                    let body = if nodes {
                        "Edge = socks5, example.com, 1080"
                    } else {
                        "deny.example"
                    };
                    reply(stream, "200 OK", &format!("ETag: \"{etag}\"\r\n"), body).await;
                } else if attempt < 4 {
                    assert!(headers.contains(&format!("if-none-match: \"{etag}\"")));
                    reply(stream, "304 Not Modified", "", "").await;
                } else {
                    assert!(!headers.contains("if-none-match:"));
                    let body = if nodes {
                        "Edge = socks5, example.com, 1080"
                    } else {
                        "replacement.example"
                    };
                    reply(stream, "200 OK", "ETag: \"replacement\"\r\n", body).await;
                }
            }
        });
        runtime.start_engine().await.unwrap();
        let startup = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } = events.recv().await.unwrap()
                {
                    break result;
                }
            }
        })
        .await
        .unwrap();
        assert!(startup.reloaded, "{startup:?}");
        assert_eq!(
            (
                startup.trigger,
                startup.updated_count,
                startup.profile_revision
            ),
            (ExternalResourceRefreshTrigger::Startup, 2, 2)
        );
        assert!(runtime.status().await.engine_running);
        let generated: serde_json::Value =
            serde_json::from_slice(&fs::read(data.path().join("sing-box.generated.json")).unwrap())
                .unwrap();
        let ruleset_path = generated["route"]["rule_set"][0]["path"].as_str().unwrap();
        assert_eq!(
            ruleset::read_ruleset_json(&fs::read(ruleset_path).unwrap())
                .unwrap()
                .domains,
            ["deny.example"]
        );
        let summary = runtime.current_profile_summary();
        assert_eq!(summary.profile_revision, startup.profile_revision);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&summary.compiled_singbox_json).unwrap(),
            generated
        );
        assert_eq!(
            runtime
                .test_rule(RuleEvalInput {
                    url_or_host: "deny.example".into(),
                    ..Default::default()
                })
                .final_leaf_policy,
            "REJECT"
        );
        let pid = runtime.supervisor.lock().await.child.as_ref().unwrap().id();
        let conditional = refresh(&runtime, false).await;
        assert_eq!(
            (
                conditional.not_modified_count,
                conditional.profile_revision,
                conditional.reloaded
            ),
            (2, 2, false)
        );
        assert_eq!(
            runtime.supervisor.lock().await.child.as_ref().unwrap().id(),
            pid
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let config_path = data.path().join("sing-box.generated.json");
            let rules_url = format!("{origin}/rules");
            let previous_meta = sidecar(data.path(), &rules_url);
            let previous_config = fs::read(&config_path).unwrap();
            runtime.platform.set_system_proxy(true, "", &[]).unwrap();
            // Allow the old config to be read while preventing atomic replacement.
            let locked_config = fs::OpenOptions::new()
                .read(true)
                .share_mode(0x1)
                .open(&config_path)
                .unwrap();
            let failed = refresh(&runtime, true).await;
            drop(locked_config);
            assert_eq!(
                failed.reload_error.as_deref(),
                Some(CacheError::ReloadFailed.message())
            );
            assert_eq!(
                (
                    failed.updated_count,
                    failed.fallback_count,
                    failed.profile_revision
                ),
                (1, 1, startup.profile_revision)
            );
            assert!(failed.snapshot.items.iter().any(|item| {
                item.kind == ExternalResourceKind::DomainSet
                    && item.status == ExternalResourceSyncStatus::StaleFallback
            }));
            let restored = runtime.status().await;
            assert!(restored.engine_running);
            assert!(restored.system_proxy.enabled);
            assert_eq!(fs::read(config_path).unwrap(), previous_config);
            assert!(Path::new(ruleset_path).is_file());
            assert_eq!(
                sidecar(data.path(), &rules_url)["active_canonical_sha256"],
                previous_meta["active_canonical_sha256"]
            );
            assert_eq!(
                runtime
                    .test_rule(RuleEvalInput {
                        url_or_host: "deny.example".into(),
                        ..Default::default()
                    })
                    .final_leaf_policy,
                "REJECT"
            );
        }
        assert!(!runtime.stop_engine().await.unwrap().engine_running);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn background_updater_is_idempotent_and_shutdown_cancels_inflight_request() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let profile = format!("[Rule]\nDOMAIN-SET,{origin}/domains,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &profile).unwrap();
        let mut events = runtime.subscribe_events();
        assert_eq!(
            runtime.external_resources_status().summary.uncached_count,
            1
        );
        runtime.start_background_updater();
        runtime.start_background_updater();
        let (mut stream, _) = request(&listener).await;
        assert!(runtime.external_resources_status().syncing);
        runtime.shutdown_background_updater();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        runtime.start_background_updater();
        let (stream, _) = request(&listener).await;
        reply(stream, "200 OK", "", ".ready.example").await;
        let completed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let RuntimeEvent::ExternalResourcesUpdated {
                    result: Some(result),
                    ..
                } = events.recv().await.unwrap()
                {
                    break result;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            completed.trigger,
            ExternalResourceRefreshTrigger::Background
        );
        assert_eq!(completed.updated_count, 1);
        assert!(completed.snapshot.items[0].next_check_at.is_some());
        assert!(!completed.snapshot.syncing);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        runtime.shutdown_background_updater();
    }

    #[tokio::test]
    async fn dropping_runtime_closes_background_connection() {
        let data = tempfile::tempdir().unwrap();
        let (listener, origin) = listener().await;
        let config = format!("[Rule]\nDOMAIN-SET,{origin}/domains,DIRECT");
        let runtime = SurgeRuntime::new(data.path().into(), &config).unwrap();
        let weak = Arc::downgrade(&runtime);
        runtime.start_background_updater();
        let (mut stream, _) = request(&listener).await;
        drop(runtime);
        assert!(weak.upgrade().is_none());
        assert!(
            tokio::time::timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn preserves_preferred_policy_when_temporarily_unavailable() {
        let data = tempfile::tempdir().unwrap();
        let original = "[Proxy Group]\nMain = select, DIRECT, REJECT\nOld = select, DIRECT\n[Rule]\nFINAL,Main\n";
        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        runtime.select_policy("Main", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        assert_eq!(runtime.status().await.selected_policies["Main"], "REJECT");
        let changed = "[Proxy Group]\nMain = select, DIRECT\n[Rule]\nFINAL,Main\n";
        fs::write(data.path().join("profiles/default.conf"), changed).unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), original).unwrap();
        let expected = BTreeMap::from([("Main".into(), "DIRECT".into())]);
        assert_eq!(runtime.status().await.selected_policies, expected);
        runtime
            .save_and_apply_profile("default.conf", changed)
            .await
            .unwrap();
        assert_eq!(load_selected_policies(data.path())["Main"], "REJECT");
        runtime
            .save_and_apply_profile("default.conf", original)
            .await
            .unwrap();
        assert_eq!(runtime.status().await.selected_policies["Main"], "REJECT");
    }

    #[tokio::test]
    async fn restores_imported_profile_selections_and_migrates_lists_while_stopped() {
        let data = tempfile::tempdir().unwrap();
        let runtime = SurgeRuntime::new(data.path().into(), "[Rule]\nFINAL,DIRECT\n").unwrap();
        let url = "https://example.com/domains.list";
        fs::create_dir_all(ruleset::remote_ruleset_dir(data.path())).unwrap();
        fs::write(
            ruleset::ruleset_list_path(data.path(), url),
            "exact.example\n.suffix.example\n",
        )
        .unwrap();
        fs::write(ruleset::ruleset_json_path(data.path(), url), r#"{"version":3,"rules":[{"domain":["exact.example"],"domain_suffix":["suffix.example"]}]}"#).unwrap();
        let profile = format!("[Proxy Group]\nImported = select, DIRECT, REJECT\n[Rule]\nDOMAIN-SET,{url},Imported\nFINAL,DIRECT\n");
        let summary = runtime
            .save_and_apply_profile("imported", &profile)
            .await
            .unwrap();
        assert!(summary
            .compiled_singbox_json
            .contains(&ruleset::ruleset_tag_for_url(url)));
        assert!(summary.compiler_warnings.is_empty());
        runtime.select_policy("Imported", "REJECT").await.unwrap();
        drop(runtime);

        let runtime = SurgeRuntime::new(data.path().into(), "").unwrap();
        runtime.switch_profile("imported.conf").await.unwrap();
        let trace = runtime.test_rule(RuleEvalInput {
            url_or_host: "child.suffix.example".into(),
            ..Default::default()
        });
        assert_eq!(trace.matched_rule.unwrap().line_number, 4);
        assert_eq!(trace.final_leaf_policy, "REJECT");
    }

    #[test]
    fn delay_targets_use_direct_probe_and_only_compiled_outbounds() {
        let config = parse_surge_conf("[General]\ninternet-test-url = https://internet.example/\nproxy-test-url = https://proxy.example/\n[Proxy]\nSupported = socks5, example.com, 1080\nLegacy = snell, example.com, 443\n[Proxy Group]\nGroup = select, Direct, Supported, REJECT, Legacy, url=https://group.example/\n");
        let plan = compile_to_singbox(&config, &CompileOptions::default());
        assert_eq!(
            group_delay_targets(&config, "Group", &plan.active_outbound_tags),
            vec![
                (
                    "Direct".into(),
                    "DIRECT".into(),
                    "https://internet.example/".into()
                ),
                (
                    "Supported".into(),
                    "Supported".into(),
                    "https://group.example/".into()
                ),
            ]
        );
    }
}

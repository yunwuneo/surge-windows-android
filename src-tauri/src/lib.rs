use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use surge_conf::{RuleEvalInput, RuleTraceResult};
use surge_engine::{
    AppliedModuleRecord, CaExportPayload, CapturedBodyPayload, ExternalResourceKind,
    ExternalResourceRefreshResult, ExternalResourceRefreshTrigger, ExternalResourcesSnapshot,
    KernelStatus, MitmCaInfo, OutboundMode, PersistentStoreEntrySummary, ProfileSummary,
    RawHeaderEntry, RefreshFilter, RuntimeStatus, ScriptLogsSnapshot, SurgeRuntime,
    TelemetrySnapshot,
};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::{broadcast::error::RecvError, Mutex, MutexGuard, OnceCell};

mod desktop_prefs;
mod tray;
mod updater;
#[cfg(windows)]
mod windows_desktop;

use desktop_prefs::{DesktopPreferences, PreferencesStore};

const DEFAULT_CONF_TEMPLATE: &str = include_str!("../../profiles/default.conf");

pub struct AppState {
    pub runtime: Arc<SurgeRuntime>,
    runtime_events: tauri::async_runtime::JoinHandle<()>,
    preferences: PreferencesStore,
    is_quitting: AtomicBool,
    desktop_ops: Mutex<()>,
    shutdown: OnceCell<()>,
    #[cfg(windows)]
    single_instance: parking_lot::Mutex<Option<std::os::windows::io::OwnedHandle>>,
}

impl AppState {
    async fn operation(&self) -> CmdResult<MutexGuard<'_, ()>> {
        let guard = self.desktop_ops.lock().await;
        if self.is_quitting.load(Ordering::Acquire) {
            return Err("Surge 正在退出。".into());
        }
        Ok(guard)
    }

    fn mark_quitting(&self) {
        self.is_quitting.store(true, Ordering::Release);
    }

    async fn shutdown(&self) {
        self.mark_quitting();
        self.shutdown
            .get_or_init(|| async {
                let _guard = self.desktop_ops.lock().await;
                self.runtime.shutdown_background_updater();
                self.runtime_events.abort();
                if let Err(error) = self.runtime.stop_engine().await {
                    tracing::error!(%error, "Failed to stop the proxy engine during exit");
                    if let Err(error) = self.runtime.set_system_proxy(false).await {
                        tracing::error!(%error, "Failed to restore the system proxy during exit");
                    }
                }
            })
            .await;
    }

    async fn exit(&self, app: &AppHandle, release_for_relaunch: bool) {
        self.shutdown().await;
        #[cfg(windows)]
        if release_for_relaunch {
            self.single_instance.lock().take();
        }
        #[cfg(not(windows))]
        let _ = release_for_relaunch;
        app.exit(0);
    }

    async fn engine_command(
        &self,
        app: &AppHandle,
        command: impl std::future::Future<Output = anyhow::Result<RuntimeStatus>>,
    ) -> CmdResult<RuntimeStatus> {
        let _guard = self.operation().await?;
        let result = command.await;
        self.refresh_after_command(app, &result).await;
        result.map_err(map_err)
    }

    async fn refresh_after_command(&self, app: &AppHandle, result: &anyhow::Result<RuntimeStatus>) {
        match result {
            Ok(status) => tray::refresh(app, status, true),
            Err(_) => tray::refresh(app, &self.runtime.status().await, true),
        }
    }
}

type CmdResult<T> = Result<T, String>;

fn map_err<E: std::fmt::Display>(err: E) -> String {
    err.to_string()
}

#[tauri::command]
async fn get_runtime_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    let status = state.runtime.status().await;
    tray::refresh(&app, &status, false);
    Ok(status)
}

#[tauri::command]
async fn clear_last_error(state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    Ok(state.runtime.clear_last_error().await)
}

#[tauri::command]
fn get_desktop_preferences(state: State<'_, AppState>) -> CmdResult<DesktopPreferences> {
    state
        .preferences
        .get()
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn update_desktop_preferences(
    state: State<'_, AppState>,
    obs_guard: State<'_, surge_engine::observability::ObservabilityGuard>,
    prefs: DesktopPreferences,
) -> CmdResult<DesktopPreferences> {
    let _guard = state.operation().await?;
    let updated = state
        .preferences
        .update(prefs)
        .map_err(|error| format!("{error:#}"))?;
    obs_guard.set_enabled(updated.telemetry_enabled);
    Ok(updated)
}

#[tauri::command]
async fn relaunch_as_admin(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    #[cfg(windows)]
    {
        let operation = state.operation().await?;
        windows_desktop::relaunch()
            .await
            .map_err(|error| format!("{error:#}"))?;
        state.mark_quitting();
        drop(operation);
        state.exit(&app, true).await;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, state);
        Err("以管理员身份重启仅适用于 Windows。".into())
    }
}

#[tauri::command]
async fn set_mitm_enabled(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    state
        .runtime
        .set_mitm_enabled(enabled)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_http_capture_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    Ok(state.runtime.set_http_capture_enabled(enabled).await)
}

#[tauri::command]
fn get_request_body(
    state: State<'_, AppState>,
    request_id: String,
    phase: String,
) -> Option<CapturedBodyPayload> {
    state.runtime.get_request_body(&request_id, &phase)
}

#[tauri::command]
async fn add_mitm_hostname(
    state: State<'_, AppState>,
    hostname: String,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state.runtime.add_mitm_hostname(&hostname).await
}

#[tauri::command]
async fn open_data_dir(state: State<'_, AppState>) -> CmdResult<String> {
    let _guard = state.operation().await?;
    let directory = state.runtime.data_dir().to_owned();
    tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
        std::fs::create_dir_all(&directory)?;
        let directory = std::fs::canonicalize(directory)?;
        #[cfg(windows)]
        let directory = updater::shell_command_path(&directory);
        #[cfg(windows)]
        windows_desktop::open_directory(&directory)?;
        #[cfg(not(windows))]
        {
            let opener = if cfg!(target_os = "macos") {
                "open"
            } else {
                "xdg-open"
            };
            std::process::Command::new(opener).arg(&directory).spawn()?;
        }
        Ok(directory.to_string_lossy().into_owned())
    })
    .await
    .map_err(map_err)?
    .map_err(map_err)
}

#[tauri::command]
async fn get_mitm_ca_status(state: State<'_, AppState>) -> CmdResult<MitmCaInfo> {
    state.runtime.get_mitm_ca_status().await.map_err(map_err)
}

#[tauri::command]
async fn generate_mitm_ca(
    state: State<'_, AppState>,
    force_reset: Option<bool>,
) -> CmdResult<MitmCaInfo> {
    let _guard = state.operation().await?;
    state
        .runtime
        .generate_mitm_ca(force_reset.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn install_mitm_ca_trust(state: State<'_, AppState>) -> CmdResult<MitmCaInfo> {
    let _guard = state.operation().await?;
    state.runtime.install_mitm_ca_trust().await.map_err(map_err)
}

#[tauri::command]
async fn uninstall_mitm_ca_trust(state: State<'_, AppState>) -> CmdResult<MitmCaInfo> {
    let _guard = state.operation().await?;
    state
        .runtime
        .uninstall_mitm_ca_trust()
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn export_mitm_ca_pem(
    state: State<'_, AppState>,
    destination_path: Option<String>,
) -> CmdResult<CaExportPayload> {
    let _guard = state.operation().await?;
    let path = state
        .runtime
        .export_mitm_ca_pem(destination_path.as_deref().map(Path::new))
        .await
        .map_err(map_err)?;
    Ok(CaExportPayload { path })
}

#[tauri::command]
fn get_script_logs(
    state: State<'_, AppState>,
    script_name: Option<String>,
) -> CmdResult<ScriptLogsSnapshot> {
    Ok(state.runtime.get_script_logs(script_name.as_deref()))
}

#[tauri::command]
async fn clear_script_logs(state: State<'_, AppState>) -> CmdResult<()> {
    let _guard = state.operation().await?;
    state.runtime.clear_script_logs();
    Ok(())
}

#[tauri::command]
fn list_persistent_store_entries(
    state: State<'_, AppState>,
) -> CmdResult<Vec<PersistentStoreEntrySummary>> {
    Ok(state.runtime.list_persistent_store_entries())
}

#[tauri::command]
async fn delete_persistent_store_key(state: State<'_, AppState>, key: String) -> CmdResult<bool> {
    let _guard = state.operation().await?;
    state
        .runtime
        .delete_persistent_store_key(&key)
        .map_err(map_err)
}

#[tauri::command]
async fn clear_persistent_store(state: State<'_, AppState>) -> CmdResult<()> {
    let _guard = state.operation().await?;
    state.runtime.clear_persistent_store().map_err(map_err)
}

#[tauri::command]
fn reveal_request_header(
    state: State<'_, AppState>,
    request_id: String,
    phase: String,
    header_index: usize,
) -> CmdResult<Option<RawHeaderEntry>> {
    Ok(state
        .runtime
        .reveal_request_header(&request_id, &phase, header_index))
}

#[tauri::command]
fn get_external_resources_status(
    state: State<'_, AppState>,
) -> CmdResult<ExternalResourcesSnapshot> {
    Ok(state.runtime.external_resources_status())
}

#[tauri::command]
async fn refresh_all_external_resources(
    state: State<'_, AppState>,
    force: Option<bool>,
) -> CmdResult<ExternalResourceRefreshResult> {
    let _guard = state.operation().await?;
    Ok(state
        .runtime
        .refresh_external_resources(
            RefreshFilter::All,
            force.unwrap_or(false),
            ExternalResourceRefreshTrigger::ManualAll,
        )
        .await)
}

#[tauri::command]
async fn refresh_external_resources_by_kind(
    state: State<'_, AppState>,
    kinds: Vec<ExternalResourceKind>,
    force: Option<bool>,
) -> CmdResult<ExternalResourceRefreshResult> {
    let _guard = state.operation().await?;
    Ok(state
        .runtime
        .refresh_external_resources(
            RefreshFilter::Kinds(kinds),
            force.unwrap_or(false),
            ExternalResourceRefreshTrigger::ManualKind,
        )
        .await)
}

#[tauri::command]
async fn refresh_external_resource(
    state: State<'_, AppState>,
    resource_id: String,
    force: Option<bool>,
) -> CmdResult<ExternalResourceRefreshResult> {
    let _guard = state.operation().await?;
    Ok(state
        .runtime
        .refresh_external_resources(
            RefreshFilter::ResourceId(resource_id),
            force.unwrap_or(false),
            ExternalResourceRefreshTrigger::ManualSingle,
        )
        .await)
}

#[tauri::command]
fn get_telemetry_snapshot(state: State<'_, AppState>) -> CmdResult<TelemetrySnapshot> {
    Ok(state.runtime.telemetry_snapshot())
}

#[tauri::command]
async fn clear_recent_requests(state: State<'_, AppState>) -> CmdResult<()> {
    let _guard = state.operation().await?;
    state.runtime.clear_requests();
    Ok(())
}

#[tauri::command]
async fn close_active_connection(state: State<'_, AppState>, conn_id: String) -> CmdResult<()> {
    let _guard = state.operation().await?;
    state
        .runtime
        .close_connection(&conn_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
fn get_profile_summary(state: State<'_, AppState>) -> CmdResult<ProfileSummary> {
    Ok(state.runtime.current_profile_summary())
}

#[tauri::command]
fn list_profiles(state: State<'_, AppState>) -> CmdResult<Vec<String>> {
    Ok(state.runtime.list_profiles())
}

#[tauri::command]
async fn delete_profile(
    state: State<'_, AppState>,
    profile_name: String,
) -> CmdResult<Vec<String>> {
    let _guard = state.operation().await?;
    state.runtime.delete_profile(&profile_name).await
}

#[tauri::command]
async fn import_profile_from_url(
    state: State<'_, AppState>,
    url: String,
    profile_name: Option<String>,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state
        .runtime
        .import_profile_from_url(&url, profile_name.as_deref())
        .await
}

#[tauri::command]
async fn update_managed_profile(state: State<'_, AppState>) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state.runtime.update_managed_profile().await
}

#[tauri::command]
fn list_applied_modules(state: State<'_, AppState>) -> CmdResult<Vec<AppliedModuleRecord>> {
    Ok(state.runtime.list_applied_modules())
}

#[tauri::command]
async fn toggle_applied_module(
    state: State<'_, AppState>,
    module_id: String,
    enabled: bool,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state
        .runtime
        .toggle_applied_module(&module_id, enabled)
        .await
}

#[tauri::command]
async fn remove_applied_module(
    state: State<'_, AppState>,
    module_id: String,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state.runtime.remove_applied_module(&module_id).await
}

#[tauri::command]
async fn save_profile(
    state: State<'_, AppState>,
    profile_name: String,
    raw_content: String,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state
        .runtime
        .save_and_apply_profile(&profile_name, &raw_content)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn switch_profile(
    state: State<'_, AppState>,
    profile_name: String,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state
        .runtime
        .switch_profile(&profile_name)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn apply_sgmodule(
    state: State<'_, AppState>,
    module_text: String,
    args: BTreeMap<String, String>,
) -> CmdResult<ProfileSummary> {
    let _guard = state.operation().await?;
    state
        .runtime
        .apply_sgmodule_to_active(&module_text, args)
        .await
        .map_err(map_err)
}

#[tauri::command]
fn evaluate_rule_trace(
    state: State<'_, AppState>,
    input: RuleEvalInput,
) -> CmdResult<RuleTraceResult> {
    Ok(state.runtime.test_rule(input))
}

#[tauri::command]
async fn start_engine(app: AppHandle, state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.start_engine())
        .await
}

#[tauri::command]
async fn stop_engine(app: AppHandle, state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.stop_engine())
        .await
}

#[tauri::command]
async fn restart_engine(app: AppHandle, state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.restart_engine())
        .await
}

#[tauri::command]
async fn set_system_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.set_system_proxy(enabled))
        .await
}

#[tauri::command]
async fn set_tun_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.set_tun_enabled(enabled))
        .await
}

#[tauri::command]
async fn set_outbound_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: OutboundMode,
) -> CmdResult<RuntimeStatus> {
    state
        .engine_command(&app, state.runtime.set_outbound_mode(mode))
        .await
}

#[tauri::command]
async fn set_demo_mode(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    state.runtime.set_demo_mode(enabled).await.map_err(map_err)
}

#[tauri::command]
async fn select_policy_group(
    state: State<'_, AppState>,
    group_name: String,
    policy_name: String,
) -> CmdResult<RuntimeStatus> {
    let _guard = state.operation().await?;
    state
        .runtime
        .select_policy(&group_name, &policy_name)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn test_group_latencies(
    state: State<'_, AppState>,
    group_name: String,
) -> CmdResult<BTreeMap<String, Option<u64>>> {
    state
        .runtime
        .test_group_delays(&group_name)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn install_singbox_kernel(state: State<'_, AppState>) -> CmdResult<KernelStatus> {
    let _guard = state.operation().await?;
    state.runtime.install_kernel().await.map_err(map_err)
}

fn resolve_runtime_data_dir(app: &AppHandle) -> PathBuf {
    app.path().app_local_data_dir().unwrap_or_else(|_| {
        std::env::current_dir()
            .unwrap_or_default()
            .join("runtime-data")
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let single_instance = match windows_desktop::acquire_instance() {
        Ok(Some(handle)) => handle,
        Ok(None) => return,
        Err(error) => {
            let obs_guard = surge_engine::observability::init_observability("surge-desktop");
            tracing::error!(%error, "Could not acquire the Surge single-instance mutex");
            obs_guard.flush_and_shutdown();
            return;
        }
    };

    let obs_guard = surge_engine::observability::init_observability("surge-desktop");

    tauri::Builder::default()
        .manage(obs_guard)
        .manage(updater::UpdateState::default())
        .setup(move |app| {
            let data_dir = resolve_runtime_data_dir(app.handle());
            let preferences = PreferencesStore::open(&data_dir);
            let startup = preferences.stored();
            app.state::<surge_engine::observability::ObservabilityGuard>()
                .set_enabled(startup.telemetry_enabled);
            let runtime = SurgeRuntime::new(data_dir, DEFAULT_CONF_TEMPLATE)?;
            let mut rx = runtime.subscribe_events();
            let app_handle = app.handle().clone();
            let runtime_events = tauri::async_runtime::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(event) => {
                            let _ = app_handle.emit("surge://runtime-event", &event);
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break,
                    }
                }
            });
            {
                let async_handle = tauri::async_runtime::handle();
                let _guard = async_handle.inner().enter();
                runtime.start_background_updater();
            }
            app.manage(AppState {
                runtime,
                runtime_events,
                preferences,
                is_quitting: AtomicBool::new(false),
                desktop_ops: Mutex::new(()),
                shutdown: OnceCell::new(),
                #[cfg(windows)]
                single_instance: parking_lot::Mutex::new(Some(single_instance)),
            });
            tray::setup(app.handle())?;
            #[cfg(windows)]
            let handoff = windows_desktop::is_handoff();
            #[cfg(not(windows))]
            let handoff = false;
            if handoff || !startup.start_minimized {
                if let Some(window) = app.get_webview_window("main") {
                    window.show()?;
                }
            }
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<AppState>();
                let Ok(_guard) = state.operation().await else {
                    return;
                };
                let status = state.runtime.status().await;
                tray::refresh(&app_handle, &status, false);
                if startup.auto_start_engine && status.kernel.installed && !status.engine_running {
                    let result = state.runtime.start_engine().await;
                    let result = match result {
                        Ok(status) if status.engine_running && startup.auto_enable_system_proxy => {
                            state.runtime.set_system_proxy(true).await
                        }
                        result => result,
                    };
                    if let Err(error) = &result {
                        state
                            .runtime
                            .record_last_error(format!("自动启动引擎失败：{error:#}"));
                    }
                    state.refresh_after_command(&app_handle, &result).await;
                }
            });
            if startup.auto_sync_on_startup {
                let app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    let state = app.state::<AppState>();
                    let Ok(guard) = state.operation().await else {
                        return;
                    };
                    // The runtime cancels background refreshes on shutdown.
                    drop(guard);
                    state
                        .runtime
                        .refresh_external_resources(
                            RefreshFilter::All,
                            false,
                            ExternalResourceRefreshTrigger::Startup,
                        )
                        .await;
                });
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main"
                    && window.try_state::<AppState>().is_some_and(|state| {
                        state
                            .preferences
                            .should_hide_on_close(state.is_quitting.load(Ordering::Acquire))
                    })
                {
                    match window.hide() {
                        Ok(()) => api.prevent_close(),
                        Err(error) => tracing::error!(%error, "Could not hide the main window"),
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            updater::check_app_update,
            updater::download_app_update,
            updater::cancel_app_update_download,
            updater::install_downloaded_update,
            updater::open_update_portal,
            get_runtime_status,
            set_mitm_enabled,
            set_http_capture_enabled,
            get_request_body,
            add_mitm_hostname,
            open_data_dir,
            get_mitm_ca_status,
            generate_mitm_ca,
            install_mitm_ca_trust,
            uninstall_mitm_ca_trust,
            export_mitm_ca_pem,
            get_script_logs,
            clear_script_logs,
            list_persistent_store_entries,
            delete_persistent_store_key,
            clear_persistent_store,
            reveal_request_header,
            get_external_resources_status,
            refresh_all_external_resources,
            refresh_external_resources_by_kind,
            refresh_external_resource,
            get_telemetry_snapshot,
            clear_recent_requests,
            close_active_connection,
            get_profile_summary,
            list_profiles,
            save_profile,
            switch_profile,
            apply_sgmodule,
            evaluate_rule_trace,
            start_engine,
            stop_engine,
            restart_engine,
            set_system_proxy,
            set_tun_mode,
            set_outbound_mode,
            set_demo_mode,
            select_policy_group,
            test_group_latencies,
            install_singbox_kernel,
            clear_last_error,
            get_desktop_preferences,
            update_desktop_preferences,
            relaunch_as_admin,
            delete_profile,
            import_profile_from_url,
            update_managed_profile,
            list_applied_modules,
            toggle_applied_module,
            remove_applied_module,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Surge for Windows")
        .run(|app, event| match event {
            RunEvent::ExitRequested {
                code: None, api, ..
            } => {
                let Some(state) = app.try_state::<AppState>() else {
                    return;
                };
                api.prevent_exit();
                if !state.is_quitting.swap(true, Ordering::AcqRel) {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        app.state::<AppState>().exit(&app, false).await;
                    });
                }
            }
            RunEvent::Exit => {
                if let Some(state) = app.try_state::<AppState>() {
                    tauri::async_runtime::block_on(state.shutdown());
                    #[cfg(windows)]
                    state.single_instance.lock().take();
                }
                if let Some(obs_guard) =
                    app.try_state::<surge_engine::observability::ObservabilityGuard>()
                {
                    obs_guard.flush_and_shutdown();
                }
            }
            _ => {}
        });
}

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use surge_conf::{RuleEvalInput, RuleTraceResult};
use surge_engine::{
    CaExportPayload, ExternalResourceKind, ExternalResourceRefreshResult,
    ExternalResourceRefreshTrigger, ExternalResourcesSnapshot, KernelStatus, MitmCaInfo,
    OutboundMode, PersistentStoreEntrySummary, ProfileSummary, RawHeaderEntry, RefreshFilter,
    RuntimeStatus, ScriptLogsSnapshot, SurgeRuntime, TelemetrySnapshot,
};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use tokio::sync::{broadcast::error::RecvError, OnceCell};

const DEFAULT_CONF_TEMPLATE: &str = include_str!("../../profiles/default.conf");

pub struct AppState {
    pub runtime: Arc<SurgeRuntime>,
    runtime_events: tauri::async_runtime::JoinHandle<()>,
    shutdown: OnceCell<()>,
}

impl AppState {
    async fn shutdown(&self) {
        self.shutdown
            .get_or_init(|| async {
                self.runtime.shutdown_background_updater();
                self.runtime_events.abort();
                let _ = self.runtime.stop_engine().await;
            })
            .await;
    }
}

type CmdResult<T> = Result<T, String>;

fn map_err<E: std::fmt::Display>(err: E) -> String {
    err.to_string()
}

#[tauri::command]
async fn get_runtime_status(state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    Ok(state.runtime.status().await)
}

#[tauri::command]
async fn set_mitm_enabled(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    state
        .runtime
        .set_mitm_enabled(enabled)
        .await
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
    state
        .runtime
        .generate_mitm_ca(force_reset.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn install_mitm_ca_trust(state: State<'_, AppState>) -> CmdResult<MitmCaInfo> {
    state.runtime.install_mitm_ca_trust().await.map_err(map_err)
}

#[tauri::command]
async fn uninstall_mitm_ca_trust(state: State<'_, AppState>) -> CmdResult<MitmCaInfo> {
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
fn clear_script_logs(state: State<'_, AppState>) -> CmdResult<()> {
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
fn delete_persistent_store_key(state: State<'_, AppState>, key: String) -> CmdResult<bool> {
    state
        .runtime
        .delete_persistent_store_key(&key)
        .map_err(map_err)
}

#[tauri::command]
fn clear_persistent_store(state: State<'_, AppState>) -> CmdResult<()> {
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
fn clear_recent_requests(state: State<'_, AppState>) -> CmdResult<()> {
    state.runtime.clear_requests();
    Ok(())
}

#[tauri::command]
async fn close_active_connection(state: State<'_, AppState>, conn_id: String) -> CmdResult<()> {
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
async fn save_profile(
    state: State<'_, AppState>,
    profile_name: String,
    raw_content: String,
) -> CmdResult<ProfileSummary> {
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
async fn start_engine(state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state.runtime.start_engine().await.map_err(map_err)
}

#[tauri::command]
async fn stop_engine(state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state.runtime.stop_engine().await.map_err(map_err)
}

#[tauri::command]
async fn restart_engine(state: State<'_, AppState>) -> CmdResult<RuntimeStatus> {
    state.runtime.restart_engine().await.map_err(map_err)
}

#[tauri::command]
async fn set_system_proxy(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    state
        .runtime
        .set_system_proxy(enabled)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_tun_mode(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    state
        .runtime
        .set_tun_enabled(enabled)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_outbound_mode(
    state: State<'_, AppState>,
    mode: OutboundMode,
) -> CmdResult<RuntimeStatus> {
    state.runtime.set_outbound_mode(mode).await.map_err(map_err)
}

#[tauri::command]
async fn set_demo_mode(state: State<'_, AppState>, enabled: bool) -> CmdResult<RuntimeStatus> {
    state.runtime.set_demo_mode(enabled).await.map_err(map_err)
}

#[tauri::command]
async fn select_policy_group(
    state: State<'_, AppState>,
    group_name: String,
    policy_name: String,
) -> CmdResult<RuntimeStatus> {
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
    state.runtime.install_kernel().await.map_err(map_err)
}

fn setup_tray(app: &AppHandle, runtime: Arc<SurgeRuntime>) -> anyhow::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开 Surge 控制台", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let mode_rule = MenuItem::with_id(
        app,
        "mode_rule",
        "出站模式: 规则判定 (Rule)",
        true,
        None::<&str>,
    )?;
    let mode_global = MenuItem::with_id(
        app,
        "mode_global",
        "出站模式: 全局代理 (Global)",
        true,
        None::<&str>,
    )?;
    let mode_direct = MenuItem::with_id(
        app,
        "mode_direct",
        "出站模式: 直接连接 (Direct)",
        true,
        None::<&str>,
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let toggle_sys = MenuItem::with_id(
        app,
        "toggle_sys_proxy",
        "切换 Windows 系统代理",
        true,
        None::<&str>,
    )?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出并清理系统代理", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &sep1,
            &mode_rule,
            &mode_global,
            &mode_direct,
            &sep2,
            &toggle_sys,
            &sep3,
            &quit_item,
        ],
    )?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("Surge for Windows")
        .on_menu_event(move |app_handle, event| {
            let rt = Arc::clone(&runtime);
            match event.id.as_ref() {
                "show" => {
                    if let Some(win) = app_handle.get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                }
                "mode_rule" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = rt.set_outbound_mode(OutboundMode::Rule).await;
                    });
                }
                "mode_global" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = rt.set_outbound_mode(OutboundMode::Global).await;
                    });
                }
                "mode_direct" => {
                    tauri::async_runtime::spawn(async move {
                        let _ = rt.set_outbound_mode(OutboundMode::Direct).await;
                    });
                }
                "toggle_sys_proxy" => {
                    tauri::async_runtime::spawn(async move {
                        let status = rt.status().await;
                        let _ = rt.set_system_proxy(!status.system_proxy.enabled).await;
                    });
                }
                "quit" => {
                    let app_clone = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        app_clone.state::<AppState>().shutdown().await;
                        app_clone.exit(0);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(win) = tray.app_handle().get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(default_icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(default_icon);
    }

    let _ = tray_builder.build(app)?;
    Ok(())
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
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();

    tauri::Builder::default()
        .setup(|app| {
            let data_dir = resolve_runtime_data_dir(app.handle());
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
                runtime: Arc::clone(&runtime),
                runtime_events,
                shutdown: OnceCell::new(),
            });
            let _ = setup_tray(app.handle(), runtime);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::Destroyed = event {
                if window.label() == "main" {
                    if let Some(state) = window.try_state::<AppState>() {
                        tauri::async_runtime::block_on(state.shutdown());
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_runtime_status,
            set_mitm_enabled,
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running Surge for Windows");
}

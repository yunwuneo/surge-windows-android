use crate::AppState;
use parking_lot::Mutex;
use surge_engine::{OutboundMode, RuntimeStatus};
use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Wry,
};

const MODES: [OutboundMode; 3] = [
    OutboundMode::Rule,
    OutboundMode::Global,
    OutboundMode::Direct,
];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Presentation {
    engine_running: bool,
    system_proxy: bool,
    tun: bool,
    mode: OutboundMode,
}

impl Presentation {
    fn from_status(status: &RuntimeStatus) -> Self {
        Self {
            engine_running: status.engine_running,
            system_proxy: status.system_proxy.enabled,
            tun: status.tun_enabled,
            mode: status.outbound_mode,
        }
    }

    fn engine_label(self) -> &'static str {
        if self.engine_running {
            "停止引擎"
        } else {
            "启动引擎"
        }
    }

    fn tooltip(self) -> String {
        let mode = match self.mode {
            OutboundMode::Rule => "规则",
            OutboundMode::Global => "全局",
            OutboundMode::Direct => "直连",
        };
        let engine = if self.engine_running {
            "运行中"
        } else {
            "已停止"
        };
        format!("Surge for Windows · {mode} · {engine}")
    }
}

struct TrayState {
    icon: TrayIcon,
    engine: MenuItem<Wry>,
    system_proxy: CheckMenuItem<Wry>,
    tun: CheckMenuItem<Wry>,
    modes: [CheckMenuItem<Wry>; 3],
    last: Mutex<Option<Presentation>>,
}

impl TrayState {
    fn update(&self, view: Presentation, force: bool) -> tauri::Result<()> {
        let mut last = self.last.lock();
        if !force && *last == Some(view) {
            return Ok(());
        }
        self.engine.set_text(view.engine_label())?;
        self.system_proxy.set_checked(view.system_proxy)?;
        self.tun.set_checked(view.tun)?;
        for (item, mode) in self.modes.iter().zip(MODES) {
            item.set_checked(view.mode == mode)?;
        }
        self.icon.set_tooltip(Some(view.tooltip()))?;
        *last = Some(view);
        Ok(())
    }
}

pub(crate) fn refresh(app: &AppHandle, status: &RuntimeStatus, force: bool) {
    let view = Presentation::from_status(status);
    let handle = app.clone();
    if let Err(error) = app.run_on_main_thread(move || {
        if let Some(tray) = handle.try_state::<TrayState>() {
            if let Err(error) = tray.update(view, force) {
                tracing::warn!(%error, "Failed to refresh the Surge tray menu");
            }
        }
    }) {
        tracing::warn!(%error, "Could not schedule the tray update");
    }
}

enum Action {
    Engine,
    Proxy,
    Tun,
    Mode(OutboundMode),
    Quit,
}

fn show_console(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        for result in [window.unminimize(), window.show(), window.set_focus()] {
            if let Err(error) = result {
                tracing::warn!(%error, "Could not restore the Surge console");
            }
        }
    }
}

async fn perform(app: AppHandle, action: Action) {
    let state = app.state::<AppState>();
    let Ok(operation) = state.operation().await else {
        return;
    };
    if matches!(action, Action::Quit) {
        state.mark_quitting();
        drop(operation);
        state.exit(&app, false).await;
        return;
    }
    let runtime = &state.runtime;
    let status = runtime.status().await;
    let result = match action {
        Action::Engine if status.engine_running => runtime.stop_engine().await,
        Action::Engine => runtime.start_engine().await,
        Action::Proxy => runtime.set_system_proxy(!status.system_proxy.enabled).await,
        Action::Tun => runtime.set_tun_enabled(!status.tun_enabled).await,
        Action::Mode(mode) => runtime.set_outbound_mode(mode).await,
        Action::Quit => unreachable!("quit handled before engine operations"),
    };
    if let Err(error) = &result {
        let message = runtime.redact_controller_secret(format!("托盘操作失败：{error:#}"));
        tracing::warn!("{message}");
        runtime.record_last_error(message);
    }
    state.refresh_after_command(&app, &result).await;
}

pub(crate) fn setup(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "打开 Surge 控制台", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let engine = MenuItem::with_id(app, "engine", "启动引擎", true, None::<&str>)?;
    let system_proxy = CheckMenuItem::with_id(app, "proxy", "系统代理", true, false, None::<&str>)?;
    let tun = CheckMenuItem::with_id(app, "tun", "增强模式 (WinTun)", true, false, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let modes = [
        CheckMenuItem::with_id(app, "rule", "规则模式", true, true, None::<&str>)?,
        CheckMenuItem::with_id(app, "global", "全局模式", true, false, None::<&str>)?,
        CheckMenuItem::with_id(app, "direct", "直连模式", true, false, None::<&str>)?,
    ];
    let sep3 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "退出并清理代理", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[
            &show,
            &sep1,
            &engine,
            &system_proxy,
            &tun,
            &sep2,
            &modes[0],
            &modes[1],
            &modes[2],
            &sep3,
            &quit,
        ],
    )?;
    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("Surge for Windows")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let action = match event.id.as_ref() {
                "show" => return show_console(app),
                "engine" => Action::Engine,
                "proxy" => Action::Proxy,
                "tun" => Action::Tun,
                "rule" => Action::Mode(OutboundMode::Rule),
                "global" => Action::Mode(OutboundMode::Global),
                "direct" => Action::Mode(OutboundMode::Direct),
                "quit" => Action::Quit,
                _ => return,
            };
            tauri::async_runtime::spawn(perform(app.clone(), action));
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_console(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let icon = builder.build(app)?;
    app.manage(TrayState {
        icon,
        engine,
        system_proxy,
        tun,
        modes,
        last: Mutex::new(None),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_labels_describe_the_engine_and_current_mode() {
        for (mode, text) in MODES.into_iter().zip(["规则", "全局", "直连"]) {
            let mut view = Presentation {
                engine_running: true,
                system_proxy: true,
                tun: false,
                mode,
            };
            assert_eq!(view.engine_label(), "停止引擎");
            assert_eq!(
                view.tooltip(),
                format!("Surge for Windows · {text} · 运行中")
            );
            assert_eq!(
                MODES
                    .iter()
                    .filter(|candidate| **candidate == view.mode)
                    .count(),
                1
            );
            view.engine_running = false;
            assert_eq!(view.engine_label(), "启动引擎");
            assert!(view.tooltip().ends_with("已停止"));
        }
    }
}

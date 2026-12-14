use anyhow::{Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct DesktopPreferences {
    close_to_tray: bool,
    pub start_minimized: bool,
    pub auto_start_engine: bool,
    pub auto_enable_system_proxy: bool,
    pub auto_sync_on_startup: bool,
    launch_at_login: bool,
    auto_check_updates: bool,
    pub telemetry_enabled: bool,
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            start_minimized: false,
            auto_start_engine: false,
            auto_enable_system_proxy: false,
            auto_sync_on_startup: false,
            launch_at_login: false,
            auto_check_updates: true,
            telemetry_enabled: false,
        }
    }
}

trait LoginStartup {
    fn enabled(&self) -> io::Result<Option<bool>>;
    fn set_enabled(&self, enabled: bool) -> io::Result<()>;
}

pub(crate) struct PreferencesStore {
    path: PathBuf,
    preferences: Mutex<DesktopPreferences>,
}

impl PreferencesStore {
    pub fn open(data_dir: &Path) -> Self {
        let path = data_dir.join("desktop-prefs.json");
        let preferences = read_preferences(&path)
            .map(|stored| stored.map_or_else(DesktopPreferences::default, |(_, prefs)| prefs))
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "Ignoring unreadable desktop preferences");
                DesktopPreferences::default()
            });
        Self {
            path,
            preferences: Mutex::new(preferences),
        }
    }

    pub fn should_hide_on_close(&self, is_quitting: bool) -> bool {
        !is_quitting && self.preferences.lock().close_to_tray
    }

    pub fn stored(&self) -> DesktopPreferences {
        *self.preferences.lock()
    }

    pub fn get(&self) -> Result<DesktopPreferences> {
        self.get_with(&SystemLoginStartup)
    }

    pub fn update(&self, prefs: DesktopPreferences) -> Result<DesktopPreferences> {
        self.update_with(&SystemLoginStartup, prefs)
    }

    fn get_with(&self, startup: &impl LoginStartup) -> Result<DesktopPreferences> {
        let current = self.preferences.lock();
        let mut prefs = *current;
        if let Some(enabled) = startup.enabled().context("无法读取 Windows 开机自启状态")?
        {
            prefs.launch_at_login = enabled;
        }
        Ok(prefs)
    }

    fn update_with(
        &self,
        startup: &impl LoginStartup,
        prefs: DesktopPreferences,
    ) -> Result<DesktopPreferences> {
        let mut current = self.preferences.lock();
        let change_login = startup
            .enabled()
            .context("无法读取 Windows 开机自启状态")?
            .is_some_and(|enabled| enabled != prefs.launch_at_login);
        let previous = read_preferences(&self.path)
            .context("无法读取原桌面偏好")?
            .map(|(bytes, _)| bytes);
        write_file(&self.path, &serde_json::to_vec_pretty(&prefs)?).context("无法保存桌面偏好")?;
        if change_login {
            if let Err(error) = startup.set_enabled(prefs.launch_at_login) {
                let restored = match previous {
                    Some(bytes) => write_file(&self.path, &bytes),
                    None => fs::remove_file(&self.path),
                };
                if let Err(rollback) = restored {
                    anyhow::bail!(
                        "无法更新 Windows 开机自启：{error}；恢复桌面偏好失败：{rollback}"
                    );
                }
                return Err(error).context("无法更新 Windows 开机自启");
            }
        }
        *current = prefs;
        Ok(prefs)
    }
}

fn read_preferences(path: &Path) -> io::Result<Option<(Vec<u8>, DesktopPreferences)>> {
    let result = match read_file(path) {
        Ok(Some(bytes)) => serde_json::from_slice(&bytes)
            .map(|prefs| Some((bytes, prefs)))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    };
    match result {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            fs::rename(
                path,
                path.with_extension(format!("json.corrupt.{timestamp}")),
            )?;
            tracing::warn!(%error, "Backed up corrupt desktop preferences");
            Ok(None)
        }
        result => result,
    }
}

fn read_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "桌面偏好路径必须是普通文件",
        ));
    }
    use std::io::Read;
    const LIMIT: usize = 16 * 1024;
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "桌面偏好超过体积上限",
        ));
    }
    Ok(Some(bytes))
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .context("桌面偏好目录不存在")
        .map_err(io::Error::other)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(bytes)?;
    temporary.persist(path)?;
    Ok(())
}

struct SystemLoginStartup;

#[cfg(windows)]
impl LoginStartup for SystemLoginStartup {
    fn enabled(&self) -> io::Result<Option<bool>> {
        use std::ffi::OsString;
        use winreg::{enums::HKEY_CURRENT_USER, RegKey};

        let result = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(RUN_KEY)
            .and_then(|key| key.get_value::<OsString, _>(RUN_VALUE));
        match result {
            Ok(value) => Ok(Some(!value.is_empty())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Some(false)),
            Err(error) => Err(error),
        }
    }

    fn set_enabled(&self, enabled: bool) -> io::Result<()> {
        use winreg::{
            enums::{HKEY_CURRENT_USER, KEY_SET_VALUE},
            RegKey,
        };

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enabled {
            let executable = std::env::current_exe()?;
            let (key, _) = hkcu.create_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)?;
            key.set_value(RUN_VALUE, &crate::windows_desktop::quoted_path(&executable))
        } else {
            let removal = hkcu
                .open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)
                .and_then(|key| key.delete_value(RUN_VALUE));
            match removal {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            }
        }
    }
}

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE: &str = "SurgeForWindows";

#[cfg(not(windows))]
impl LoginStartup for SystemLoginStartup {
    fn enabled(&self) -> io::Result<Option<bool>> {
        Ok(None)
    }
    fn set_enabled(&self, _enabled: bool) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    struct FakeStartup {
        enabled: Cell<bool>,
        fail: bool,
    }

    impl LoginStartup for FakeStartup {
        fn enabled(&self) -> io::Result<Option<bool>> {
            Ok(Some(self.enabled.get()))
        }
        fn set_enabled(&self, enabled: bool) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test failure",
                ));
            }
            self.enabled.set(enabled);
            Ok(())
        }
    }

    #[test]
    fn preferences_recover_from_corruption_and_follow_login_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("desktop-prefs.json");
        fs::write(&path, b"{").unwrap();
        let store = PreferencesStore::open(directory.path());
        let startup = FakeStartup::default();
        assert_eq!(
            store.get_with(&startup).unwrap(),
            DesktopPreferences::default()
        );
        let prefs = DesktopPreferences {
            close_to_tray: false,
            start_minimized: true,
            auto_start_engine: true,
            auto_enable_system_proxy: true,
            auto_sync_on_startup: true,
            launch_at_login: true,
            auto_check_updates: false,
            telemetry_enabled: true,
        };
        assert_eq!(store.update_with(&startup, prefs).unwrap(), prefs);
        assert!(startup.enabled.get());
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            saved,
            serde_json::json!({
                "closeToTray": false, "startMinimized": true, "autoStartEngine": true,
                "launchAtLogin": true, "autoCheckUpdates": false,
                "autoEnableSystemProxy": true, "autoSyncOnStartup": true,
                "telemetryEnabled": true
            })
        );
        let reopened = PreferencesStore::open(directory.path());
        assert!(!reopened.should_hide_on_close(false));
        assert_eq!(reopened.get_with(&startup).unwrap(), prefs);
        startup.enabled.set(false);
        assert!(!reopened.get_with(&startup).unwrap().launch_at_login);
    }

    #[test]
    fn oversized_preferences_are_backed_up_and_can_be_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("desktop-prefs.json");
        let original = vec![b'x'; 17 * 1024];
        fs::write(&path, &original).unwrap();
        let store = PreferencesStore::open(directory.path());
        assert_eq!(store.stored(), DesktopPreferences::default());
        let backup = fs::read_dir(directory.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(backup
            .file_name()
            .to_string_lossy()
            .starts_with("desktop-prefs.json.corrupt."));
        assert_eq!(fs::read(backup.path()).unwrap(), original);
        store
            .update_with(&FakeStartup::default(), DesktopPreferences::default())
            .unwrap();
        assert!(path.is_file());
    }

    #[test]
    fn unsuccessful_login_change_rolls_back_file_and_in_memory_preferences() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("desktop-prefs.json");
        let bytes = b"{ \"closeToTray\": true }";
        fs::write(&path, bytes).unwrap();
        let store = PreferencesStore::open(directory.path());
        let startup = FakeStartup {
            fail: true,
            ..FakeStartup::default()
        };
        let prefs = DesktopPreferences {
            launch_at_login: true,
            close_to_tray: false,
            ..DesktopPreferences::default()
        };
        assert!(store.update_with(&startup, prefs).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert!(store.should_hide_on_close(false));
        assert!(!store.should_hide_on_close(true));
        assert!(!startup.enabled.get());
    }

    #[test]
    fn telemetry_defaults_false_and_legacy_json_deserializes_with_false() {
        assert!(!DesktopPreferences::default().telemetry_enabled);

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("desktop-prefs.json");
        fs::write(
            &path,
            br#"{ "closeToTray": false, "autoCheckUpdates": false }"#,
        )
        .unwrap();
        let store = PreferencesStore::open(directory.path());
        let loaded = store.stored();
        assert!(!loaded.close_to_tray);
        assert!(!loaded.auto_check_updates);
        assert!(!loaded.telemetry_enabled);
    }
}

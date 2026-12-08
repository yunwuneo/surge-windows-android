use anyhow::{bail, Context, Result};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, SetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANCELLED,
    },
    System::{
        Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE},
        Threading::CreateMutexW,
    },
    UI::{
        Shell::ShellExecuteW,
        WindowsAndMessaging::{
            FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOWNORMAL,
        },
    },
};

const INSTANCE_NAME: &str = r"Local\SurgeForWindows.SingleInstance";
const WINDOW_TITLE: &str = "Surge for Windows";
const HANDOFF_ARGUMENT: &str = "--wait-for-surge-instance";

pub(crate) fn is_handoff() -> bool {
    std::env::args_os()
        .skip(1)
        .any(|arg| arg == HANDOFF_ARGUMENT)
}

pub(crate) fn acquire_instance() -> io::Result<Option<OwnedHandle>> {
    let handoff = is_handoff();
    let deadline = Instant::now() + Duration::from_secs(20);
    let name = wide(OsStr::new(INSTANCE_NAME));
    loop {
        match try_create_instance_mutex(&name) {
            Ok(Some(handle)) => return Ok(Some(handle)),
            Ok(None) if handoff && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => {
                restore_existing_window();
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
}

fn try_create_instance_mutex(name: &[u16]) -> io::Result<Option<OwnedHandle>> {
    let (raw, error) = unsafe {
        SetLastError(0);
        let raw = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        (raw, GetLastError())
    };
    if raw.is_null() {
        // A medium-integrity launch may be unable to open a mutex created after UAC.
        if error == ERROR_ACCESS_DENIED {
            return Ok(None);
        }
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok((error != ERROR_ALREADY_EXISTS).then_some(handle))
}

fn restore_existing_window() {
    let title = wide(OsStr::new(WINDOW_TITLE));
    unsafe {
        let window = FindWindowW(std::ptr::null(), title.as_ptr());
        if !window.is_null() {
            ShowWindow(window, SW_RESTORE);
            SetForegroundWindow(window);
        }
    }
}

pub(crate) async fn relaunch() -> Result<()> {
    tokio::task::spawn_blocking(|| {
        let executable = std::env::current_exe().context("无法定位当前 Surge 程序")?;
        run_as_admin(&executable, Some(OsStr::new(HANDOFF_ARGUMENT)))
    })
    .await?
}

struct ShellApartment;

impl ShellApartment {
    fn initialize() -> Result<Self> {
        let result = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        if result < 0 {
            bail!("Could not initialize COM for ShellExecuteW (HRESULT {result:#010x}).");
        }
        Ok(Self)
    }
}

impl Drop for ShellApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

pub(crate) fn run_as_admin(program: &Path, arguments: Option<&OsStr>) -> Result<()> {
    let (result, error) = shell_execute("runas", program, arguments)?;
    check_shell_result(result, error)
}

pub(crate) fn open_directory(path: &Path) -> Result<()> {
    let (result, error) = shell_execute("open", path, None)?;
    if result <= 32 {
        bail!("Could not open the data directory (Shell error {result}, Windows error {error}).");
    }
    Ok(())
}

fn shell_execute(verb: &str, program: &Path, arguments: Option<&OsStr>) -> Result<(isize, u32)> {
    let _apartment = ShellApartment::initialize()?;
    let verb = wide(OsStr::new(verb));
    let program = wide(program.as_os_str());
    let arguments = arguments.map(wide);
    let (result, error) = unsafe {
        SetLastError(0);
        let result = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            program.as_ptr(),
            arguments
                .as_ref()
                .map_or(std::ptr::null(), |value| value.as_ptr()),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        (result as isize, GetLastError())
    };
    Ok((result, error))
}

fn check_shell_result(result: isize, error: u32) -> Result<()> {
    if result > 32 {
        return Ok(());
    }
    if error == ERROR_CANCELLED {
        bail!("已取消 Windows 管理员授权。");
    }
    if error == ERROR_ACCESS_DENIED || result == 5 {
        bail!("Windows 管理员授权已取消或被拒绝。");
    }
    if error == 0 {
        bail!("无法以管理员身份启动程序（Windows Shell 错误 {result}）。");
    }
    Err(io::Error::from_raw_os_error(error as i32)).context("无法以管理员身份启动程序")
}

pub(crate) fn quoted_path(path: &Path) -> OsString {
    let mut quoted = OsString::from("\"");
    quoted.push(path);
    quoted.push("\"");
    quoted
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_isolated_instance_mutex_blocks_duplicates_until_its_handle_is_released() {
        let name = wide(OsStr::new(&format!(
            r"Local\SurgeForWindows.SingleInstance.Test.{}",
            std::process::id()
        )));
        let first = try_create_instance_mutex(&name).unwrap().unwrap();
        assert!(try_create_instance_mutex(&name).unwrap().is_none());
        drop(first);
        assert!(try_create_instance_mutex(&name).unwrap().is_some());
    }

    #[test]
    fn startup_command_quotes_the_entire_unicode_path() {
        let path = Path::new(r"C:\Surge 代理\surge-windows-app.exe");
        assert_eq!(
            quoted_path(path),
            r#""C:\Surge 代理\surge-windows-app.exe""#
        );
    }

    #[test]
    fn shell_result_reports_cancellation_and_legacy_failure() {
        assert!(check_shell_result(33, 0).is_ok());
        assert!(check_shell_result(5, ERROR_CANCELLED)
            .unwrap_err()
            .to_string()
            .contains("已取消"));
        assert!(check_shell_result(31, 0)
            .unwrap_err()
            .to_string()
            .contains("31"));
    }
}

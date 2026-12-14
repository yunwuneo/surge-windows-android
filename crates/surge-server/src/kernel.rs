#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::ptr;

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

pub(crate) const VERSION: &str = "1.14.7";

// Digests of the executables extracted from the official Linux release archives.
const AMD64_SHA256: &str = "9e78e52b356858f8175d60277010067b0962c85d80b07a9e641e9653153c3649";
const ARM64_SHA256: &str = "d631772a3b383482d1cf93aaf102863f322810260b792cd3e46e8f28c51bf846";

/// Keep the returned file open while spawning the kernel directly via `/proc/self/fd/{fd}`.
/// The descriptor prevents path replacement. The file's owner and filesystem must be trusted
/// to keep its contents and permissions stable until execution.
pub(crate) fn verified_kernel(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "sing-box path must be absolute");
    let expected_sha256 = match std::env::consts::ARCH {
        "x86_64" if cfg!(all(target_pointer_width = "64", target_endian = "little")) => {
            AMD64_SHA256
        }
        "aarch64" if cfg!(all(target_pointer_width = "64", target_endian = "little")) => {
            ARM64_SHA256
        }
        arch => bail!("official sing-box {VERSION} is not pinned for Linux {arch}"),
    };

    // Inspect the inode without opening a device or blocking on a FIFO.
    let inode = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open sing-box at {}", path.display()))?;
    let metadata = inode.metadata().context("inspect sing-box metadata")?;
    ensure!(metadata.is_file(), "sing-box must be a regular file");
    // SAFETY: geteuid takes no arguments and always returns the current effective UID.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        metadata.uid() == 0 || metadata.uid() == euid,
        "sing-box must be owned by root or the current user"
    );
    ensure!(
        metadata.mode() & 0o6022 == 0,
        "sing-box must have neither set-ID bits nor group/other write permission"
    );

    let fd_path = format!("/proc/self/fd/{}", inode.as_raw_fd());
    let access_path = CString::new(fd_path.as_str())?;
    // SAFETY: access_path is a live NUL-terminated string and faccessat does not retain it.
    let access = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            access_path.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        )
    };
    if access != 0 {
        return Err(io::Error::last_os_error()).context("sing-box must be executable");
    }
    let mut file = File::open(fd_path).context("open sing-box for hashing via its descriptor")?;
    reject_file_capabilities(&file)?;

    let mut sha256 = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .context("read sing-box for hashing")?;
        if count == 0 {
            break;
        }
        sha256.update(&buffer[..count]);
    }
    let actual_sha256: String = sha256
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    ensure!(
        actual_sha256 == expected_sha256,
        "sing-box SHA-256 does not match official {VERSION} for Linux {}",
        std::env::consts::ARCH
    );
    let verified_metadata = file.metadata().context("recheck sing-box metadata")?;
    ensure!(
        (metadata.ctime(), metadata.ctime_nsec())
            == (verified_metadata.ctime(), verified_metadata.ctime_nsec()),
        "sing-box changed during verification"
    );
    file.rewind().context("rewind verified sing-box file")?;
    Ok(file)
}

fn reject_file_capabilities(file: &File) -> Result<()> {
    // SAFETY: the descriptor and attribute name are valid. A zero length queries the size.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            ptr::null_mut(),
            0,
        )
    };
    ensure!(size < 0, "sing-box must not have Linux file capabilities");
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(()),
        _ => Err(error).context("check sing-box file capabilities"),
    }
}

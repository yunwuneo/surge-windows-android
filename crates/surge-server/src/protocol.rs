use crate::state::MAX_PROFILE;
use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    mem::{size_of, MaybeUninit},
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};

// A JSON string can represent a single input byte with a six-byte escape.
const MAX_REQUEST: usize = 6 * MAX_PROFILE + 1024;
const MAX_REPLY: usize = 8192;
const FRAME_TIMEOUT: Duration = Duration::from_secs(2);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Status,
    Import { profile: String },
    Validate { profile: String },
    Rollback,
    Tun { enabled: bool },
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Status {
    pub(crate) running: bool,
    pub(crate) configured: bool,
    pub(crate) tun_enabled: bool,
    pub(crate) tun_configured: bool,
    pub(crate) can_rollback: bool,
    pub(crate) kernel_version: String,
    pub(crate) kernel_pid: Option<u32>,
    pub(crate) last_error: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Reply {
    Status { status: Status },
    Error { message: String },
    Ok { warnings: Vec<String> },
}

pub(crate) fn authorize(stream: &UnixStream) -> Result<()> {
    let uid = peer_uid(stream)?;
    ensure!(
        uid == 0 || uid == unsafe { libc::geteuid() },
        "Unauthorized control peer"
    );
    Ok(())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = MaybeUninit::<libc::ucred>::uninit();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete Unix peer credentials",
        ));
    }
    Ok(unsafe { credentials.assume_init() }.uid)
}

pub(crate) fn receive(stream: &UnixStream) -> Result<Request> {
    let request = read_frame(stream, MAX_REQUEST, FRAME_TIMEOUT)?;
    if let Request::Import { profile } | Request::Validate { profile } = &request {
        ensure!(
            profile.len() <= MAX_PROFILE,
            "The profile exceeds the size limit"
        );
    }
    Ok(request)
}

pub(crate) fn respond(stream: &UnixStream, reply: &Reply) -> Result<()> {
    write_frame(stream, reply, MAX_REPLY, FRAME_TIMEOUT)
}

pub(crate) fn call(path: &Path, request: &Request) -> Result<Reply> {
    let stream = UnixStream::connect(path)
        .context("Could not connect to the surge-server control socket")?;
    exchange(&stream, request)
}

pub(crate) fn call_if_reachable(path: &Path, request: &Request) -> Result<Option<Reply>> {
    let stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(error).context("Could not connect to the surge-server control socket");
        }
    };
    exchange(&stream, request).map(Some)
}

fn exchange(stream: &UnixStream, request: &Request) -> Result<Reply> {
    write_frame(stream, request, MAX_REQUEST, FRAME_TIMEOUT)?;
    read_frame(stream, MAX_REPLY, COMMAND_TIMEOUT).context("Could not read the daemon reply")
}

fn read_frame<T: DeserializeOwned>(
    stream: &UnixStream,
    max: usize,
    timeout: Duration,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    let mut len = [0; 4];
    read_exact(stream, &mut len, deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!((1..=max).contains(&len), "Invalid control message length");
    let mut body = vec![0; len];
    read_exact(stream, &mut body, deadline)?;
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("Invalid control message"))
}

fn write_frame(
    mut stream: &UnixStream,
    message: &impl Serialize,
    max: usize,
    timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(
        (1..=max).contains(&body.len()),
        "Invalid control message length"
    );
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    let deadline = Instant::now() + timeout;
    let mut pending = frame.as_slice();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(pending) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(written) => pending = &pending[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn read_exact(
    mut stream: &UnixStream,
    mut pending: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !pending.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(pending) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(read) => pending = &mut pending[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_client_paths() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let invalid =
            serde_json::json!({"command": "import", "profile": "[Rule]", "path": "/tmp/x"});
        write_frame(&sender, &invalid, MAX_REQUEST, FRAME_TIMEOUT).unwrap();
        assert!(receive(&receiver).is_err());
    }

    #[test]
    fn rejects_oversized_frame_before_reading_payload() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender
            .write_all(&((MAX_REQUEST + 1) as u32).to_be_bytes())
            .unwrap();
        assert!(receive(&receiver).is_err());
    }

    #[test]
    fn call_if_reachable_returns_none_for_missing_or_stale_socket() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("control.sock");
        assert!(call_if_reachable(&socket, &Request::Status)
            .unwrap()
            .is_none());

        // Bind then drop without unlinking to leave a stale socket (as after SIGKILL).
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        drop(listener);
        assert!(socket.exists());
        assert!(call_if_reachable(&socket, &Request::Status)
            .unwrap()
            .is_none());
    }
}

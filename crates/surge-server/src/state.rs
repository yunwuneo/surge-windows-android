use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub(crate) const MAX_PROFILE: usize = 1024 * 1024;
const MAX_SNAPSHOT: usize = 6 * MAX_PROFILE + 1024;
const SNAPSHOT_FORMAT: u32 = 1;
const SLOTS: [&str; 2] = ["snapshot-0.json", "snapshot-1.json"];

pub(crate) fn read_bounded(reader: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take((max + 1) as u64).read_to_end(&mut data)?;
    ensure!(data.len() <= max, "Input exceeds the size limit");
    Ok(data)
}

pub(crate) struct Directory {
    file: File,
    owner: u32,
    group: u32,
}

impl Directory {
    pub(crate) fn open(
        path: &Path,
        create: bool,
        private: bool,
        allow_root: bool,
    ) -> Result<Option<Self>> {
        if create {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error).context("Could not create the service directory"),
            }
        }
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
            Err(error) => return Err(error).context("Could not open the service directory"),
        };
        let meta = file.metadata()?;
        let uid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == uid || (allow_root && uid == 0),
            "Unexpected service directory owner"
        );
        let forbidden = if private { 0o077 } else { 0o022 };
        ensure!(
            meta.mode() & forbidden == 0,
            "Unsafe service directory permissions"
        );
        Ok(Some(Self {
            file,
            owner: meta.uid(),
            group: meta.gid(),
        }))
    }

    pub(crate) fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    pub(crate) fn lock(&self, name: &str) -> Result<File> {
        let path = self.fd_path().join(name);
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let lock = match options.clone().create_new(true).open(&path) {
            Ok(file) => {
                self.set_owner(&file)?;
                file
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => options.open(&path)?,
            Err(error) => return Err(error.into()),
        };
        self.verify_file(&lock)?;
        let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                anyhow::bail!(
                    "Service state or control socket is already in use; stop the daemon first"
                );
            }
            return Err(error).context("Could not lock the service directory");
        }
        Ok(lock)
    }

    fn verify_file(&self, file: &File) -> Result<()> {
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == self.owner && meta.mode() & 0o077 == 0,
            "Unsafe service file type, owner or permissions"
        );
        Ok(())
    }

    fn set_owner(&self, file: &File) -> Result<()> {
        if unsafe { libc::geteuid() } != self.owner {
            let rc = unsafe { libc::fchown(file.as_raw_fd(), self.owner, self.group) };
            if rc != 0 {
                return Err(io::Error::last_os_error())
                    .context("Could not preserve the service file owner");
            }
        }
        Ok(())
    }

    fn read_slot(&self, slot: usize) -> Result<Option<Stored>> {
        let path = self.fd_path().join(SLOTS[slot]);
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        self.verify_file(&file)?;
        let disk: DiskSnapshot = serde_json::from_slice(&read_bounded(file, MAX_SNAPSHOT)?)?;
        ensure!(disk.format == SNAPSHOT_FORMAT, "Invalid snapshot format");
        ensure!(disk.snapshot.revision > 0, "Invalid snapshot revision");
        ensure!(
            disk.snapshot.profile.len() <= MAX_PROFILE,
            "Invalid snapshot size"
        );
        ensure!(
            disk.snapshot.checksum()? == disk.checksum,
            "Invalid snapshot checksum"
        );
        Ok(Some(Stored {
            slot,
            snapshot: disk.snapshot,
        }))
    }

    pub(crate) fn load(&self) -> History {
        let mut history = History::default();
        for slot in 0..SLOTS.len() {
            match self.read_slot(slot) {
                Ok(Some(stored)) => {
                    if history
                        .active
                        .as_ref()
                        .is_some_and(|current| current.snapshot.revision > stored.snapshot.revision)
                    {
                        history.previous = Some(stored);
                    } else {
                        history.previous = history.active.replace(stored);
                    }
                }
                Ok(None) => (),
                Err(_) => history.damaged = true,
            }
        }
        if let (Some(active), Some(previous)) = (&history.active, &history.previous) {
            if active.snapshot.revision == previous.snapshot.revision
                && active.snapshot != previous.snapshot
            {
                return History {
                    damaged: true,
                    ..History::default()
                };
            }
        }
        history
    }

    pub(crate) fn save(&self, stored: &Stored) -> Result<()> {
        let mut file = tempfile::Builder::new()
            .prefix(".snapshot-")
            .tempfile_in(self.fd_path())?;
        self.set_owner(file.as_file())?;
        let disk = DiskSnapshot {
            format: SNAPSHOT_FORMAT,
            checksum: stored.snapshot.checksum()?,
            snapshot: stored.snapshot.clone(),
        };
        serde_json::to_writer(file.as_file_mut(), &disk)?;
        file.as_file_mut().flush()?;
        file.as_file().sync_all()?;
        self.file.sync_all()?;
        file.persist(self.fd_path().join(SLOTS[stored.slot]))
            .map_err(|error| error.error)?;
        // The rename is the commit point. Keep the running process in sync with
        // the visible snapshot even if directory durability cannot be confirmed.
        if self.file.sync_all().is_err() {
            eprintln!("surge-server: could not synchronize the committed snapshot directory");
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    revision: u64,
    pub(crate) profile: String,
    pub(crate) tun_enabled: bool,
}

impl Snapshot {
    fn checksum(&self) -> Result<String> {
        Ok(Sha256::digest(serde_json::to_vec(self)?)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiskSnapshot {
    format: u32,
    checksum: String,
    snapshot: Snapshot,
}

#[derive(Clone)]
pub(crate) struct Stored {
    slot: usize,
    pub(crate) snapshot: Snapshot,
}

#[derive(Default)]
pub(crate) struct History {
    pub(crate) active: Option<Stored>,
    pub(crate) previous: Option<Stored>,
    pub(crate) damaged: bool,
}

impl History {
    pub(crate) fn ensure_backup(&mut self, directory: &Directory) -> Result<()> {
        if self.previous.is_none() {
            if let Some(active) = &self.active {
                let backup = Stored {
                    slot: 1 - active.slot,
                    snapshot: active.snapshot.clone(),
                };
                directory.save(&backup)?;
                self.previous = Some(backup);
            }
        }
        Ok(())
    }

    pub(crate) fn next(&self, profile: String, tun_enabled: bool) -> Result<Stored> {
        let (slot, revision) = match &self.active {
            Some(active) => (
                1 - active.slot,
                active
                    .snapshot
                    .revision
                    .checked_add(1)
                    .context("Snapshot revision exhausted")?,
            ),
            None => (0, 1),
        };
        Ok(Stored {
            slot,
            snapshot: Snapshot {
                revision,
                profile,
                tun_enabled,
            },
        })
    }

    pub(crate) fn commit(&mut self, next: Stored) {
        self.previous = self.active.replace(next);
        self.damaged = false;
    }

    pub(crate) fn backup(&self) -> Option<&Stored> {
        let previous = self.previous.as_ref()?;
        let exists = self.active.as_ref().is_some_and(|active| {
            active.snapshot.profile != previous.snapshot.profile
                || active.snapshot.tun_enabled != previous.snapshot.tun_enabled
        });
        exists.then_some(previous)
    }

    /// Persist monotonically increasing revisions to disable TUN in both slots without
    /// ever producing two slots with the same revision and differing contents.
    pub(crate) fn disable_tun(&mut self, directory: &Directory) -> Result<()> {
        let Some(active) = self.active.clone() else {
            return Ok(());
        };
        let profile = active.snapshot.profile;
        if active.snapshot.tun_enabled {
            let next = self.next(profile.clone(), false)?;
            directory
                .save(&next)
                .context("Could not disable TUN in the active snapshot")?;
            self.commit(next);
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|stored| stored.snapshot.tun_enabled)
        {
            let next = self.next(profile, false)?;
            directory
                .save(&next)
                .context("Could not disable TUN in the backup snapshot")?;
            self.commit(next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn corrupt_newer_snapshot_falls_back_to_older_slot() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Directory::open(&temp.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let mut history = History::default();
        let first = history.next("first".to_owned(), false).unwrap();
        dir.save(&first).unwrap();
        history.commit(first);
        let second = history.next("second".to_owned(), true).unwrap();
        dir.save(&second).unwrap();
        assert!(dir.load().active.unwrap().snapshot.tun_enabled);

        let path = dir.fd_path().join(SLOTS[second.slot]);
        let original = fs::read_to_string(&path).unwrap();
        fs::write(path, original.replace("second", "edited")).unwrap();
        let loaded = dir.load();
        assert!(loaded.damaged);
        assert_eq!(loaded.active.unwrap().snapshot.profile, "first");
    }

    #[test]
    fn locks_are_exclusive_until_the_holder_closes() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Directory::open(&temp.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let lock = dir.lock("service.lock").unwrap();
        assert!(dir.lock("service.lock").is_err());
        drop(lock);
        assert!(dir.lock("service.lock").is_ok());
    }

    #[test]
    fn initial_commit_has_an_independent_backup_without_a_rollback_version() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Directory::open(&temp.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let mut history = History::default();
        let first = history.next("first".to_owned(), false).unwrap();
        dir.save(&first).unwrap();
        history.commit(first);
        history.ensure_backup(&dir).unwrap();
        assert!(history.backup().is_none());
        fs::write(dir.fd_path().join(SLOTS[0]), "invalid").unwrap();
        let loaded = dir.load();
        assert!(loaded.damaged);
        assert_eq!(loaded.active.unwrap().snapshot.profile, "first");
    }

    #[test]
    fn disable_tun_advances_revisions_without_same_revision_conflict() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Directory::open(&temp.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let mut history = History::default();
        let first = history.next("profile-a".to_owned(), true).unwrap();
        dir.save(&first).unwrap();
        history.commit(first);
        // Both slots now hold revision 1 with tun_enabled = true.
        history.ensure_backup(&dir).unwrap();

        // Simulate crash after writing only the first monotonic disable step (rev 2).
        let partial = dir.load();
        let step1 = partial
            .next(
                partial.active.as_ref().unwrap().snapshot.profile.clone(),
                false,
            )
            .unwrap();
        dir.save(&step1).unwrap();
        let after_partial = dir.load();
        assert!(!after_partial.damaged);
        let partial_active = after_partial.active.as_ref().unwrap();
        assert_eq!(partial_active.snapshot.revision, 2);
        assert!(!partial_active.snapshot.tun_enabled);
        assert_eq!(
            after_partial.previous.as_ref().unwrap().snapshot.revision,
            1
        );
        assert!(
            after_partial
                .previous
                .as_ref()
                .unwrap()
                .snapshot
                .tun_enabled
        );

        // Full disable_tun starting from identical-revision TUN-enabled slots.
        let temp2 = tempfile::tempdir().unwrap();
        let dir2 = Directory::open(&temp2.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let mut history2 = History::default();
        let initial = history2.next("profile-b".to_owned(), true).unwrap();
        dir2.save(&initial).unwrap();
        history2.commit(initial);
        history2.ensure_backup(&dir2).unwrap();

        let mut loaded = dir2.load();
        loaded.disable_tun(&dir2).unwrap();
        let final_state = dir2.load();
        assert!(!final_state.damaged);
        let active = final_state.active.as_ref().unwrap();
        let previous = final_state.previous.as_ref().unwrap();
        assert_eq!(active.snapshot.profile, "profile-b");
        assert!(!active.snapshot.tun_enabled);
        assert!(!previous.snapshot.tun_enabled);
        assert!(active.snapshot.revision > previous.snapshot.revision);
        assert_eq!(active.snapshot.revision, 3);
        assert_eq!(previous.snapshot.revision, 2);
        assert!(final_state.backup().is_none());
    }

    #[test]
    fn disable_tun_clears_tun_enabled_previous_slot_when_active_has_tun_off() {
        let temp = tempfile::tempdir().unwrap();
        let dir = Directory::open(&temp.path().join("state"), true, true, false)
            .unwrap()
            .unwrap();
        let mut history = History::default();
        let rev1 = history.next("old".to_owned(), true).unwrap();
        dir.save(&rev1).unwrap();
        history.commit(rev1);
        let rev2 = history.next("current".to_owned(), false).unwrap();
        dir.save(&rev2).unwrap();
        history.commit(rev2);

        let mut loaded = dir.load();
        loaded.disable_tun(&dir).unwrap();
        let final_state = dir.load();
        assert!(!final_state.damaged);
        let active = final_state.active.as_ref().unwrap();
        let previous = final_state.previous.as_ref().unwrap();
        assert_eq!(active.snapshot.profile, "current");
        assert!(!active.snapshot.tun_enabled);
        assert!(!previous.snapshot.tun_enabled);
        assert_eq!(active.snapshot.revision, 3);
        assert_eq!(previous.snapshot.revision, 2);
    }
}

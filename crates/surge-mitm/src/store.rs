use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fs, io,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::LazyLock,
};

const MAX_KEYS: usize = 1_024;
const MAX_VALUE: usize = 64 * 1024;
const MAX_STORE: usize = 4 * 1024 * 1024;
const MAX_LOGS: usize = 500;
pub(crate) const MAX_LOG_TEXT: usize = 2 * 1024;

type FileRestriction = Box<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistentStoreEntrySummary {
    pub key: String,
    pub value_preview: String,
    pub value_bytes: usize,
}

pub struct PersistentStore {
    path: PathBuf,
    recovery_warning: Option<String>,
    backup_failed: bool,
    entries: Mutex<BTreeMap<String, String>>,
    restrict_file: Option<FileRestriction>,
}

impl PersistentStore {
    pub fn open(data_dir: &Path) -> io::Result<Self> {
        Self::open_inner(data_dir, None)
    }

    pub fn open_with_file_restriction(
        data_dir: &Path,
        restrict_file: impl Fn(&Path) -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::open_inner(data_dir, Some(Box::new(restrict_file)))
    }

    fn open_inner(data_dir: &Path, restrict_file: Option<FileRestriction>) -> io::Result<Self> {
        let path = data_dir.join("mitm/persistent-store.json");
        let mut recovery_warning = None;
        let mut backup_failed = false;
        let entries = match fs::File::open(&path) {
            Ok(file) => {
                if let Some(restrict) = &restrict_file {
                    restrict(&path)?;
                }
                let mut bytes = Vec::new();
                file.take(MAX_STORE as u64 + 1).read_to_end(&mut bytes)?;
                match Self::decode(&bytes) {
                    Ok(entries) => entries,
                    Err(reason) => {
                        let timestamp = Utc::now().format("%Y%m%dT%H%M%S%.9fZ");
                        let backup = path.with_extension(format!("json.corrupt.{timestamp}"));
                        recovery_warning = Some(match fs::rename(&path, &backup) {
                            Ok(()) => format!(
                                "{reason}. Backed up as {}",
                                backup.file_name().unwrap().to_string_lossy()
                            ),
                            Err(error) => {
                                backup_failed = true;
                                format!("{reason}. Could not back up the persistent store: {error}")
                            }
                        });
                        BTreeMap::new()
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            recovery_warning,
            backup_failed,
            entries: Mutex::new(entries),
            restrict_file,
        })
    }

    fn decode(bytes: &[u8]) -> Result<BTreeMap<String, String>, &'static str> {
        if bytes.len() > MAX_STORE {
            return Err("Persistent store exceeds its size limit");
        }
        let entries: BTreeMap<String, String> =
            serde_json::from_slice(bytes).map_err(|_| "Invalid persistent store")?;
        if entries.len() > MAX_KEYS || entries.values().any(|value| value.len() > MAX_VALUE) {
            return Err("Persistent store exceeds its entry limits");
        }
        Ok(entries)
    }

    pub fn recovery_warning(&self) -> Option<&str> {
        self.recovery_warning.as_deref()
    }

    pub fn read(&self, key: &str) -> Option<String> {
        self.entries.lock().get(key).cloned()
    }

    pub fn write(&self, value: &str, key: &str) -> bool {
        if value.len() > MAX_VALUE || key.len() > MAX_STORE {
            return false;
        }
        let mut entries = self.entries.lock();
        if entries.len() >= MAX_KEYS && !entries.contains_key(key) {
            return false;
        }
        let mut next = entries.clone();
        next.insert(key.to_owned(), value.to_owned());
        if self.persist(&next).is_err() {
            return false;
        }
        *entries = next;
        true
    }

    pub fn list_entries(&self) -> Vec<PersistentStoreEntrySummary> {
        self.entries
            .lock()
            .iter()
            .map(|(key, value)| PersistentStoreEntrySummary {
                key: key.clone(),
                value_preview: "<redacted>".into(),
                value_bytes: value.len(),
            })
            .collect()
    }

    pub fn delete(&self, key: &str) -> io::Result<bool> {
        let mut entries = self.entries.lock();
        if !entries.contains_key(key) {
            return Ok(false);
        }
        let mut next = entries.clone();
        next.remove(key);
        self.persist(&next)?;
        *entries = next;
        Ok(true)
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut entries = self.entries.lock();
        let next = BTreeMap::new();
        self.persist(&next)?;
        *entries = next;
        Ok(())
    }

    fn persist(&self, entries: &BTreeMap<String, String>) -> io::Result<()> {
        if self.backup_failed {
            return Err(io::Error::other(
                "The corrupt persistent store could not be backed up",
            ));
        }
        let bytes = serde_json::to_vec(entries)?;
        if bytes.len() > MAX_STORE {
            return Err(io::Error::other("Persistent store exceeds its size limit"));
        }
        let parent = self.path.parent().expect("persistent store directory");
        fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        if let Some(restrict) = &self.restrict_file {
            restrict(file.path())?;
        }
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(&self.path).map_err(|error| error.error)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptHookKind {
    HttpRequest,
    HttpResponse,
    Cron,
    Event,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptRunOutcome {
    Ok,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptNotificationRecord {
    pub title: String,
    pub subtitle: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptLogEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub script_name: String,
    pub hook: ScriptHookKind,
    pub outcome: ScriptRunOutcome,
    pub duration_ms: u64,
    pub request_id: Option<String>,
    pub sanitized_url: Option<String>,
    pub modified: bool,
    pub modification_summary: Option<String>,
    pub console_lines: Vec<String>,
    pub notifications: Vec<ScriptNotificationRecord>,
    pub error_message: Option<String>,
}

impl ScriptLogEntry {
    pub(crate) fn redact_and_limit(&mut self, secrets: &[String]) {
        let mut remaining = MAX_LOG_TEXT;
        let mut clean = |value: &mut String, known: &[String]| {
            *value = redact_log_text(value, known);
            value.truncate(value.floor_char_boundary(remaining.min(value.len())));
            remaining -= value.len();
        };
        clean(&mut self.id, &[]);
        clean(&mut self.script_name, &[]);
        if let Some(request_id) = &mut self.request_id {
            clean(request_id, &[]);
        }
        for field in [
            &mut self.sanitized_url,
            &mut self.modification_summary,
            &mut self.error_message,
        ]
        .into_iter()
        .flatten()
        {
            clean(field, secrets);
        }
        for line in &mut self.console_lines {
            clean(line, secrets);
        }
        self.console_lines.retain(|line| !line.is_empty());
        for notification in &mut self.notifications {
            clean(&mut notification.title, secrets);
            if let Some(subtitle) = &mut notification.subtitle {
                clean(subtitle, secrets);
            }
            clean(&mut notification.body, secrets);
        }
        self.notifications.retain(|notification| {
            !notification.title.is_empty()
                || !notification.body.is_empty()
                || notification
                    .subtitle
                    .as_ref()
                    .is_some_and(|value| !value.is_empty())
        });
    }
}

pub(crate) fn redact_log_text(value: &str, secrets: &[String]) -> String {
    static HEADERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?im)\b(proxy-authorization|authorization|set-cookie|cookie)["']?\s*[:=]\s*[^\r\n]*"#)
            .expect("sensitive header pattern")
    });
    static BEARER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)\bbearer\s+[^\s"',;<>]+"#).expect("bearer pattern"));
    static URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>]+"#).expect("URL pattern"));
    static QUERY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)([?&][^=\s"'<>?&#]+)=([^&\s"'<>#]+)"#).expect("query pattern")
    });
    let mut clean = value.to_owned();
    for secret in secrets {
        if !secret.is_empty() && clean.contains(secret) {
            // Drop the entire field so overlapping values cannot disclose a suffix.
            return "<redacted>".into();
        }
    }
    clean = HEADERS.replace_all(&clean, "$1: <redacted>").into_owned();
    clean = BEARER.replace_all(&clean, "Bearer <redacted>").into_owned();
    clean = URL
        .replace_all(&clean, |captures: &regex::Captures<'_>| {
            url::Url::parse(&captures[0])
                .map(|url| crate::pipeline::sanitize_url(&url))
                .unwrap_or_else(|_| "<redacted>".into())
        })
        .into_owned();
    QUERY.replace_all(&clean, "$1=<redacted>").into_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptLogsSnapshot {
    pub revision: u64,
    pub entries: Vec<ScriptLogEntry>,
    pub error_count: usize,
}

#[derive(Default)]
pub struct ScriptLogStore {
    inner: Mutex<LogBuffer>,
}

#[derive(Default)]
struct LogBuffer {
    revision: u64,
    entries: VecDeque<ScriptLogEntry>,
    error_count: usize,
}

impl ScriptLogStore {
    pub fn push(&self, mut entry: ScriptLogEntry) -> (u64, usize) {
        entry.redact_and_limit(&[]);
        let mut buffer = self.inner.lock();
        if buffer.entries.len() == MAX_LOGS {
            if let Some(entry) = buffer.entries.pop_back() {
                buffer.error_count -= usize::from(entry.outcome != ScriptRunOutcome::Ok);
            }
        }
        buffer.error_count += usize::from(entry.outcome != ScriptRunOutcome::Ok);
        buffer.entries.push_front(entry);
        buffer.revision += 1;
        (buffer.revision, buffer.error_count)
    }

    pub fn snapshot(&self, script_name: Option<&str>) -> ScriptLogsSnapshot {
        let script_name = script_name.map(|name| redact_log_text(name, &[]));
        let buffer = self.inner.lock();
        let entries: Vec<_> = buffer
            .entries
            .iter()
            .filter(|entry| {
                script_name
                    .as_ref()
                    .is_none_or(|name| name == &entry.script_name)
            })
            .cloned()
            .collect();
        let error_count = entries
            .iter()
            .filter(|entry| entry.outcome != ScriptRunOutcome::Ok)
            .count();
        ScriptLogsSnapshot {
            revision: buffer.revision,
            entries,
            error_count,
        }
    }

    pub fn clear(&self) -> (u64, usize) {
        let mut buffer = self.inner.lock();
        buffer.entries.clear();
        buffer.error_count = 0;
        buffer.revision += 1;
        (buffer.revision, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_and_oversize_stores_are_preserved_and_reopened_empty() {
        for bytes in [b"{broken".to_vec(), vec![b'x'; MAX_STORE + 1]] {
            let data = tempfile::tempdir().unwrap();
            let directory = data.path().join("mitm");
            fs::create_dir(&directory).unwrap();
            let path = directory.join("persistent-store.json");
            fs::write(&path, &bytes).unwrap();
            let store = PersistentStore::open(data.path()).unwrap();
            assert!(store.recovery_warning().unwrap().contains(".corrupt."));
            assert!(store.list_entries().is_empty());
            assert!(!path.exists());
            let backup = fs::read_dir(directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            assert_eq!(fs::read(backup).unwrap(), bytes);
            assert!(store.write("new", "key"));
            assert_eq!(
                PersistentStore::open(data.path())
                    .unwrap()
                    .read("key")
                    .as_deref(),
                Some("new")
            );
        }
    }

    #[test]
    fn protects_before_writing_and_preserves_entries_if_protection_fails() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let data = tempfile::tempdir().unwrap();
        let path = data.path().join("mitm/persistent-store.json");
        let deny = Arc::new(AtomicBool::new(false));
        let restriction = deny.clone();
        let store = PersistentStore::open_with_file_restriction(data.path(), move |temporary| {
            assert_eq!(fs::metadata(temporary)?.len(), 0);
            if restriction.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test restriction",
                ));
            }
            Ok(())
        })
        .unwrap();
        assert!(store.write("previous", "key"));
        deny.store(true, Ordering::Relaxed);
        assert!(!store.write("replacement", "key"));
        assert_eq!(store.read("key").as_deref(), Some("previous"));
        assert_eq!(
            store.clear().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let reopened = PersistentStore::open_with_file_restriction(data.path(), move |existing| {
            assert_eq!(existing, path);
            Ok(())
        })
        .unwrap();
        assert_eq!(reopened.read("key").as_deref(), Some("previous"));
    }

    #[test]
    fn script_log_ring_limits_text_and_counts_remaining_failures() {
        let store = ScriptLogStore::default();
        for index in 0..502 {
            store.push(ScriptLogEntry {
                id: format!("log-{index}"),
                timestamp: Utc::now(),
                script_name: if index % 2 == 0 { "even" } else { "odd" }.into(),
                hook: ScriptHookKind::HttpResponse,
                outcome: if index % 2 == 0 {
                    ScriptRunOutcome::Timeout
                } else {
                    ScriptRunOutcome::Ok
                },
                duration_ms: 1,
                request_id: Some(format!("request-{index}")),
                sanitized_url: Some("https://example.com/?token=secret-query".into()),
                modified: false,
                modification_summary: None,
                console_lines: vec![
                    "Authorization: secret-header".into(),
                    "雪".repeat(MAX_LOG_TEXT),
                ],
                notifications: vec![ScriptNotificationRecord {
                    title: "Cookie: secret-cookie".into(),
                    subtitle: None,
                    body: "hidden".into(),
                }],
                error_message: None,
            });
        }
        let snap = store.snapshot(None);
        assert_eq!(
            (snap.entries.len(), snap.revision, snap.error_count),
            (500, 502, 250)
        );
        assert_eq!(snap.entries.first().unwrap().id, "log-501");
        assert_eq!(snap.entries.last().unwrap().id, "log-2");
        let entry = &snap.entries[0];
        assert!(entry.console_lines[0].contains("<redacted>"));
        assert!(entry.console_lines.iter().map(String::len).sum::<usize>() <= MAX_LOG_TEXT);
        assert!(!serde_json::to_string(&snap).unwrap().contains("secret-"));
        let even = store.snapshot(Some("even"));
        assert_eq!((even.entries.len(), even.error_count), (250, 250));
        assert_eq!(store.clear(), (503, 0));
        assert!(store.snapshot(None).entries.is_empty());
    }
}

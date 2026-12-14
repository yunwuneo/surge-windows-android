use super::{
    has_conf_suffix, profile_file_exists, validate_profile_name, FileCheckpoint, ProfileSummary,
    SurgeRuntime,
};
use crate::{
    driver::InlineModule,
    remote_cache::{self, sha256},
    write_atomic, OutboundMode,
};
use anyhow::{anyhow, ensure, Context, Result};
use chrono::{DateTime, Utc};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};
use surge_conf::parser::{is_sensitive_module_argument, sensitive_module_arguments_with_args};
use surge_conf::{
    parse_sgmodule_meta, parse_surge_conf_raw, wireguard_section_name, DiagnosticSeverity,
    SurgeConfig,
};
use url::Url;

const DEFAULT_PROFILE: &str = "default.conf";
const PREFS_FILE: &str = "runtime-prefs.json";
const MAX_PREFS_BYTES: usize = 16 * 1024;
const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct RuntimePrefs {
    pub active_profile_name: String,
    pub outbound_mode: OutboundMode,
}

impl Default for RuntimePrefs {
    fn default() -> Self {
        Self {
            active_profile_name: DEFAULT_PROFILE.into(),
            outbound_mode: OutboundMode::Rule,
        }
    }
}

impl RuntimePrefs {
    pub fn load(data_dir: &Path) -> Self {
        read_json(&data_dir.join(PREFS_FILE), MAX_PREFS_BYTES).unwrap_or_else(|error| {
            tracing::warn!(%error, "Ignoring unreadable runtime preferences");
            Self::default()
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedModuleRecord {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub category: Option<String>,
    pub enabled: bool,
    pub args: BTreeMap<String, String>,
    pub default_arguments: BTreeMap<String, String>,
    pub arguments_desc: Option<String>,
    pub installed_at: DateTime<Utc>,
    pub source: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredModule {
    record: AppliedModuleRecord,
    content_hash: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct ProfileModules(Vec<StoredModule>);

impl ProfileModules {
    pub fn records(&self, data_dir: &Path) -> Vec<AppliedModuleRecord> {
        self.0
            .iter()
            .map(|entry| entry.redacted_record(data_dir))
            .collect()
    }

    pub fn compose(&self, mut config: SurgeConfig, data_dir: &Path) -> (SurgeConfig, Vec<String>) {
        let mut warnings = Vec::new();
        for entry in self.0.iter().filter(|entry| entry.record.enabled) {
            let result = entry
                .read_text(data_dir)
                .and_then(|text| merge_module(&config, &text, &entry.record.args));
            match result {
                Ok(merged) => config = merged,
                Err(error) => {
                    let warning = format!("已跳过模块「{}」：{error}", entry.record.name);
                    tracing::warn!(%warning);
                    warnings.push(warning);
                }
            }
        }
        (config, warnings)
    }

    pub fn inline_modules(&self, data_dir: &Path) -> Vec<InlineModule> {
        self.0
            .iter()
            .filter(|entry| entry.record.enabled)
            .filter_map(|entry| {
                let text = entry.read_text(data_dir).ok()?;
                Some(InlineModule {
                    name: entry.record.name.clone(),
                    text,
                    args: entry.record.args.clone(),
                })
            })
            .collect()
    }
}

impl StoredModule {
    fn redacted_record(&self, data_dir: &Path) -> AppliedModuleRecord {
        let mut record = self.record.clone();
        if record.args.is_empty() && record.default_arguments.is_empty() {
            return record;
        }
        let text = self.read_text(data_dir).ok();
        let sensitive = text.as_deref().map(|content| {
            let (mut keys, extra) = sensitive_module_arguments_with_args(content, &record.args);
            keys.extend(extra);
            keys
        });
        for (key, value) in record.args.iter_mut().chain(&mut record.default_arguments) {
            if is_sensitive_module_argument(key)
                || sensitive.as_ref().is_none_or(|keys| keys.contains(key))
            {
                *value = "<redacted>".into();
            }
        }
        record
    }

    fn read_text(&self, data_dir: &Path) -> Result<String> {
        let path = module_path(data_dir, &self.content_hash)?;
        ensure!(profile_file_exists(&path)?, "模块原文不存在");
        let bytes = remote_cache::read_limited(&path, MAX_MODULE_BYTES)?;
        ensure!(sha256(&bytes) == self.content_hash, "模块原文校验失败");
        String::from_utf8(bytes).context("模块原文必须使用 UTF-8 编码")
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct ModuleManifest(BTreeMap<String, ProfileModules>);

impl ModuleManifest {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let directory = data_dir.join("modules");
        match fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            other => check_directory(other?)?,
        }
        read_json(&directory.join("manifest.json"), MAX_MANIFEST_BYTES).context("无法读取模块清单")
    }

    pub fn for_profile(&self, profile: &str) -> &ProfileModules {
        static EMPTY: ProfileModules = ProfileModules(Vec::new());
        self.0.get(profile).unwrap_or(&EMPTY)
    }

    fn stage(&self, data_dir: &Path) -> Result<FileCheckpoint> {
        let directory = data_dir.join("modules");
        ensure_directory(&directory)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        ensure!(bytes.len() <= MAX_MANIFEST_BYTES, "模块清单超过体积上限");
        FileCheckpoint::write(directory.join("manifest.json"), &bytes).context("无法保存模块清单")
    }

    fn remove_unused_payload(&self, data_dir: &Path, hash: &str) {
        if self
            .0
            .values()
            .flat_map(|modules| &modules.0)
            .any(|entry| entry.content_hash == hash)
        {
            return;
        }
        if let Ok(path) = module_path(data_dir, hash) {
            if let Err(error) = fs::remove_file(path) {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(%error, "Could not remove unused module text");
                }
            }
        }
    }
}

fn module_path(data_dir: &Path, hash: &str) -> Result<PathBuf> {
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "模块文件名无效"
    );
    Ok(data_dir.join("modules").join(format!("{hash}.sgmodule")))
}

fn read_json<T: serde::de::DeserializeOwned + Default>(path: &Path, limit: usize) -> Result<T> {
    if !profile_file_exists(path)? {
        return Ok(T::default());
    }
    Ok(serde_json::from_slice(&remote_cache::read_limited(
        path, limit,
    )?)?)
}

fn check_directory(metadata: fs::Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "配置存储路径必须是普通目录"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "配置存储路径不能是重解析点"
        );
    }
    Ok(())
}

pub(super) fn ensure_directory(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory)?;
    check_directory(fs::symlink_metadata(directory)?)
}

pub(super) fn list_profiles(directory: &Path) -> Vec<String> {
    let mut profiles: Vec<_> = (|| -> Result<_> {
        check_directory(fs::symlink_metadata(directory)?)?;
        Ok(fs::read_dir(directory)?)
    })()
    .into_iter()
    .flatten()
    .flatten()
    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
    .filter_map(|entry| entry.file_name().into_string().ok())
    .filter(|name| validate_profile_name(name).is_ok() && has_conf_suffix(name))
    .collect();
    profiles.sort();
    profiles
}

pub(super) fn profile_name_on_disk(directory: &Path, name: &str) -> Result<String> {
    validate_profile_name(name)?;
    check_directory(fs::symlink_metadata(directory)?)?;
    let path = directory.join(name);
    if cfg!(windows) && profile_file_exists(&path)? {
        let canonical = fs::canonicalize(&path)?;
        let name = canonical
            .file_name()
            .and_then(|name| name.to_str())
            .context("配置文件名称无效")?;
        validate_profile_name(name)?;
        ensure!(has_conf_suffix(name), "配置文件必须以 .conf 结尾");
        return Ok(name.into());
    }
    Ok(name.into())
}

pub(super) fn initial_profile(
    directory: &Path,
    preferred_name: &str,
    default_text: &str,
    restore_preferences: bool,
) -> Result<(String, String)> {
    if restore_preferences && has_conf_suffix(preferred_name) {
        let saved = (|| -> Result<_> {
            let name = profile_name_on_disk(directory, preferred_name)?;
            let path = directory.join(&name);
            ensure!(profile_file_exists(&path)?);
            let content = fs::read_to_string(path)?;
            validate_config_text(&content)?;
            Ok((name, content))
        })();
        if let Ok(saved) = saved {
            return Ok(saved);
        }
    }

    let default = directory.join(DEFAULT_PROFILE);
    if !profile_file_exists(&default)? {
        if restore_preferences {
            for name in list_profiles(directory) {
                if let Ok(content) = fs::read_to_string(directory.join(&name)) {
                    if validate_config_text(&content).is_ok() {
                        return Ok((name, content));
                    }
                }
            }
        }
        write_atomic(&default, default_text.as_bytes())?;
    }
    let raw = fs::read_to_string(default).unwrap_or_else(|_| default_text.to_owned());
    Ok((DEFAULT_PROFILE.into(), raw))
}

fn has_config_section(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').lines().any(|line| {
        let Some((name, rest)) = line
            .trim()
            .strip_prefix('[')
            .and_then(|line| line.split_once(']'))
        else {
            return false;
        };
        let rest = rest.trim();
        let name = name.trim();
        (rest.is_empty() || rest.starts_with(['#', ';']) || rest.starts_with("//"))
            && (matches!(
                name.to_ascii_lowercase().as_str(),
                "general"
                    | "proxy"
                    | "proxy group"
                    | "rule"
                    | "host"
                    | "url rewrite"
                    | "header rewrite"
                    | "map local"
                    | "mitm"
                    | "script"
                    | "keystore"
            ) || wireguard_section_name(name).is_some())
    })
}

fn validate_config_text(text: &str) -> Result<()> {
    ensure!(
        !text.contains('\0') && has_config_section(text),
        "内容不是有效的 Surge 配置"
    );
    let config = parse_surge_conf_raw(text);
    ensure!(
        !config
            .diagnostics
            .iter()
            .any(|item| item.severity == DiagnosticSeverity::Error),
        "Surge 配置包含解析错误"
    );
    ensure!(
        config.diagnostics.is_empty()
            || !config.proxies.is_empty()
            || !config.proxy_groups.is_empty()
            || !config.rules.is_empty()
            || !config.hosts.is_empty()
            || !config.scripts.is_empty()
            || !config.url_rewrites.is_empty()
            || !config.header_rewrites.is_empty()
            || !config.map_locals.is_empty()
            || !config.wireguard_sections.is_empty()
            || !config.keystores.is_empty()
            || text.lines().map(str::trim_start).any(|line| {
                !line.starts_with(['#', ';']) && !line.starts_with("//") && line.contains('=')
            }),
        "Surge 配置未包含可解析的条目"
    );
    Ok(())
}

fn merge_module(
    base: &SurgeConfig,
    text: &str,
    overrides: &BTreeMap<String, String>,
) -> Result<SurgeConfig> {
    ensure!(
        text.len() <= MAX_MODULE_BYTES && !text.contains('\0') && has_config_section(text),
        "模块内容不是有效的 .sgmodule，或超过 1 MiB"
    );
    let mut args = parse_sgmodule_meta(text).default_arguments;
    args.extend(overrides.clone());
    ensure!(
        args.len() <= 128
            && args
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum::<usize>()
                <= 64 * 1024,
        "模块参数超过大小上限"
    );
    // Bound the same ordered substitutions the parser performs before allocating the expansion.
    let mut rendered = Cow::Borrowed(text);
    for (key, value) in args {
        let token = format!("{{{{{{{key}}}}}}}");
        let count = rendered.matches(&token).count();
        if count > 0 {
            let expanded = (rendered.len() - count * token.len())
                .saturating_add(count.saturating_mul(value.len()));
            ensure!(expanded <= MAX_MODULE_BYTES, "替换参数后的模块超过 1 MiB");
            rendered = Cow::Owned(rendered.replace(&token, &value));
        }
    }
    validate_config_text(&rendered).context("无法解析模块")?;
    let mut merged = base.clone();
    merged.apply_sgmodule_raw(text, overrides);
    ensure!(
        !merged.diagnostics[base.diagnostics.len()..]
            .iter()
            .any(|item| item.severity == DiagnosticSeverity::Error),
        "模块包含解析错误"
    );
    Ok(merged)
}

fn url_profile_name(url: &Url) -> String {
    if remote_cache::has_sensitive_filename(url) {
        return "imported.conf".into();
    }
    let last = url.path_segments().and_then(Iterator::last).unwrap_or("");
    let decoded = percent_decode_str(last).decode_utf8_lossy();
    let stem = if decoded.to_ascii_lowercase().ends_with(".conf") {
        &decoded[..decoded.len() - ".conf".len()]
    } else {
        &decoded
    };
    let name: String = stem
        .chars()
        .take(100)
        .map(|ch| {
            if ch.is_alphanumeric() || matches!(ch, '-' | '_' | ' ') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let name = name.trim();
    if validate_profile_name(name).is_ok() {
        format!("{name}.conf")
    } else {
        "imported.conf".into()
    }
}

fn valid_mitm_hostname(hostname: &str) -> bool {
    let host = hostname.strip_prefix('-').unwrap_or(hostname);
    let host = host.strip_prefix("*.").unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn profile_line_content(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted
            && index > 0
            && bytes[index - 1].is_ascii_whitespace()
            && (matches!(byte, b'#' | b';') || bytes[index..].starts_with(b"//"))
        {
            return line[..index].trim_end();
        }
    }
    line.trim_end()
}

fn insert_mitm_hostname(content: &str, hostname: &str) -> String {
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut offset = 0;
    let mut in_mitm = false;
    let mut mitm_end = None;
    let mut hostname_line = None;
    for line in content.split_inclusive('\n') {
        let clean = profile_line_content(line.trim_start_matches('\u{feff}'));
        let trimmed = clean.trim_start();
        if let Some(section) = trimmed
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            in_mitm = section.trim().eq_ignore_ascii_case("MITM");
        }
        if in_mitm {
            mitm_end = Some(offset + line.len());
            if let Some((key, value)) = clean.split_once('=') {
                if key.trim().eq_ignore_ascii_case("hostname") {
                    let parsed = parse_surge_conf_raw(&format!("[MITM]\nhostname = {value}"));
                    let prefix = if parsed.mitm.hostnames.is_empty() {
                        " "
                    } else if clean.ends_with(',') {
                        " "
                    } else {
                        ", "
                    };
                    let bom = line.len() - line.trim_start_matches('\u{feff}').len();
                    hostname_line = Some((offset + bom + clean.len(), prefix));
                }
            }
        }
        offset += line.len();
    }
    let mut updated = content.to_owned();
    if let Some((index, prefix)) = hostname_line {
        updated.insert_str(index, &format!("{prefix}{hostname}"));
    } else {
        let index = mitm_end.unwrap_or(content.len());
        let head = &content[..index];
        let line_break = if head.is_empty() || head == "\u{feff}" || head.ends_with('\n') {
            ""
        } else {
            newline
        };
        let section = if mitm_end.is_none() {
            format!("[MITM]{newline}")
        } else {
            String::new()
        };
        updated.insert_str(
            index,
            &format!("{line_break}{section}hostname = {hostname}{newline}"),
        );
    }
    updated
}

impl SurgeRuntime {
    pub async fn add_mitm_hostname(&self, hostname: &str) -> Result<ProfileSummary, String> {
        if !valid_mitm_hostname(hostname) {
            return Err("Invalid MITM hostname.".into());
        }
        let _op = self.engine_op_lock.lock().await;
        let (name, content) = self.active_source();
        let hostname = hostname.trim_end_matches('.');
        let parsed = parse_surge_conf_raw(&content);
        if parsed
            .mitm
            .hostnames
            .iter()
            .any(|entry| entry.trim_end_matches('.').eq_ignore_ascii_case(hostname))
        {
            return Ok(self.current_profile_summary());
        }
        let updated = insert_mitm_hostname(&content, hostname);
        validate_config_text(&updated).map_err(|error| format!("{error:#}"))?;
        self.save_and_apply_profile_locked(&name, &updated)
            .await
            .map_err(|error| format!("{error:#}"))
    }

    pub(super) fn stage_runtime_prefs(
        &self,
        profile: &str,
        outbound_mode: OutboundMode,
    ) -> Result<Option<FileCheckpoint>> {
        if !self.persist_runtime_prefs {
            return Ok(None);
        }
        let prefs = RuntimePrefs {
            active_profile_name: profile.into(),
            outbound_mode,
        };
        let bytes = serde_json::to_vec_pretty(&prefs)?;
        FileCheckpoint::write(self.data_dir.join(PREFS_FILE), &bytes)
            .map(Some)
            .context("无法保存运行偏好")
    }

    pub(super) async fn apply_profile(
        &self,
        name: String,
        content: String,
        reason: &str,
    ) -> Result<ProfileSummary> {
        let mode = self.state.read().outbound_mode;
        let mut prefs = self.stage_runtime_prefs(&name, mode)?;
        let manifest = ModuleManifest::load(&self.data_dir).unwrap_or_else(|error| {
            tracing::warn!(%error, "Ignoring unreadable module manifest while loading profile");
            ModuleManifest::default()
        });
        let modules = manifest.for_profile(&name);
        let result = self
            .apply_profile_modules(name, content, modules, reason)
            .await;
        match result {
            Ok(summary) => {
                FileCheckpoint::commit_optional(&mut prefs);
                Ok(summary)
            }
            Err(error) => Err(FileCheckpoint::rollback_optional(&mut prefs, error)),
        }
    }

    async fn apply_profile_modules(
        &self,
        name: String,
        content: String,
        modules: &ProfileModules,
        reason: &str,
    ) -> Result<ProfileSummary> {
        let (config, warnings) = modules.compose(parse_surge_conf_raw(&content), &self.data_dir);
        let inline_modules = modules.inline_modules(&self.data_dir);
        self.apply_base_change(
            config,
            (name, content),
            modules.records(&self.data_dir),
            inline_modules,
            warnings,
            reason,
        )
        .await
    }

    pub(super) async fn save_profile_locked(
        &self,
        profile_name: &str,
        content: String,
    ) -> Result<ProfileSummary> {
        validate_profile_name(profile_name)?;
        let name = if has_conf_suffix(profile_name) {
            profile_name.into()
        } else {
            format!("{profile_name}.conf")
        };
        let name = profile_name_on_disk(&self.profiles_dir, &name)?;
        let path = self.profiles_dir.join(&name);
        let mut file = FileCheckpoint::write(path, content.as_bytes())?;
        match self.apply_profile(name, content, "profile-saved").await {
            Ok(summary) => {
                file.armed = false;
                Ok(summary)
            }
            Err(error) => Err(file.rollback_error(error)),
        }
    }

    pub async fn delete_profile(&self, profile_name: &str) -> Result<Vec<String>, String> {
        let _op = self.engine_op_lock.lock().await;
        self.delete_profile_locked(profile_name)
            .map_err(|error| format!("{error:#}"))
    }

    fn delete_profile_locked(&self, profile_name: &str) -> Result<Vec<String>> {
        ensure!(has_conf_suffix(profile_name), "配置文件必须以 .conf 结尾");
        let name = profile_name_on_disk(&self.profiles_dir, profile_name)?;
        let path = self.profiles_dir.join(&name);
        ensure!(profile_file_exists(&path)?, "配置文件不存在");
        ensure!(
            self.state.read().active_profile_name != name,
            "请先切换到其他配置后再删除"
        );
        ensure!(self.list_profiles().len() > 1, "不能删除最后一个配置");
        let mut manifest = ModuleManifest::load(&self.data_dir)?;
        if let Some(modules) = manifest.0.remove(&name) {
            let mut change = manifest.stage(&self.data_dir)?;
            if let Err(error) = fs::remove_file(path) {
                return Err(change.rollback_error(error.into()));
            }
            change.armed = false;
            for entry in modules.0 {
                manifest.remove_unused_payload(&self.data_dir, &entry.content_hash);
            }
        } else {
            fs::remove_file(path)?;
        }
        Ok(self.list_profiles())
    }

    pub async fn import_profile_from_url(
        &self,
        url: &str,
        profile_name: Option<&str>,
    ) -> Result<ProfileSummary, String> {
        self.import_profile(url, profile_name)
            .await
            .map_err(|error| format!("{error:#}"))
    }

    async fn import_profile(
        &self,
        url: &str,
        profile_name: Option<&str>,
    ) -> Result<ProfileSummary> {
        if let Some(name) = profile_name {
            validate_profile_name(name)?;
        }
        let url = parse_profile_url(url)?;
        let inferred = url_profile_name(&url);
        let text = self.fetch_profile(url).await?;
        let _op = self.engine_op_lock.lock().await;
        let name = match profile_name {
            Some(name) => name.to_owned(),
            None => self.available_import_name(inferred)?,
        };
        self.save_profile_locked(&name, text).await
    }

    fn available_import_name(&self, inferred: String) -> Result<String> {
        if !profile_file_exists(&self.profiles_dir.join(&inferred))? {
            return Ok(inferred);
        }
        let stem = inferred.trim_end_matches(".conf");
        for n in 2..=self.list_profiles().len().saturating_add(2) {
            let candidate = format!("{stem}-{n}.conf");
            if !profile_file_exists(&self.profiles_dir.join(&candidate))? {
                return Ok(candidate);
            }
        }
        Err(anyhow!("无法为导入内容选择可用的配置文件名"))
    }

    pub async fn update_managed_profile(&self) -> Result<ProfileSummary, String> {
        self.update_managed()
            .await
            .map_err(|error| format!("{error:#}"))
    }

    async fn update_managed(&self) -> Result<ProfileSummary> {
        let (profile, generation, url) = {
            let state = self.state.read();
            let managed = state
                .parsed_conf
                .managed
                .as_ref()
                .context("当前配置没有 #!MANAGED-CONFIG 托管地址")?;
            (
                state.active_profile_name.clone(),
                state.config_generation,
                parse_profile_url(&managed.url)?,
            )
        };
        let text = self.fetch_profile(url).await?;
        let _op = self.engine_op_lock.lock().await;
        ensure!(
            self.state.read().config_generation == generation,
            "下载期间活动配置已变更，请重试"
        );
        self.save_profile_locked(&profile, text).await
    }

    async fn fetch_profile(&self, url: Url) -> Result<String> {
        let guard = self.remote_fetch_guard();
        let text = remote_cache::download_profile_with_guard(
            url,
            async {
                let _op = self.engine_op_lock.lock().await;
                self.remote_fetch_proxy().await
            },
            &guard,
        )
        .await
        .map_err(|error| anyhow!(error.message()))?;
        validate_config_text(&text)?;
        Ok(text)
    }

    pub fn list_applied_modules(&self) -> Vec<AppliedModuleRecord> {
        self.state.read().applied_modules.clone()
    }

    pub(super) async fn install_module_locked(
        &self,
        text: &str,
        args: BTreeMap<String, String>,
    ) -> Result<ProfileSummary> {
        let (name, content) = self.active_source();
        let validation = merge_module(&parse_surge_conf_raw(&content), text, &args)?;
        let meta = validation
            .applied_modules
            .into_iter()
            .last()
            .context("无法读取模块元数据")?;
        let mut manifest = ModuleManifest::load(&self.data_dir)?;
        let modules = &mut manifest.0.entry(name.clone()).or_default().0;
        let existing = modules
            .iter()
            .position(|entry| entry.record.name == meta.name);
        let previous = existing.map(|index| &modules[index]);
        let old_hash = previous.map(|entry| entry.content_hash.clone());
        let content_hash = sha256(text.as_bytes());
        let added = StoredModule {
            record: AppliedModuleRecord {
                id: sha256(meta.name.as_bytes()),
                name: meta.name,
                desc: meta.desc,
                category: meta.category,
                enabled: previous.is_none_or(|entry| entry.record.enabled),
                args,
                default_arguments: meta.default_arguments,
                arguments_desc: meta.arguments_desc,
                installed_at: previous.map_or_else(Utc::now, |entry| entry.record.installed_at),
                source: "local".into(),
            },
            content_hash: content_hash.clone(),
        };
        match existing {
            Some(index) => modules[index] = added,
            None => modules.push(added),
        }
        ensure_directory(&self.data_dir.join("modules"))?;
        let path = module_path(&self.data_dir, &content_hash)?;
        let unchanged = profile_file_exists(&path)?
            && remote_cache::read_limited(&path, MAX_MODULE_BYTES)? == text.as_bytes();
        let mut payload = if unchanged {
            None
        } else {
            Some(FileCheckpoint::write(path, text.as_bytes())?)
        };
        match self
            .change_modules(&manifest, name, content, "sgmodule-applied")
            .await
        {
            Ok(summary) => {
                FileCheckpoint::commit_optional(&mut payload);
                if let Some(hash) = old_hash {
                    manifest.remove_unused_payload(&self.data_dir, &hash);
                }
                Ok(summary)
            }
            Err(error) => Err(FileCheckpoint::rollback_optional(&mut payload, error)),
        }
    }

    pub async fn toggle_applied_module(
        &self,
        module_id: &str,
        enabled: bool,
    ) -> Result<ProfileSummary, String> {
        self.edit_module(module_id, Some(enabled))
            .await
            .map_err(|error| format!("{error:#}"))
    }

    pub async fn remove_applied_module(&self, module_id: &str) -> Result<ProfileSummary, String> {
        self.edit_module(module_id, None)
            .await
            .map_err(|error| format!("{error:#}"))
    }

    async fn edit_module(&self, module_id: &str, enabled: Option<bool>) -> Result<ProfileSummary> {
        let _op = self.engine_op_lock.lock().await;
        let (name, content) = self.active_source();
        let mut manifest = ModuleManifest::load(&self.data_dir)?;
        let entries = &mut manifest.0.get_mut(&name).context("当前配置没有此模块")?.0;
        let index = entries
            .iter()
            .position(|entry| entry.record.id == module_id)
            .context("当前配置没有此模块")?;
        let (reason, removed) = if let Some(enabled) = enabled {
            if enabled {
                let entry = &entries[index];
                let text = entry.read_text(&self.data_dir)?;
                merge_module(&parse_surge_conf_raw(&content), &text, &entry.record.args)?;
            }
            entries[index].record.enabled = enabled;
            ("sgmodule-toggled", None)
        } else {
            ("sgmodule-removed", Some(entries.remove(index).content_hash))
        };
        if entries.is_empty() {
            manifest.0.remove(&name);
        }
        let summary = self
            .change_modules(&manifest, name, content, reason)
            .await?;
        if let Some(hash) = removed {
            manifest.remove_unused_payload(&self.data_dir, &hash);
        }
        Ok(summary)
    }

    fn active_source(&self) -> (String, String) {
        let state = self.state.read();
        (state.active_profile_name.clone(), state.raw_conf.clone())
    }

    async fn change_modules(
        &self,
        manifest: &ModuleManifest,
        name: String,
        content: String,
        reason: &str,
    ) -> Result<ProfileSummary> {
        let mut file = manifest.stage(&self.data_dir)?;
        let modules = manifest.for_profile(&name);
        match self
            .apply_profile_modules(name, content, modules, reason)
            .await
        {
            Ok(summary) => {
                file.armed = false;
                Ok(summary)
            }
            Err(error) => Err(file.rollback_error(error)),
        }
    }
}

fn parse_profile_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).context("配置地址无效")?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "配置地址必须使用 HTTP 或 HTTPS"
    );
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        remote_cache::tests::{listener, reply, request},
        runtime::{
            tests::{fake_running_child, process_runtime, set_test_child, TestProxy},
            SurgeRuntimeOptions,
        },
        ProcessKernelDriver,
    };
    use std::sync::Arc;

    const BASE: &str = "[Rule]\nFINAL,DIRECT\n";
    const OTHER: &str = "[Rule]\nFINAL,REJECT\n";
    const MODULE: &str = "#!name=Filter\n#!desc=Example\n#!category=Rules\n\
        #!arguments=host:first.example\n#!arguments-desc=Host name\n[Rule]\nDOMAIN,{{{host}}},REJECT\n";
    const UPDATED_MODULE: &str =
        "#!name=Filter\n#!desc=Updated\n[Rule]\nDOMAIN,updated.example,REJECT\n";

    fn desktop(path: &Path) -> Arc<SurgeRuntime> {
        process_runtime(path, BASE, Arc::new(TestProxy::default())).0
    }

    #[tokio::test]
    async fn desktop_restores_preferences_and_initial_settings_remain_independent() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let runtime = desktop(path);
        runtime
            .save_and_apply_profile("travel", OTHER)
            .await
            .unwrap();
        runtime
            .set_outbound_mode(OutboundMode::Global)
            .await
            .unwrap();
        drop(runtime);
        let restored = desktop(path);
        assert_eq!(restored.current_profile_summary().name, "travel.conf");
        assert_eq!(restored.current_profile_summary().raw_content, OTHER);
        assert_eq!(restored.status().await.outbound_mode, OutboundMode::Global);
        drop(restored);

        let platform = Arc::new(TestProxy::default());
        let driver = Arc::new(ProcessKernelDriver::new(path.into(), platform.clone()));
        let explicit = SurgeRuntime::with_initial_settings(
            path.into(),
            BASE,
            SurgeRuntimeOptions::default(),
            platform,
            driver,
            false,
            None,
        )
        .unwrap();
        assert_eq!(explicit.current_profile_summary().name, DEFAULT_PROFILE);
        assert_eq!(explicit.status().await.outbound_mode, OutboundMode::Rule);
        explicit
            .set_outbound_mode(OutboundMode::Direct)
            .await
            .unwrap();
        drop(explicit);
        assert_eq!(RuntimePrefs::load(path).outbound_mode, OutboundMode::Global);

        fs::write(path.join("profiles/travel.conf"), "<html>invalid</html>").unwrap();
        assert_eq!(
            desktop(path).current_profile_summary().name,
            DEFAULT_PROFILE
        );
        fs::write(path.join(PREFS_FILE), "invalid json").unwrap();
        let recovered = desktop(path);
        assert_eq!(recovered.current_profile_summary().name, DEFAULT_PROFILE);
        assert_eq!(recovered.status().await.outbound_mode, OutboundMode::Rule);
        recovered.switch_profile(DEFAULT_PROFILE).await.unwrap();
        assert_eq!(
            RuntimePrefs::load(path).active_profile_name,
            DEFAULT_PROFILE
        );
    }

    #[tokio::test]
    async fn accepts_wireguard_and_keystore_sections_and_hides_sensitive_module_arguments() {
        assert!(validate_config_text("[wIrEgUaRd Travel.Link]\nself-ip = 192.0.2.1").is_ok());
        assert!(validate_config_text(
            "[Keystore]\nkey = type=openssh-private-key, base64=fixture=="
        )
        .is_ok());
        assert!(validate_config_text("[WireGuard ]\nself-ip = 192.0.2.1").is_err());
        assert!(validate_config_text("[WireGuard bad\u{7f}name]\nself-ip = 192.0.2.1").is_err());

        let directory = tempfile::tempdir().unwrap();
        let runtime = desktop(directory.path());
        let module = "#!name=Tunnel key\n#!arguments=private-key:module-default,psk:module-default,keystore:module-default,salamander:module-default\n[WireGuard Travel.Link]\nprivate-key={{{private-key}}}";
        let overrides = ["private-key", "psk", "keystore", "salamander"]
            .into_iter()
            .map(|key| (key.to_string(), "module-override".to_string()))
            .collect();
        let applied = runtime
            .apply_sgmodule_to_active(module, overrides)
            .await
            .unwrap();
        let record = runtime.list_applied_modules().pop().unwrap();
        for key in ["private-key", "psk", "keystore", "salamander"] {
            assert_eq!(record.args[key], "<redacted>");
            assert_eq!(record.default_arguments[key], "<redacted>");
            assert_eq!(
                applied.parsed.applied_modules[0].default_arguments[key],
                "<redacted>"
            );
        }
    }

    #[tokio::test]
    async fn module_list_redacts_credentials_by_location_for_active_and_stored_modules() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = desktop(directory.path());
        let module = r#"
#!name=Module credentials
#!arguments=identity:wg-default, encoded:blob-default, pass:phrase-default, server:default.example
[WireGuard Office]
private-key={{{identity}}}
[Keystore]
Laptop = type=pem, base64={{{encoded}}}, passphrase={{{pass}}}
[Proxy]
Web = https, {{{server}}}, 443
"#;
        let args = BTreeMap::from([
            ("identity".into(), "wg-override".into()),
            ("encoded".into(), "blob-override".into()),
            ("pass".into(), "phrase-override".into()),
            ("server".into(), "override.example".into()),
        ]);
        let applied = runtime
            .apply_sgmodule_to_active(module, args)
            .await
            .unwrap();
        assert_eq!(applied.parsed.proxies[0].server, "override.example");
        let record = runtime.list_applied_modules().pop().unwrap();
        for key in ["identity", "encoded", "pass"] {
            assert_eq!(
                applied.parsed.applied_modules[0].default_arguments[key],
                "<redacted>"
            );
            assert_eq!(record.args[key], "<redacted>");
            assert_eq!(record.default_arguments[key], "<redacted>");
        }
        assert_eq!(record.args["server"], "override.example");
        assert_eq!(record.default_arguments["server"], "default.example");
        runtime
            .toggle_applied_module(&record.id, false)
            .await
            .unwrap();
        drop(runtime);

        let reopened = desktop(directory.path());
        let stored = reopened.list_applied_modules().pop().unwrap();
        assert!(!stored.enabled);
        assert_eq!(stored.args, record.args);
        assert_eq!(stored.default_arguments, record.default_arguments);
        reopened
            .toggle_applied_module(&record.id, true)
            .await
            .unwrap();
        let guard = reopened.state.read();
        assert_eq!(
            guard.parsed_conf.wireguard_sections["office"]
                .private_key
                .as_deref(),
            Some("wg-override")
        );
        assert_eq!(
            guard.parsed_conf.keystores["laptop"].base64,
            "blob-override"
        );
    }

    #[tokio::test]
    async fn modules_reapply_across_saves_switches_and_restarts_without_changing_the_source() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let runtime = desktop(path);
        let args = BTreeMap::from([("host".into(), "override.example".into())]);
        let applied = runtime
            .apply_sgmodule_to_active(MODULE, args.clone())
            .await
            .unwrap();
        assert_eq!(applied.raw_content, BASE);
        assert_eq!(applied.parsed.rules[0].pattern, "override.example");
        let entry = runtime.list_applied_modules().pop().unwrap();
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["defaultArguments"]["host"], "first.example");
        assert_eq!(json["argumentsDesc"], "Host name");
        assert!(json["installedAt"].is_string());
        assert_eq!(json["category"], "Rules");
        assert_eq!(entry.args, args);

        assert!(runtime
            .toggle_applied_module(&entry.id, false)
            .await
            .unwrap()
            .parsed
            .applied_modules
            .is_empty());
        runtime
            .apply_sgmodule_to_active(UPDATED_MODULE, BTreeMap::new())
            .await
            .unwrap();
        let updated = runtime.list_applied_modules().pop().unwrap();
        assert_eq!(updated.id, entry.id);
        assert_eq!(updated.installed_at, entry.installed_at);
        assert_eq!(updated.desc, "Updated");
        assert!(!updated.enabled);

        runtime
            .save_and_apply_profile("other", OTHER)
            .await
            .unwrap();
        assert!(runtime.list_applied_modules().is_empty());
        runtime.switch_profile(DEFAULT_PROFILE).await.unwrap();
        assert_eq!(runtime.list_applied_modules().len(), 1);
        let enabled = runtime
            .toggle_applied_module(&entry.id, true)
            .await
            .unwrap();
        assert_eq!(enabled.parsed.rules[0].pattern, "updated.example");
        let saved = runtime
            .save_and_apply_profile(DEFAULT_PROFILE, OTHER)
            .await
            .unwrap();
        assert_eq!(saved.parsed.rules[0].pattern, "updated.example");
        assert_eq!(
            fs::read_to_string(path.join("profiles/default.conf")).unwrap(),
            OTHER
        );
        drop(runtime);

        let restarted = desktop(path);
        assert_eq!(
            restarted.current_profile_summary().parsed.rules[0].pattern,
            "updated.example"
        );
        let removed = restarted.remove_applied_module(&entry.id).await.unwrap();
        assert!(removed.parsed.applied_modules.is_empty());
        assert!(restarted.list_applied_modules().is_empty());
        assert!(!module_path(path, &sha256(UPDATED_MODULE.as_bytes()))
            .unwrap()
            .exists());
    }

    #[tokio::test]
    async fn deletion_checks_the_active_profile_and_removes_only_its_associations() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = desktop(directory.path());
        let path = directory.path();
        assert_eq!(
            runtime.delete_profile(DEFAULT_PROFILE).await.unwrap_err(),
            "请先切换到其他配置后再删除"
        );
        assert!(runtime.delete_profile("../outside.conf").await.is_err());
        runtime
            .apply_sgmodule_to_active(MODULE, BTreeMap::new())
            .await
            .unwrap();
        runtime
            .save_and_apply_profile("other", OTHER)
            .await
            .unwrap();
        runtime
            .apply_sgmodule_to_active(MODULE, BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(
            runtime.delete_profile(DEFAULT_PROFILE).await.unwrap(),
            ["other.conf"]
        );
        assert!(ModuleManifest::load(path)
            .unwrap()
            .for_profile(DEFAULT_PROFILE)
            .0
            .is_empty());
        assert!(module_path(path, &sha256(MODULE.as_bytes()))
            .unwrap()
            .exists());
        drop(runtime);
        let restarted = desktop(path);
        assert_eq!(restarted.list_profiles(), ["other.conf"]);
        assert_eq!(restarted.list_applied_modules().len(), 1);
    }

    #[tokio::test]
    async fn discarded_or_oversized_module_reports_a_warning_and_keeps_the_base_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let runtime = desktop(path);
        assert!(runtime
            .apply_sgmodule_to_active(&"x".repeat(MAX_MODULE_BYTES + 1), BTreeMap::new())
            .await
            .is_err());
        assert!(runtime
            .apply_sgmodule_to_active("#!name=Bad\n[Rule]\ninvalid\n", BTreeMap::new())
            .await
            .is_err());
        runtime
            .apply_sgmodule_to_active(MODULE, BTreeMap::new())
            .await
            .unwrap();
        let id = runtime.list_applied_modules()[0].id.clone();
        fs::write(
            module_path(path, &sha256(MODULE.as_bytes())).unwrap(),
            "corrupt",
        )
        .unwrap();
        let summary = runtime.switch_profile(DEFAULT_PROFILE).await.unwrap();
        assert_eq!(summary.parsed.rules.len(), 1);
        assert!(summary
            .compiler_warnings
            .iter()
            .any(|warning| warning.contains("Filter")));
        assert!(runtime.toggle_applied_module(&id, true).await.is_err());
        assert_eq!(
            fs::read_to_string(path.join("profiles/default.conf")).unwrap(),
            BASE
        );
    }

    #[tokio::test]
    async fn url_import_validates_remote_content_and_managed_updates_keep_profile_modules() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = desktop(directory.path());
        let (http, origin) = listener().await;
        let managed = format!("#!MANAGED-CONFIG {origin}/latest interval=86400\n{BASE}");
        let updated = format!("#!MANAGED-CONFIG {origin}/latest interval=86400\n{OTHER}");
        let expected = updated.clone();
        let server = tokio::spawn(async move {
            for (route, body) in [
                ("/travel%20plan.conf?key=ignored", &managed),
                ("/latest", &updated),
            ] {
                let (stream, headers) = request(&http).await;
                assert!(headers.starts_with(&format!("get {route} ")));
                reply(stream, "200 OK", "", body).await;
            }
            let (stream, _) = request(&http).await;
            reply(stream, "200 OK", "", "<html>not a profile</html>").await;
        });
        assert!(runtime
            .update_managed_profile()
            .await
            .unwrap_err()
            .contains("托管地址"));
        let imported = runtime
            .import_profile_from_url(&format!("{origin}/travel%20plan.conf?key=ignored"), None)
            .await
            .unwrap();
        assert_eq!(imported.name, "travel plan.conf");
        runtime
            .apply_sgmodule_to_active(MODULE, BTreeMap::new())
            .await
            .unwrap();
        let summary = runtime.update_managed_profile().await.unwrap();
        assert_eq!(summary.raw_content, expected);
        assert_eq!(summary.parsed.rules[0].source, "module:Filter");
        assert_eq!(summary.parsed.rules[1].policy, "REJECT");
        assert!(runtime
            .import_profile_from_url(&format!("{origin}/html"), Some("travel plan.conf"))
            .await
            .is_err());
        assert_eq!(runtime.current_profile_summary().raw_content, expected);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn module_changes_and_remote_profile_writes_roll_back_on_kernel_validation_failure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let (http, origin) = listener().await;
        let baseline = format!("#!MANAGED-CONFIG {origin}/config\n{BASE}");
        let (runtime, driver) = process_runtime(path, &baseline, Arc::new(TestProxy::default()));
        let binary_dir = crate::installer::managed_bin_dir(path);
        fs::create_dir_all(&binary_dir).unwrap();
        fs::write(
            binary_dir.join(if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            }),
            "fixture",
        )
        .unwrap();
        runtime
            .apply_sgmodule_to_active(MODULE, BTreeMap::new())
            .await
            .unwrap();
        runtime
            .set_outbound_mode(OutboundMode::Direct)
            .await
            .unwrap();
        let old_prefs = fs::read(path.join(PREFS_FILE)).unwrap();
        let old_manifest = fs::read(path.join("modules/manifest.json")).unwrap();
        set_test_child(&runtime, &driver, fake_running_child()).await;
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = request(&http).await;
                reply(stream, "200 OK", "", OTHER).await;
            }
        });
        assert!(runtime.update_managed_profile().await.is_err());
        assert!(runtime
            .import_profile_from_url(&format!("{origin}/config"), Some("new"))
            .await
            .is_err());
        assert!(runtime
            .apply_sgmodule_to_active(UPDATED_MODULE, BTreeMap::new())
            .await
            .is_err());
        assert!(runtime
            .set_outbound_mode(OutboundMode::Global)
            .await
            .is_err());
        assert_eq!(runtime.current_profile_summary().raw_content, baseline);
        assert_eq!(
            fs::read_to_string(path.join("profiles/default.conf")).unwrap(),
            baseline
        );
        assert!(!path.join("profiles/new.conf").exists());
        assert_eq!(fs::read(path.join(PREFS_FILE)).unwrap(), old_prefs);
        assert_eq!(
            fs::read(path.join("modules/manifest.json")).unwrap(),
            old_manifest
        );
        assert!(!module_path(path, &sha256(UPDATED_MODULE.as_bytes()))
            .unwrap()
            .exists());
        runtime.stop_engine().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn managed_update_refuses_to_override_a_newly_active_profile() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = desktop(directory.path());
        let (http, origin) = listener().await;
        let baseline = format!("#!MANAGED-CONFIG {origin}/config\n{BASE}");
        runtime.save_and_apply_profile("next", OTHER).await.unwrap();
        runtime
            .save_and_apply_profile(DEFAULT_PROFILE, &baseline)
            .await
            .unwrap();
        let updating = Arc::clone(&runtime);
        let update = tokio::spawn(async move { updating.update_managed_profile().await });
        let (stream, _) = request(&http).await;
        runtime.switch_profile("next.conf").await.unwrap();
        reply(stream, "200 OK", "", OTHER).await;
        assert!(update
            .await
            .unwrap()
            .unwrap_err()
            .contains("活动配置已变更"));
        assert_eq!(runtime.current_profile_summary().name, "next.conf");
        assert_eq!(
            fs::read_to_string(directory.path().join("profiles/default.conf")).unwrap(),
            baseline
        );
    }

    #[tokio::test]
    async fn adds_mitm_hostnames_without_losing_comments_or_ca_values() {
        let directory = tempfile::tempdir().unwrap();
        let profile = "\u{feff}[General]\r\nloglevel = notify\r\n[MITM] # tls\r\nca-passphrase = stored-secret\r\n  HoStNaMe = original.test   ; keep me\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let (runtime, _) =
            process_runtime(directory.path(), profile, Arc::new(TestProxy::default()));
        let summary = runtime.add_mitm_hostname("-*.New.Example.").await.unwrap();
        assert_eq!(
            summary.parsed.mitm.hostnames,
            ["original.test", "-*.New.Example"]
        );
        assert!(!summary.raw_content.contains("stored-secret"));
        let saved = fs::read_to_string(directory.path().join("profiles/default.conf")).unwrap();
        assert_eq!(
            saved,
            profile.replace("original.test", "original.test, -*.New.Example")
        );
        assert_eq!(
            runtime
                .add_mitm_hostname("-*.new.example")
                .await
                .unwrap()
                .profile_revision,
            summary.profile_revision
        );
        for invalid in [
            "",
            "-",
            "example.com\r\n[Rule]",
            "foo;,bar",
            "foo bar",
            "example.com/path",
            "example\\com",
            "foo..bar",
            "a.*.test",
            "a.test:443",
            "a\0.test",
        ] {
            assert!(
                runtime.add_mitm_hostname(invalid).await.is_err(),
                "{invalid:?}"
            );
        }
        assert_eq!(
            fs::read_to_string(directory.path().join("profiles/default.conf")).unwrap(),
            saved
        );
        assert_eq!(
            insert_mitm_hostname("[MITM]\n; note\n[Rule]\nFINAL,DIRECT", "a.test"),
            "[MITM]\n; note\nhostname = a.test\n[Rule]\nFINAL,DIRECT"
        );
        assert_eq!(
            insert_mitm_hostname("[Rule]\nFINAL,DIRECT", "a.test"),
            "[Rule]\nFINAL,DIRECT\n[MITM]\nhostname = a.test\n"
        );
    }

    #[test]
    fn inferred_url_names_decode_safe_segments_ignore_queries_and_handle_reserved_names() {
        for (url, name) in [
            (
                "https://example.com/Plan%20B.CONF?token=secret",
                "Plan B.conf",
            ),
            ("https://example.com/../CON.conf", "imported.conf"),
            (
                "https://example.com/sub/AbCdEf1234567890xyz",
                "imported.conf",
            ),
            ("https://example.com/token/short.conf", "imported.conf"),
            ("https://example.com/abcd123419.conf", "imported.conf"),
            ("https://example.com/", "imported.conf"),
            ("https://example.com/a%2Fb.conf", "a_b.conf"),
        ] {
            assert_eq!(url_profile_name(&parse_profile_url(url).unwrap()), name);
        }
        assert!(parse_profile_url("file:///C:/profile.conf").is_err());
    }
}

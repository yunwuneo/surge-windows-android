use crate::write_atomic;
use anyhow::{ensure, Context, Result};
use futures_util::StreamExt;
use ipnet::IpNet;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use surge_conf::{CachedRuleSet, RuleKind, SurgeConfig};

const CACHE_TTL_SECS: u64 = 12 * 3600;

#[derive(Debug, Clone, Default)]
pub struct ParsedRuleSet {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub ip_cidrs: Vec<String>,
    pub process_names: Vec<String>,
}

impl ParsedRuleSet {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.domain_keywords.is_empty()
            && self.ip_cidrs.is_empty()
            && self.process_names.is_empty()
    }

    pub fn to_singbox_source_json(&self) -> Value {
        // A Surge list matches any entry. Separate headless rules preserve that OR behavior.
        let rules: Vec<_> = [
            ("domain", &self.domains),
            ("domain_suffix", &self.domain_suffixes),
            ("domain_keyword", &self.domain_keywords),
            ("ip_cidr", &self.ip_cidrs),
            ("process_name", &self.process_names),
        ]
        .into_iter()
        .filter(|(_, patterns)| !patterns.is_empty())
        .map(|(key, patterns)| json!({ key: patterns }))
        .collect();
        json!({ "version": 3, "rules": rules })
    }
}

impl From<ParsedRuleSet> for CachedRuleSet {
    fn from(parsed: ParsedRuleSet) -> Self {
        Self {
            domains: parsed.domains,
            domain_suffixes: parsed.domain_suffixes,
            domain_keywords: parsed.domain_keywords,
            ip_cidrs: parsed.ip_cidrs,
            process_names: parsed.process_names,
        }
    }
}

pub fn remote_ruleset_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("rulesets").join("remote")
}

pub fn ruleset_tag_for_url(url: &str) -> String {
    format!("rs-{:016x}", fnv1a64(url.as_bytes()))
}

pub fn ruleset_json_path(data_dir: &Path, url: &str) -> PathBuf {
    remote_ruleset_dir(data_dir).join(format!("{}.json", ruleset_tag_for_url(url)))
}

pub fn ruleset_list_path(data_dir: &Path, url: &str) -> PathBuf {
    remote_ruleset_dir(data_dir).join(format!("{}.list", ruleset_tag_for_url(url)))
}

pub fn collect_remote_ruleset_urls(config: &SurgeConfig) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for rule in &config.rules {
        if matches!(rule.kind, RuleKind::RuleSet | RuleKind::DomainSet) {
            let trimmed = rule.pattern.trim();
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && seen.insert(trimmed.to_string())
            {
                urls.push(trimmed.to_string());
            }
        }
    }
    urls
}

/// Download and compile missing or stale remote Surge `RULE-SET` and `DOMAIN-SET` lists
/// into local `sing-box` headless source JSON files (`data_dir/rulesets/remote/rs-*.json`).
pub async fn sync_remote_rulesets(config: &SurgeConfig, data_dir: &Path) {
    let urls = collect_remote_ruleset_urls(config);
    if urls.is_empty() {
        return;
    }

    let dir = remote_ruleset_dir(data_dir);
    if let Err(err) = fs::create_dir_all(&dir) {
        tracing::warn!(%err, "Could not create the remote ruleset cache directory");
        return;
    }

    let client = match reqwest::Client::builder()
        .user_agent("Surge/5.0 surge-windows/0.1.0")
        .no_proxy()
        .timeout(Duration::from_secs(12))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(%err, "Could not initialize the remote ruleset download client");
            return;
        }
    };

    futures_util::stream::iter(urls)
        .for_each_concurrent(8, |url| {
            let client = client.clone();
            let data_dir = data_dir.to_path_buf();
            async move {
                let json_path = ruleset_json_path(&data_dir, &url);
                let list_path = ruleset_list_path(&data_dir, &url);

                let valid_json = read_cached_ruleset(&json_path).is_some();
                let fresh_list = is_fresh(&list_path);
                if valid_json && is_fresh(&json_path) && fresh_list && !list_is_newer(&list_path, &json_path) {
                    return;
                }

                // Repair old or malformed JSON using the list even if its TTL has expired.
                if (!valid_json || fresh_list) && recompile_cached_list(&list_path, &json_path).is_ok() {
                    return;
                }

                if let Err(err) = download_ruleset(&client, &url, &list_path, &json_path).await {
                    tracing::warn!(tag = %ruleset_tag_for_url(&url), error = %format_args!("{err:#}"), "Could not refresh remote ruleset");
                }
            }
        })
        .await;
}

async fn download_ruleset(
    client: &reqwest::Client,
    url: &str,
    list_path: &Path,
    json_path: &Path,
) -> Result<()> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    let response = response
        .error_for_status()
        .map_err(reqwest::Error::without_url)?;
    let raw = response.text().await.map_err(reqwest::Error::without_url)?;
    let parsed = parse_surge_ruleset_list(&raw);
    ensure!(!parsed.is_empty(), "downloaded list has no supported rules");
    write_atomic(list_path, raw.as_bytes()).context("writing downloaded ruleset list")?;
    write_ruleset_json(json_path, &parsed).context("writing compiled ruleset")
}

fn write_ruleset_json(path: &Path, parsed: &ParsedRuleSet) -> Result<()> {
    Ok(write_atomic(
        path,
        &serde_json::to_vec(&parsed.to_singbox_source_json())?,
    )?)
}

fn recompile_cached_list(list_path: &Path, json_path: &Path) -> Result<ParsedRuleSet> {
    let parsed = parse_surge_ruleset_list(&fs::read_to_string(list_path)?);
    ensure!(!parsed.is_empty(), "cached list has no supported rules");
    write_ruleset_json(json_path, &parsed)?;
    Ok(parsed)
}

fn read_cached_ruleset(path: &Path) -> Option<ParsedRuleSet> {
    let source: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    if source.as_object()?.len() != 2 || source["version"].as_u64() != Some(3) {
        return None;
    }

    let mut parsed = ParsedRuleSet::default();
    for rule in source["rules"].as_array()? {
        let fields = rule.as_object()?;
        if fields.len() != 1 {
            return None;
        }
        let (kind, patterns) = fields.iter().next()?;
        let target = match kind.as_str() {
            "domain" => &mut parsed.domains,
            "domain_suffix" => &mut parsed.domain_suffixes,
            "domain_keyword" => &mut parsed.domain_keywords,
            "ip_cidr" => &mut parsed.ip_cidrs,
            "process_name" => &mut parsed.process_names,
            _ => return None,
        };
        let patterns = patterns.as_array()?;
        if patterns.is_empty() {
            return None;
        }
        for pattern in patterns {
            let pattern = pattern.as_str()?;
            if pattern.trim().is_empty() || (kind == "ip_cidr" && pattern.parse::<IpNet>().is_err())
            {
                return None;
            }
            target.push(pattern.to_string());
        }
    }
    (!parsed.is_empty()).then_some(parsed)
}

fn load_cached_ruleset(data_dir: &Path, url: &str, json_path: &Path) -> Option<ParsedRuleSet> {
    let cached = read_cached_ruleset(json_path);
    let list_path = ruleset_list_path(data_dir, url);
    if cached.is_none() || list_is_newer(&list_path, json_path) {
        return recompile_cached_list(&list_path, json_path).ok().or(cached);
    }
    cached
}

/// Collect validated source paths and repair old JSON from cached lists, without network I/O.
pub fn load_cached_ruleset_json_map(
    config: &SurgeConfig,
    data_dir: &Path,
) -> BTreeMap<String, PathBuf> {
    let mut map = BTreeMap::new();
    for url in collect_remote_ruleset_urls(config) {
        let json_path = ruleset_json_path(data_dir, &url);
        if load_cached_ruleset(data_dir, &url, &json_path).is_some() {
            map.insert(url, json_path);
        }
    }
    map
}

/// Parse a Surge `.list` or `DOMAIN-SET` text into structured rule vectors.
pub fn parse_surge_ruleset_list(raw: &str) -> ParsedRuleSet {
    let mut domains = BTreeSet::new();
    let mut suffixes = BTreeSet::new();
    let mut keywords = BTreeSet::new();
    let mut ip_cidrs = BTreeSet::new();
    let mut process_names = BTreeSet::new();

    for line in raw.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }

        // Strip inline comments
        let clean = trimmed
            .split(" #")
            .next()
            .unwrap_or(trimmed)
            .split(" //")
            .next()
            .unwrap_or(trimmed)
            .trim();

        if clean.is_empty() {
            continue;
        }

        if let Some((kind_raw, rest)) = clean.split_once(',') {
            let kind = kind_raw.trim().to_ascii_uppercase();
            let pattern = rest
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if pattern.is_empty() {
                continue;
            }

            match kind.as_str() {
                "DOMAIN" => {
                    domains.insert(pattern.to_ascii_lowercase());
                }
                "DOMAIN-SUFFIX" => {
                    let s = pattern.trim_start_matches('.').to_ascii_lowercase();
                    if !s.is_empty() {
                        suffixes.insert(s);
                    }
                }
                "DOMAIN-KEYWORD" => {
                    keywords.insert(pattern.to_ascii_lowercase());
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Ok(net) = pattern.parse::<IpNet>() {
                        ip_cidrs.insert(net.to_string());
                    } else if let Ok(ip) = pattern.parse::<IpAddr>() {
                        ip_cidrs.insert(IpNet::from(ip).to_string());
                    }
                }
                "PROCESS-NAME" => {
                    process_names.insert(pattern.to_string());
                }
                _ => {}
            }
        } else if !clean.contains(' ') && clean.contains('.') {
            // DOMAIN-SET fallback syntax: `.example.com` or `example.com`
            if let Some(suf) = clean.strip_prefix('.') {
                if !suf.is_empty() {
                    suffixes.insert(suf.to_ascii_lowercase());
                }
            } else {
                domains.insert(clean.to_ascii_lowercase());
            }
        }
    }

    ParsedRuleSet {
        domains: domains.into_iter().collect(),
        domain_suffixes: suffixes.into_iter().collect(),
        domain_keywords: keywords.into_iter().collect(),
        ip_cidrs: ip_cidrs.into_iter().collect(),
        process_names: process_names.into_iter().collect(),
    }
}

/// Load the same validated rules used by sing-box for local rule tracing.
pub fn load_cached_surge_rulesets(
    config: &SurgeConfig,
    data_dir: &Path,
) -> BTreeMap<String, CachedRuleSet> {
    let mut map = BTreeMap::new();
    for url in collect_remote_ruleset_urls(config) {
        let json_path = ruleset_json_path(data_dir, &url);
        if let Some(parsed) = load_cached_ruleset(data_dir, &url, &json_path) {
            map.insert(url, parsed.into());
        }
    }
    map
}

fn is_fresh(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age.as_secs() < CACHE_TTL_SECS)
        .unwrap_or(false)
}

fn list_is_newer(list_path: &Path, json_path: &Path) -> bool {
    let modified = |path: &Path| fs::metadata(path).and_then(|meta| meta.modified());
    match (modified(list_path), modified(json_path)) {
        (Ok(list), Ok(json)) => list > json,
        _ => false,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_surge_list_into_singbox_source_ruleset() {
        let raw = r#"
# OpenAI rules
DOMAIN,chatgpt.com
DOMAIN-SUFFIX,openai.com
DOMAIN-KEYWORD,anthropic
IP-CIDR,17.0.0.0/8,no-resolve
PROCESS-NAME,ChatGPT.exe
"#;
        let parsed = parse_surge_ruleset_list(raw);
        assert_eq!(parsed.domains, vec!["chatgpt.com"]);
        assert_eq!(parsed.domain_suffixes, vec!["openai.com"]);
        assert_eq!(parsed.domain_keywords, vec!["anthropic"]);
        assert_eq!(parsed.ip_cidrs, vec!["17.0.0.0/8"]);
        assert_eq!(parsed.process_names, vec!["ChatGPT.exe"]);

        let val = parsed.to_singbox_source_json();
        assert_eq!(
            val,
            json!({"version": 3, "rules": [
                {"domain": ["chatgpt.com"]}, {"domain_suffix": ["openai.com"]},
                {"domain_keyword": ["anthropic"]}, {"ip_cidr": ["17.0.0.0/8"]},
                {"process_name": ["ChatGPT.exe"]}
            ]})
        );
    }

    #[test]
    fn migrates_fresh_legacy_json_and_repairs_invalid_or_missing_json() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://example.com/domains.list";
        let config = surge_conf::parse_surge_conf(&format!(
            "[Rule]\nDOMAIN-SET,{url},DIRECT\nRULE-SET,{url},DIRECT\n"
        ));
        assert_eq!(collect_remote_ruleset_urls(&config), vec![url]);
        fs::create_dir_all(remote_ruleset_dir(dir.path())).unwrap();
        let json_path = ruleset_json_path(dir.path(), url);
        let list_path = ruleset_list_path(dir.path(), url);
        for bad_json in [
            r#"{"version":3,"rules":[{"domain":["exact.example"],"domain_suffix":["suffix.example"]}]}"#,
            r#"{"version":3,"rules":[{"domain":[42]}]}"#,
            r#"{"version":3,"rules":[{"ip_cidr":["invalid/24"]}]}"#,
            r#"{"version":2,"rules":[{"domain":["exact.example"]}]}"#,
            r#"{"version":3,"rules":[{}]}"#,
            "broken JSON",
        ] {
            fs::write(&json_path, bad_json).unwrap();
            assert!(is_fresh(&json_path));
            assert!(read_cached_ruleset(&json_path).is_none());
            assert!(load_cached_ruleset_json_map(&config, dir.path()).is_empty());
            fs::write(&list_path, "exact.example\n.suffix.example\n").unwrap();
            assert_eq!(
                load_cached_ruleset_json_map(&config, dir.path()).get(url),
                Some(&json_path)
            );
            let migrated = read_cached_ruleset(&json_path).unwrap();
            assert_eq!(migrated.domains, ["exact.example"]);
            assert_eq!(migrated.domain_suffixes, ["suffix.example"]);
            fs::remove_file(&list_path).unwrap();
        }
        fs::remove_file(&json_path).unwrap();
        fs::write(&list_path, ".suffix.example\n").unwrap();
        let cached = load_cached_surge_rulesets(&config, dir.path());
        assert_eq!(cached[url].domain_suffixes, ["suffix.example"]);
        assert!(json_path.is_file());
    }

    #[tokio::test]
    async fn sync_repairs_legacy_json_from_list_or_download() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(remote_ruleset_dir(dir.path())).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let cached_url = format!("{origin}/cached.list");
        let missing_url = format!("{origin}/missing.list");
        let config = surge_conf::parse_surge_conf(&format!(
            "[Rule]\nDOMAIN-SET,{cached_url},DIRECT\nRULE-SET,{missing_url},DIRECT\n"
        ));
        for url in [&cached_url, &missing_url] {
            fs::write(ruleset_json_path(dir.path(), url), r#"{"version":3,"rules":[{"domain":["old.example"],"domain_suffix":["old.example"]}]}"#).unwrap();
        }
        fs::write(
            ruleset_list_path(dir.path(), &cached_url),
            ".cached.example\n",
        )
        .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(ruleset_list_path(dir.path(), &cached_url))
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(CACHE_TTL_SECS + 60))
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /missing.list HTTP/1.1\r\n"));
            let body = "DOMAIN,download.example\nIP-CIDR,203.0.113.0/24\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            sync_remote_rulesets(&config, dir.path()).await;
            server.await.unwrap();
        })
        .await
        .unwrap();
        let cached = load_cached_surge_rulesets(&config, dir.path());
        assert_eq!(cached[&cached_url].domain_suffixes, ["cached.example"]);
        assert_eq!(cached[&missing_url].domains, ["download.example"]);
        assert_eq!(cached[&missing_url].ip_cidrs, ["203.0.113.0/24"]);
    }
}

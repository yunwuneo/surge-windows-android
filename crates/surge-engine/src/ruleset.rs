use crate::remote_cache::{self, ExternalResourceKind};
use futures_util::StreamExt;
use ipnet::IpNet;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use surge_conf::{is_valid_android_package_name, CachedRuleSet, RuleKind, SurgeConfig};

#[derive(Debug, Clone, Default)]
pub struct ParsedRuleSet {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub ip_cidrs: Vec<String>,
    pub process_names: Vec<String>,
    pub package_names: Vec<String>,
}

impl ParsedRuleSet {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.domain_keywords.is_empty()
            && self.ip_cidrs.is_empty()
            && self.process_names.is_empty()
            && self.package_names.is_empty()
    }

    pub fn to_singbox_source_json(&self) -> Value {
        // A Surge list matches any entry. Separate headless rules preserve that OR behavior.
        let rules: Vec<_> = [
            ("domain", &self.domains),
            ("domain_suffix", &self.domain_suffixes),
            ("domain_keyword", &self.domain_keywords),
            ("ip_cidr", &self.ip_cidrs),
            ("process_name", &self.process_names),
            ("package_name", &self.package_names),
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
        Self::new(
            parsed.domains,
            parsed.domain_suffixes,
            parsed.domain_keywords,
            parsed.ip_cidrs,
            parsed.process_names,
            parsed.package_names,
        )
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

/// Refresh due rule lists without requiring a running engine.
pub async fn sync_remote_rulesets(config: &SurgeConfig, data_dir: &Path) {
    futures_util::stream::iter(remote_cache::load_resources(config, data_dir).into_values())
        .filter(|resource| {
            std::future::ready(
                resource.spec.kind != ExternalResourceKind::PolicyPath
                    && resource.is_due(chrono::Utc::now()),
            )
        })
        .for_each_concurrent(8, |resource| async move {
            let mut staged = remote_cache::fetch(data_dir, resource, false, async { None }).await;
            if staged.persist(data_dir).is_ok() {
                staged.keep_file();
                staged.next.gc(data_dir);
            }
        })
        .await;
}

pub(crate) fn read_ruleset_json(bytes: &[u8]) -> Option<ParsedRuleSet> {
    let source: Value = serde_json::from_slice(bytes).ok()?;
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
            "package_name" => &mut parsed.package_names,
            _ => return None,
        };
        let patterns = patterns.as_array()?;
        if patterns.is_empty() {
            return None;
        }
        for pattern in patterns {
            let pattern = pattern.as_str()?;
            let valid = match kind.as_str() {
                "domain" => valid_domain(pattern),
                "domain_suffix" => valid_domain(pattern.strip_prefix('.').unwrap_or(pattern)),
                "ip_cidr" => pattern.parse::<IpNet>().is_ok(),
                "package_name" => is_valid_android_package_name(pattern),
                _ => !pattern.trim().is_empty() && !pattern.chars().any(char::is_control),
            };
            if !valid {
                return None;
            }
            target.push(pattern.to_string());
        }
    }
    (!parsed.is_empty()).then_some(parsed)
}

pub(crate) fn load_legacy_ruleset(
    data_dir: &Path,
    url: &str,
) -> Option<(ParsedRuleSet, SystemTime)> {
    let json_path = ruleset_json_path(data_dir, url);
    let list_path = ruleset_list_path(data_dir, url);
    let modified = |path: &Path| fs::metadata(path).and_then(|meta| meta.modified()).ok();
    let json_time = modified(&json_path);
    let list_time = modified(&list_path);

    let from_json = || {
        let bytes =
            remote_cache::read_limited(&json_path, remote_cache::MAX_RULESET_CACHE_BYTES).ok()?;
        Some((read_ruleset_json(&bytes)?, json_time?))
    };
    let from_list = || {
        let bytes = remote_cache::read_limited(&list_path, remote_cache::MAX_RULESET_BYTES).ok()?;
        let parsed = parse_surge_ruleset_list(std::str::from_utf8(&bytes).ok()?);
        (!parsed.is_empty()).then_some((parsed, list_time?))
    };
    if list_time > json_time {
        from_list().or_else(from_json)
    } else {
        from_json().or_else(from_list)
    }
}

/// Collect validated source paths, including migrated legacy caches, without network I/O.
pub fn load_cached_ruleset_json_map(
    config: &SurgeConfig,
    data_dir: &Path,
) -> BTreeMap<String, PathBuf> {
    remote_cache::ResolvedResources::from_resources(
        config,
        &remote_cache::load_resources(config, data_dir),
        data_dir,
    )
    .remote_ruleset_paths
}

/// Parse a Surge `.list` or `DOMAIN-SET` text into structured rule vectors.
pub fn parse_surge_ruleset_list(raw: &str) -> ParsedRuleSet {
    let mut domains = BTreeSet::new();
    let mut suffixes = BTreeSet::new();
    let mut keywords = BTreeSet::new();
    let mut ip_cidrs = BTreeSet::new();
    let mut process_names = BTreeSet::new();
    let mut package_names = BTreeSet::new();

    let lines = raw
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with(['#', ';']) && !line.starts_with("//")
        });
    let leading = lines.clone().next().unwrap_or_default();
    if leading.starts_with('{')
        || (leading.starts_with('[') && !leading.eq_ignore_ascii_case("[Rule]"))
        || lines.clone().any(|line| {
            line.starts_with('<')
                || line.split_once(':').is_some_and(|(key, _)| {
                    matches!(
                        key.trim().trim_matches(['"', '\'']),
                        "proxies" | "proxy-groups" | "payload"
                    )
                })
        })
    {
        return ParsedRuleSet::default();
    }
    for trimmed in lines {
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
                "DOMAIN" if valid_domain(pattern) => {
                    domains.insert(pattern.to_ascii_lowercase());
                }
                "DOMAIN-SUFFIX" if valid_domain(pattern.trim_start_matches('.')) => {
                    let s = pattern.trim_start_matches('.').to_ascii_lowercase();
                    if !s.is_empty() {
                        suffixes.insert(s);
                    }
                }
                "DOMAIN-KEYWORD" if !pattern.chars().any(char::is_control) => {
                    keywords.insert(pattern.to_ascii_lowercase());
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Ok(net) = pattern.parse::<IpNet>() {
                        ip_cidrs.insert(net.to_string());
                    } else if let Ok(ip) = pattern.parse::<IpAddr>() {
                        ip_cidrs.insert(IpNet::from(ip).to_string());
                    }
                }
                "PROCESS-NAME" if !pattern.chars().any(char::is_control) => {
                    process_names.insert(pattern.to_string());
                }
                "PACKAGE-NAME" if is_valid_android_package_name(pattern) => {
                    package_names.insert(pattern.to_string());
                }
                _ => {}
            }
        } else if clean.contains('.') && valid_domain(clean.strip_prefix('.').unwrap_or(clean)) {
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
        package_names: package_names.into_iter().collect(),
    }
}

#[cfg(test)]
#[test]
fn package_entries_round_trip_through_ruleset_json_and_cache() {
    let parsed = parse_surge_ruleset_list(
        "PACKAGE-NAME,android\nPACKAGE-NAME,com.Exact\nPACKAGE-NAME,com.exact\n\
         PACKAGE-NAME,com.*\nPACKAGE-NAME,com.?\nPACKAGE-NAME,com..invalid",
    );
    assert_eq!(parsed.package_names, ["android", "com.Exact", "com.exact"]);
    let json = parsed.to_singbox_source_json();
    assert_eq!(
        json["rules"][0],
        json!({"package_name": ["android", "com.Exact", "com.exact"]})
    );
    let reparsed = read_ruleset_json(&serde_json::to_vec(&json).unwrap()).unwrap();
    assert_eq!(
        CachedRuleSet::from(reparsed).package_names,
        parsed.package_names
    );
    assert!(read_ruleset_json(br#"{"version":3,"rules":[{"package_name":["com.*"]}]}"#).is_none());
    let legacy =
        r#"{"domains":0,"domainSuffixes":0,"domainKeywords":0,"ipCidrs":0,"processNames":0}"#;
    let mut breakdown: remote_cache::RuleSetEntryBreakdown = serde_json::from_str(legacy).unwrap();
    assert_eq!(serde_json::to_string(&breakdown).unwrap(), legacy);
    breakdown.package_names = parsed.package_names.len();
    assert_eq!(serde_json::to_value(breakdown).unwrap()["packageNames"], 3);
}

fn valid_domain(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    !value.is_empty()
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        })
}

/// Load the same validated rules used by sing-box for local rule tracing.
pub fn load_cached_surge_rulesets(
    config: &SurgeConfig,
    data_dir: &Path,
) -> BTreeMap<String, CachedRuleSet> {
    remote_cache::ResolvedResources::from_resources(
        config,
        &remote_cache::load_resources(config, data_dir),
        data_dir,
    )
    .cached_rulesets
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
    fn rejects_non_domain_bare_lines_and_foreign_documents() {
        for input in [
            "# timestamp\n<!DOCTYPE html>\nDOMAIN,example.com",
            "{\"url\": \"https://example.com/path\"}",
            "payload:\nDOMAIN,example.com",
            "'payload': |\n  DOMAIN,example.com",
            "example.com/path\n\n<file.example>",
            "foo.example:443\na.b;cc\n\"quoted.example\"\nquoted.example'\nvalue=example.com\nfoo.(example.com)",
        ] {
            assert!(parse_surge_ruleset_list(input).is_empty(), "{input}");
        }
        let parsed =
            parse_surge_ruleset_list("\u{feff}Good.Example\n.suffix.example\nwrong.example/path");
        assert_eq!(parsed.domains, ["good.example"]);
        assert_eq!(parsed.domain_suffixes, ["suffix.example"]);
    }

    #[test]
    fn rejects_control_characters_in_keywords_and_process_names() {
        let parsed = parse_surge_ruleset_list(
            "DOMAIN-KEYWORD,valid\nDOMAIN-KEYWORD,in\tvalid\nPROCESS-NAME,app.exe\nPROCESS-NAME,bad\u{7f}.exe",
        );
        assert_eq!(parsed.domain_keywords, ["valid"]);
        assert_eq!(parsed.process_names, ["app.exe"]);
        assert!(
            read_ruleset_json(&serde_json::to_vec(&parsed.to_singbox_source_json()).unwrap())
                .is_some()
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
            assert!(read_ruleset_json(bad_json.as_bytes()).is_none());
            assert!(load_cached_ruleset_json_map(&config, dir.path()).is_empty());
            fs::write(&list_path, "exact.example\n.suffix.example\n").unwrap();
            let paths = load_cached_ruleset_json_map(&config, dir.path());
            let migrated_path = &paths[url];
            assert_ne!(migrated_path, &json_path);
            let migrated = read_ruleset_json(&fs::read(migrated_path).unwrap()).unwrap();
            assert_eq!(migrated.domains, ["exact.example"]);
            assert_eq!(migrated.domain_suffixes, ["suffix.example"]);
            fs::remove_file(&list_path).unwrap();
            fs::remove_file(migrated_path).unwrap();
            fs::remove_file(
                remote_ruleset_dir(dir.path())
                    .join(format!("{}.meta.json", ruleset_tag_for_url(url))),
            )
            .unwrap();
        }
        fs::remove_file(&json_path).unwrap();
        fs::write(&list_path, ".suffix.example\n").unwrap();
        let cached = load_cached_surge_rulesets(&config, dir.path());
        assert_eq!(
            cached[url].domain_suffixes,
            ["suffix.example".to_string()].into()
        );
        assert!(load_cached_ruleset_json_map(&config, dir.path())[url].is_file());
    }

    #[tokio::test]
    async fn sync_repairs_legacy_json_from_list_or_download() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(remote_ruleset_dir(dir.path())).unwrap();
        let (listener, origin) = crate::remote_cache::tests::listener().await;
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
        assert_eq!(
            cached[&cached_url].domain_suffixes,
            ["cached.example".to_string()].into()
        );
        assert_eq!(
            cached[&missing_url].domains,
            ["download.example".to_string()].into()
        );
        assert_eq!(
            cached[&missing_url].ip_cidrs,
            ["203.0.113.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
    }
}

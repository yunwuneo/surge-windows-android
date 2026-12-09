use crate::ast::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Split a Surge comma-delimited line while respecting nested parentheses and quotes.
pub fn split_surge_csv(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut paren_depth: usize = 0;
    let mut in_quotes = false;
    let mut prev_escape = false;

    for ch in input.chars() {
        if prev_escape {
            current.push(ch);
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' => {
                prev_escape = true;
                current.push(ch);
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            '(' if !in_quotes => {
                paren_depth += 1;
                current.push(ch);
            }
            ')' if !in_quotes => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if !in_quotes && paren_depth == 0 => {
                parts.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    if !current.trim().is_empty() || input.ends_with(',') {
        parts.push(current.trim().to_string());
    }
    parts
}

fn unquote(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && bytes[i] == b'\\' {
            escaped = true;
            continue;
        }
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            if bytes[i] == b'#' || bytes[i] == b';' {
                return line[..i - 1].trim_end();
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                return line[..i - 1].trim_end();
            }
        }
    }
    line
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MergeModifier {
    Replace,
    Append,
    Insert,
}

fn parse_merge_modifier(raw: &str) -> (MergeModifier, &str) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("%APPEND%") {
        (MergeModifier::Append, rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("%INSERT%") {
        (MergeModifier::Insert, rest.trim())
    } else {
        (MergeModifier::Replace, trimmed)
    }
}

fn merge_list_values(existing: &mut Vec<String>, raw_value: &str) {
    let (modifier, clean) = parse_merge_modifier(raw_value);
    let incoming: Vec<String> = split_surge_csv(clean)
        .into_iter()
        .map(|s| unquote(&s))
        .filter(|s| !s.is_empty())
        .collect();

    match modifier {
        MergeModifier::Replace => *existing = incoming,
        MergeModifier::Append => {
            for item in incoming {
                if !existing.contains(&item) {
                    existing.push(item);
                }
            }
        }
        MergeModifier::Insert => {
            let mut combined = incoming;
            for item in existing.drain(..) {
                if !combined.contains(&item) {
                    combined.push(item);
                }
            }
            *existing = combined;
        }
    }
}

pub fn parse_surge_conf(content: &str) -> SurgeConfig {
    resolve_surge_config(&parse_surge_conf_raw(content), &BTreeMap::new())
}

pub fn parse_surge_conf_raw(content: &str) -> SurgeConfig {
    let mut cfg = SurgeConfig::default();
    parse_into_config(&mut cfg, content, "profile", false);
    cfg
}

fn mitm_ca_values(
    content: &str,
) -> impl Iterator<Item = (&'static str, std::ops::Range<usize>)> + '_ {
    let without_bom = content.trim_start_matches('\u{feff}');
    let mut offset = content.len() - without_bom.len();
    let mut in_mitm = false;
    without_bom.split_inclusive('\n').filter_map(move |raw| {
        let trimmed = raw.trim_start();
        let start = offset + raw.len() - trimmed.len();
        offset += raw.len();
        if trimmed.starts_with(['#', ';']) || trimmed.starts_with("//") {
            return None;
        }
        let line = strip_inline_comment(trimmed.trim_end());
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            in_mitm = section.trim().eq_ignore_ascii_case("mitm");
            return None;
        }
        if !in_mitm {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        let key = ["ca-p12", "ca-passphrase"]
            .into_iter()
            .find(|candidate| key.trim().eq_ignore_ascii_case(candidate))?;
        let start = start + line.len() - value.trim_start().len();
        Some((key, start..start + value.trim().len()))
    })
}

fn replace_mitm_ca_values(
    content: &str,
    mut replacement: impl FnMut(&'static str, &str) -> Option<String>,
) -> Option<String> {
    let mut result = String::with_capacity(content.len());
    let mut end = 0;
    for (key, range) in mitm_ca_values(content) {
        result.push_str(&content[end..range.start]);
        result.push_str(&replacement(key, &content[range.clone()])?);
        end = range.end;
    }
    result.push_str(&content[end..]);
    Some(result)
}

/// Hides imported CA fields in the editable profile while preserving the surrounding text.
pub fn redact_mitm_ca_values(content: &str) -> String {
    let mut occurrences = BTreeMap::new();
    replace_mitm_ca_values(content, |key, _| {
        let index = occurrences.entry(key).or_insert(0);
        *index += 1;
        Some(format!("<redacted:{}>", *index))
    })
    .expect("every CA value has a placeholder")
}

/// Resolves editor placeholders against the active source profile before saving.
pub fn restore_mitm_ca_values(content: &str, source: &str) -> Option<String> {
    let mut values = BTreeMap::<_, Vec<_>>::new();
    for (key, range) in mitm_ca_values(source) {
        values.entry(key).or_default().push(&source[range]);
    }
    replace_mitm_ca_values(content, |key, value| {
        let Some(index) = value
            .strip_prefix("<redacted:")
            .and_then(|index| index.strip_suffix('>'))
            .and_then(|index| index.parse::<usize>().ok())
        else {
            return Some(value.to_owned());
        };
        Some(values.get(key)?.get(index.checked_sub(1)?)?.to_string())
    })
}

pub fn parse_sgmodule_meta(content: &str) -> SgModuleMeta {
    let mut meta = SgModuleMeta {
        name: "Unnamed Module".to_string(),
        ..Default::default()
    };

    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("#!name") {
            meta.name = rest.trim_start_matches('=').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("#!desc") {
            meta.desc = rest.trim_start_matches('=').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("#!category") {
            meta.category = Some(rest.trim_start_matches('=').trim().to_string());
        } else if let Some(rest) = line.strip_prefix("#!arguments-desc") {
            meta.arguments_desc = Some(rest.trim_start_matches('=').trim().to_string());
        } else if let Some(rest) = line.strip_prefix("#!arguments") {
            let args_str = rest.trim_start_matches('=').trim();
            for pair in split_surge_csv(args_str) {
                if let Some((k, v)) = pair.split_once(':') {
                    meta.default_arguments
                        .insert(k.trim().to_string(), unquote(v));
                }
            }
        }
    }
    meta
}

impl SurgeConfig {
    /// Merge a Surge `.sgmodule` with `#!arguments` substitution (`{{{key}}}`) and `%APPEND%` / `%INSERT%`.
    pub fn apply_sgmodule(&mut self, module_content: &str, overrides: &BTreeMap<String, String>) {
        self.apply_sgmodule_raw(module_content, overrides);
        *self = resolve_surge_config(self, &BTreeMap::new());
    }

    pub fn apply_sgmodule_raw(
        &mut self,
        module_content: &str,
        overrides: &BTreeMap<String, String>,
    ) {
        if let Some(base) = self.resolution_base.take() {
            *self = Arc::unwrap_or_clone(base);
        }
        let mut meta = parse_sgmodule_meta(module_content);
        let mut resolved_args = meta.default_arguments.clone();
        for (k, v) in overrides {
            resolved_args.insert(k.clone(), v.clone());
        }

        let mut rendered = module_content.to_string();
        for (k, v) in &resolved_args {
            let placeholder = format!("{{{{{{{k}}}}}}}");
            rendered = rendered.replace(&placeholder, v);
        }

        let source_label = format!("module:{}", meta.name);
        parse_into_config(self, &rendered, &source_label, true);
        let ca_templates: Vec<_> = mitm_ca_values(module_content)
            .map(|(_, range)| &module_content[range])
            .collect();
        meta.default_arguments.retain(|key, _| {
            let placeholder = format!("{{{{{{{key}}}}}}}");
            !ca_templates
                .iter()
                .any(|value| value.contains(&placeholder))
        });
        self.applied_modules.push(meta);
    }
}

pub fn resolve_surge_config(
    base: &SurgeConfig,
    external_proxies: &BTreeMap<String, Vec<ProxyNode>>,
) -> SurgeConfig {
    let raw = base.resolution_base.as_deref().unwrap_or(base);
    let mut resolved = raw.clone();
    resolved.resolution_base = Some(
        base.resolution_base
            .clone()
            .unwrap_or_else(|| Arc::new(raw.clone())),
    );

    let mut names: BTreeSet<_> = raw.proxies.iter().map(|p| p.name.clone()).collect();
    names.extend(raw.proxy_groups.iter().map(|g| g.name.clone()));
    let mut imported = BTreeMap::new();
    for group in &raw.proxy_groups {
        let Some(url) = group.policy_path.as_deref() else {
            continue;
        };
        if !url.starts_with("http://") && !url.starts_with("https://") {
            resolved
                .diagnostics
                .push(group_warning(group, "已忽略非 HTTP(S) 的 policy-path"));
            continue;
        }
        imported.entry(url).or_insert_with(|| {
            let mut mapping = Vec::new();
            let mut seen = BTreeSet::new();
            for node in external_proxies.get(url).into_iter().flatten() {
                if matches!(
                    node.name.to_ascii_uppercase().as_str(),
                    "DIRECT"
                        | "REJECT"
                        | "REJECT-TINYGIF"
                        | "REJECT-DROP"
                        | "REJECT-NO-DROP"
                        | "GLOBAL"
                ) {
                    resolved
                        .diagnostics
                        .push(group_warning(group, "已跳过使用保留名称的订阅节点"));
                    continue;
                }
                if !seen.insert(&node.name) {
                    resolved
                        .diagnostics
                        .push(group_warning(group, "已跳过订阅中的重名节点"));
                    continue;
                }
                let mut effective = node.clone();
                if !names.insert(node.name.clone()) {
                    let alias = format!("{} [{}]", node.name, group.name);
                    effective.name = alias.clone();
                    let mut suffix = 2;
                    while !names.insert(effective.name.clone()) {
                        effective.name = format!("{alias} #{suffix}");
                        suffix += 1;
                    }
                    resolved
                        .diagnostics
                        .push(group_warning(group, "已为名称冲突的订阅节点生成别名"));
                }
                mapping.push((node.name.clone(), effective.name.clone()));
                resolved.proxies.push(effective);
            }
            mapping
        });
    }

    let mut expansion = GroupExpansion {
        groups: raw
            .proxy_groups
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect(),
        local: raw
            .proxies
            .iter()
            .map(|p| (p.name.clone(), p.name.clone()))
            .collect(),
        imported,
        visiting: BTreeSet::new(),
        expanded: BTreeMap::new(),
        diagnostics: &mut resolved.diagnostics,
    };
    for group in &raw.proxy_groups {
        expansion.expand(group);
    }
    for group in &mut resolved.proxy_groups {
        group.proxies = expansion
            .expanded
            .remove(group.name.as_str())
            .unwrap_or_default()
            .into_iter()
            .map(|(_, effective)| effective)
            .collect();
        if group.proxies.is_empty() {
            group.proxies.push("DIRECT".to_string());
            if group.policy_path.is_some()
                || group.policy_regex_filter.is_some()
                || !group.include_other_groups.is_empty()
            {
                expansion
                    .diagnostics
                    .push(group_warning(group, "策略组没有可用成员，已使用 DIRECT"));
            }
        }
    }
    resolved
}

type GroupMember = (String, String);

struct GroupExpansion<'a> {
    groups: BTreeMap<&'a str, &'a ProxyGroup>,
    local: Vec<GroupMember>,
    imported: BTreeMap<&'a str, Vec<GroupMember>>,
    visiting: BTreeSet<&'a str>,
    expanded: BTreeMap<&'a str, Vec<GroupMember>>,
    diagnostics: &'a mut Vec<ParseDiagnostic>,
}

impl<'a> GroupExpansion<'a> {
    fn expand(&mut self, group: &'a ProxyGroup) {
        if self.expanded.contains_key(group.name.as_str()) {
            return;
        }
        self.visiting.insert(&group.name);
        let mut seen = BTreeSet::new();
        let mut members: Vec<_> = group
            .proxies
            .iter()
            .filter(|p| seen.insert((*p).clone()))
            .map(|p| (p.clone(), p.clone()))
            .collect();
        let mut dynamic = Vec::new();
        if let Some(list) = group
            .policy_path
            .as_deref()
            .and_then(|url| self.imported.get(url))
        {
            dynamic.extend_from_slice(list);
        }
        if group.include_all_proxies {
            dynamic.extend_from_slice(&self.local);
        }
        for name in &group.include_other_groups {
            if self.visiting.contains(name.as_str()) {
                self.diagnostics.push(group_warning(
                    group,
                    "include-other-group 存在循环依赖，已跳过该引用",
                ));
            } else if let Some(&other) = self.groups.get(name.as_str()) {
                self.expand(other);
                dynamic.extend_from_slice(&self.expanded[name.as_str()]);
            } else {
                self.diagnostics.push(group_warning(
                    group,
                    "include-other-group 引用的策略组不存在",
                ));
            }
        }
        if let Some(pattern) = &group.policy_regex_filter {
            if group.policy_path.is_none()
                && group.include_other_groups.is_empty()
                && !group.include_all_proxies
            {
                self.diagnostics.push(group_warning(
                    group,
                    "policy-regex-filter 未配置动态导入来源",
                ));
            }
            match regex::Regex::new(pattern) {
                Ok(regex) => dynamic.retain(|(original, _)| regex.is_match(original)),
                Err(_) => {
                    dynamic.clear();
                    self.diagnostics.push(group_warning(
                        group,
                        "policy-regex-filter 无效，已拒绝动态成员",
                    ));
                }
            }
        }
        members.extend(
            dynamic
                .into_iter()
                .filter(|(_, effective)| seen.insert(effective.clone())),
        );
        self.visiting.remove(group.name.as_str());
        self.expanded.insert(&group.name, members);
    }
}

fn group_warning(group: &ProxyGroup, message: &str) -> ParseDiagnostic {
    ParseDiagnostic {
        severity: DiagnosticSeverity::Warning,
        line_number: group.line_number,
        section: "Proxy Group".to_string(),
        message: message.to_string(),
    }
}

fn parse_into_config(cfg: &mut SurgeConfig, content: &str, source: &str, is_module: bool) {
    let mut current_section = String::new();
    let mut module_rules: Vec<SurgeRule> = Vec::new();
    let mut url_rewrites = Vec::new();
    let mut map_locals = Vec::new();

    for (idx, raw_line) in content.trim_start_matches('\u{feff}').lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("#!MANAGED-CONFIG") {
            if !is_module {
                cfg.managed = Some(parse_managed_header(rest.trim()));
            }
            continue;
        }

        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//") {
            continue;
        }

        let clean_line = strip_inline_comment(trimmed);
        if clean_line.is_empty() {
            continue;
        }

        if clean_line.starts_with('[') && clean_line.ends_with(']') {
            current_section = clean_line[1..clean_line.len() - 1].trim().to_string();
            continue;
        }

        match current_section.to_ascii_lowercase().as_str() {
            "general" => parse_general_line(&mut cfg.general, clean_line),
            "proxy" => match parse_proxy_line(clean_line, line_no, source) {
                Ok(Some((node, maybe_diag))) => {
                    if let Some(d) = maybe_diag {
                        cfg.diagnostics.push(d);
                    }
                    cfg.proxies.retain(|existing| existing.name != node.name);
                    cfg.proxies.push(node);
                }
                Ok(None) => {}
                Err(diag) => cfg.diagnostics.push(diag),
            },
            "proxy group" => {
                match parse_proxy_group_line(clean_line, line_no, source, &mut cfg.diagnostics) {
                    Ok(group) => {
                        cfg.proxy_groups
                            .retain(|existing| existing.name != group.name);
                        cfg.proxy_groups.push(group);
                    }
                    Err(diag) => cfg.diagnostics.push(diag),
                }
            }
            "rule" => match parse_rule_line(clean_line, line_no, source, &mut cfg.diagnostics) {
                Ok(rule) => {
                    if is_module {
                        module_rules.push(rule);
                    } else {
                        cfg.rules.push(rule);
                    }
                }
                Err(diag) => cfg.diagnostics.push(diag),
            },
            "host" => {
                if let Some((k, v)) = clean_line.split_once('=') {
                    cfg.hosts.push(HostEntry {
                        pattern: k.trim().to_string(),
                        value: v.trim().to_string(),
                        line_number: line_no,
                        source: source.to_string(),
                    });
                }
            }
            "url rewrite" => match parse_url_rewrite_line(clean_line, line_no, source) {
                Some(entry) => url_rewrites.push(entry),
                None => cfg.diagnostics.push(mitm_diagnostic(
                    DiagnosticSeverity::Warning,
                    line_no,
                    "URL Rewrite",
                    "无效的 URL Rewrite 条目",
                )),
            },
            "header rewrite" => match parse_header_rewrite_line(clean_line, line_no, source) {
                Some(entry) => cfg.header_rewrites.push(entry),
                None => cfg.diagnostics.push(mitm_diagnostic(
                    DiagnosticSeverity::Warning,
                    line_no,
                    "Header Rewrite",
                    "无效的 Header Rewrite 条目",
                )),
            },
            "map local" => {
                match parse_map_local_line(clean_line, line_no, source) {
                    Ok(entry) => {
                        if entry.data_type == MapLocalDataType::File {
                            cfg.diagnostics.push(mitm_diagnostic(DiagnosticSeverity::Warning, line_no, "Map Local", "Phase 2B 禁止 Map Local 读取本地文件，仅支持内联 text/base64/tiny-gif"));
                        }
                        map_locals.push(entry);
                    }
                    Err(message) => cfg.diagnostics.push(mitm_diagnostic(
                        DiagnosticSeverity::Warning,
                        line_no,
                        "Map Local",
                        message,
                    )),
                }
            }
            "mitm" => parse_mitm_line(&mut cfg.mitm, clean_line, line_no, &mut cfg.diagnostics),
            "script" => match parse_script_line(clean_line, line_no, source) {
                Some(script) => {
                    if !matches!(
                        script.kind,
                        ScriptKind::HttpRequest | ScriptKind::HttpResponse
                    ) {
                        cfg.diagnostics.push(mitm_diagnostic(
                            DiagnosticSeverity::Info,
                            line_no,
                            "Script",
                            "已识别脚本条目，当前仅执行 HTTP 请求和响应脚本",
                        ));
                    }
                    cfg.scripts.retain(|old| old.name != script.name);
                    cfg.scripts.push(script);
                }
                None => cfg.diagnostics.push(mitm_diagnostic(
                    DiagnosticSeverity::Warning,
                    line_no,
                    "Script",
                    "无效的 Script 条目",
                )),
            },
            _ => {}
        }
    }

    if is_module && !module_rules.is_empty() {
        // Surge inserts module rules right before `FINAL` so module overrides win!
        let insert_pos = cfg
            .rules
            .iter()
            .position(|r| r.kind == RuleKind::Final)
            .unwrap_or(cfg.rules.len());
        cfg.rules.splice(insert_pos..insert_pos, module_rules);
    }
    let url_index = cfg
        .url_rewrites
        .iter()
        .position(|entry| entry.source == "profile")
        .filter(|_| is_module)
        .unwrap_or(cfg.url_rewrites.len());
    cfg.url_rewrites.splice(url_index..url_index, url_rewrites);
    let map_index = cfg
        .map_locals
        .iter()
        .position(|entry| entry.source == "profile")
        .filter(|_| is_module)
        .unwrap_or(cfg.map_locals.len());
    cfg.map_locals.splice(map_index..map_index, map_locals);
    for (idx, rule) in cfg.rules.iter_mut().enumerate() {
        rule.id = idx + 1;
    }
}

fn parse_managed_header(rest: &str) -> ManagedConfigMeta {
    let mut url = String::new();
    let mut interval_secs = None;
    let mut strict = false;

    for (i, token) in rest.split_whitespace().enumerate() {
        if i == 0 {
            url = token.to_string();
        } else if let Some(val) = token.strip_prefix("interval=") {
            interval_secs = val.parse::<u64>().ok();
        } else if let Some(val) = token.strip_prefix("strict=") {
            strict = val.eq_ignore_ascii_case("true") || val == "1";
        }
    }

    ManagedConfigMeta {
        url,
        interval_secs,
        strict,
    }
}

fn parse_general_line(general: &mut GeneralConfig, line: &str) {
    let Some((raw_key, raw_val)) = line.split_once('=') else {
        return;
    };
    let key = raw_key.trim().to_ascii_lowercase();
    let val = raw_val.trim();

    match key.as_str() {
        "loglevel" => general.loglevel = val.to_ascii_lowercase(),
        "dns-server" => merge_list_values(&mut general.dns_servers, val),
        "encrypted-dns-server" | "doh-server" => {
            merge_list_values(&mut general.encrypted_dns_servers, val)
        }
        "skip-proxy" => merge_list_values(&mut general.skip_proxy, val),
        "ipv6" => general.ipv6 = val.eq_ignore_ascii_case("true") || val == "1",
        "http-listen" => general.http_listen = val.to_string(),
        "socks5-listen" => general.socks5_listen = val.to_string(),
        "internet-test-url" => general.internet_test_url = unquote(val),
        "proxy-test-url" => general.proxy_test_url = unquote(val),
        "test-timeout" => {
            if let Ok(secs) = val.parse::<u64>() {
                general.test_timeout_secs = secs.clamp(1, 60);
            }
        }
        "tun-included-routes" => merge_list_values(&mut general.tun_included_routes, val),
        "tun-excluded-routes" => merge_list_values(&mut general.tun_excluded_routes, val),
        _ => {
            general.extra.insert(key, val.to_string());
        }
    }
}

pub fn parse_proxy_list_text(content: &str, source_label: &str) -> ParsedProxyList {
    let content = content.trim_start_matches('\u{feff}');
    let lines: Vec<_> = content
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(['#', ';']) || trimmed.starts_with("//") {
                return None;
            }
            Some((index + 1, strip_inline_comment(trimmed)))
        })
        .collect();
    let mut parsed = ParsedProxyList::default();
    let Some(&(first_number, first_line)) = lines.first() else {
        parsed.diagnostics.push(proxy_list_diagnostic(
            0,
            DiagnosticSeverity::Error,
            "订阅未包含代理定义",
        ));
        return parsed;
    };
    let invalid_format = if lines.iter().any(|(_, line)| line.starts_with('<')) {
        Some("订阅返回了 HTML 或 XML")
    } else if first_line.starts_with('{')
        || (first_line.starts_with('[') && section_name(first_line).is_none())
    {
        Some("订阅返回了 JSON 或无效节头")
    } else if lines.iter().any(|(_, line)| {
        line.split_once(':').is_some_and(|(key, _)| {
            matches!(
                key.trim().trim_matches(['"', '\'']),
                "proxies" | "proxy-groups" | "payload"
            )
        })
    }) {
        Some("订阅返回了 Clash YAML")
    } else if is_base64_list(lines.iter().map(|(_, line)| *line)) {
        Some("订阅返回了 Base64 编码文本")
    } else {
        None
    };
    if let Some(message) = invalid_format {
        parsed.diagnostics.push(proxy_list_diagnostic(
            first_number,
            DiagnosticSeverity::Error,
            message,
        ));
        return parsed;
    }

    let mut proxy_section = !lines.iter().any(|(_, line)| section_name(line).is_some());
    for (number, line) in lines {
        if let Some(section) = section_name(line) {
            proxy_section = section.eq_ignore_ascii_case("proxy");
            continue;
        }
        if !proxy_section {
            continue;
        }
        match parse_proxy_line(line, number, source_label) {
            Ok(Some((node, warning))) if valid_remote_proxy(&node) => {
                if let Some(warning) = warning {
                    if node.protocol == ProxyProtocol::Vless {
                        parsed.diagnostics.push(warning);
                    } else {
                        parsed.diagnostics.push(proxy_list_diagnostic(
                            number,
                            DiagnosticSeverity::Warning,
                            "代理使用了当前内核不支持的 Surge 协议",
                        ));
                    }
                }
                parsed.proxies.push(node);
            }
            _ => parsed.diagnostics.push(proxy_list_diagnostic(
                number,
                DiagnosticSeverity::Warning,
                "代理定义的名称、协议、地址或端口无效",
            )),
        }
    }
    if parsed.proxies.is_empty() {
        parsed.diagnostics.push(proxy_list_diagnostic(
            first_number,
            DiagnosticSeverity::Error,
            "订阅未包含有效的 Surge 代理定义",
        ));
    }
    parsed
}

fn section_name(line: &str) -> Option<&str> {
    let name = line.strip_prefix('[')?.strip_suffix(']')?.trim();
    (name.starts_with(|c: char| c.is_alphabetic())
        && !matches!(name, "true" | "false" | "null")
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-')))
    .then_some(name)
}

fn is_base64_list<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    let mut size = 0;
    let mut padding = 0;
    for byte in lines
        .flat_map(str::bytes)
        .filter(|byte| !byte.is_ascii_whitespace())
    {
        match byte {
            b'=' if padding < 2 => padding += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_' if padding == 0 => {
                size += 1
            }
            _ => return false,
        }
    }
    size > 0
}

fn valid_remote_proxy(node: &ProxyNode) -> bool {
    if node.name.is_empty()
        || node.name.contains(['<', '>'])
        || node.name.chars().any(char::is_control)
    {
        return false;
    }
    match &node.protocol {
        ProxyProtocol::Direct | ProxyProtocol::Reject | ProxyProtocol::WireGuard => return true,
        ProxyProtocol::Unsupported(protocol)
            if !matches!(
                protocol.as_str(),
                "snell" | "ssh" | "tuic-v4" | "mieru" | "shadowtls"
            ) =>
        {
            return false
        }
        _ => {}
    }
    node.port > 0
        && !node.server.is_empty()
        && node
            .server
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

fn proxy_list_diagnostic(
    line_number: usize,
    severity: DiagnosticSeverity,
    message: &str,
) -> ParseDiagnostic {
    ParseDiagnostic {
        severity,
        line_number,
        section: "Proxy".to_string(),
        message: message.to_string(),
    }
}

fn parse_proxy_line(
    line: &str,
    line_no: usize,
    source: &str,
) -> Result<Option<(ProxyNode, Option<ParseDiagnostic>)>, ParseDiagnostic> {
    let Some((raw_name, rhs)) = line.split_once('=') else {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy".to_string(),
            message: "无法解析代理定义（缺少 '='）".to_string(),
        });
    };

    let name = raw_name.trim().to_string();
    let tokens = split_surge_csv(rhs);
    if tokens.is_empty() {
        return Ok(None);
    }

    let proto_raw = tokens[0].to_ascii_lowercase();
    if matches!(
        proto_raw.as_str(),
        "direct" | "reject" | "reject-tinygif" | "reject-drop" | "reject-no-drop"
    ) {
        let protocol = if proto_raw == "direct" {
            ProxyProtocol::Direct
        } else {
            ProxyProtocol::Reject
        };
        return Ok(Some((
            ProxyNode {
                name,
                protocol,
                server: String::new(),
                port: 0,
                params: BTreeMap::new(),
                line_number: line_no,
                source: source.to_string(),
            },
            None,
        )));
    }

    let mut params = BTreeMap::new();
    let mut positional = Vec::new();
    for token in tokens.iter().skip(1) {
        if let Some((k, v)) = token.split_once('=') {
            params.insert(k.trim().to_ascii_lowercase(), unquote(v));
        } else if !token.is_empty() {
            positional.push(unquote(token));
        }
    }

    let protocol = match proto_raw.as_str() {
        "ss" | "custom" => ProxyProtocol::Shadowsocks,
        "trojan" => ProxyProtocol::Trojan,
        "vmess" => ProxyProtocol::VMess,
        "vless" => ProxyProtocol::Vless,
        "hysteria2" | "hy2" => ProxyProtocol::Hysteria2,
        "tuic" | "tuic-v5" => ProxyProtocol::Tuic,
        "wireguard" => ProxyProtocol::WireGuard,
        "http" => ProxyProtocol::Http,
        "https" => ProxyProtocol::Https,
        "socks5" => ProxyProtocol::Socks5,
        "socks5-tls" => ProxyProtocol::Socks5Tls,
        "anytls" => ProxyProtocol::AnyTls,
        "external" => ProxyProtocol::External,
        other => ProxyProtocol::Unsupported(other.to_string()),
    };

    let server = positional.first().cloned().unwrap_or_default();
    let port = positional
        .get(1)
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(0);

    // Legacy `custom` Shadowsocks syntax: `Name = custom, server, port, cipher, password, ...`
    if proto_raw == "custom" {
        if let Some(cipher) = positional.get(2) {
            params
                .entry("encrypt-method".to_string())
                .or_insert_with(|| cipher.clone());
        }
        if let Some(pwd) = positional.get(3) {
            params
                .entry("password".to_string())
                .or_insert_with(|| pwd.clone());
        }
    } else if matches!(
        protocol,
        ProxyProtocol::Http
            | ProxyProtocol::Https
            | ProxyProtocol::Socks5
            | ProxyProtocol::Socks5Tls
    ) {
        if let Some(user) = positional.get(2) {
            params
                .entry("username".to_string())
                .or_insert_with(|| user.clone());
        }
        if let Some(pwd) = positional.get(3) {
            params
                .entry("password".to_string())
                .or_insert_with(|| pwd.clone());
        }
    }

    let diagnostic = match &protocol {
        ProxyProtocol::Vless if positional.len() > 2 => Some(proxy_list_diagnostic(
            line_no,
            DiagnosticSeverity::Warning,
            &format!("节点 '{name}' 包含未识别的额外位置参数。alpn 包含多个值时请用引号包裹。"),
        )),
        ProxyProtocol::Unsupported(raw) if raw == "snell" => Some(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy".to_string(),
            message: format!(
                "节点 '{name}' 使用闭源私有协议 Snell，sing-box 无法原生连接，编译时将安全降级跳过。"
            ),
        }),
        ProxyProtocol::Unsupported(raw) => Some(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy".to_string(),
            message: format!("节点 '{name}' 使用暂未映射的协议 '{raw}'。"),
        }),
        _ => None,
    };

    Ok(Some((
        ProxyNode {
            name,
            protocol,
            server,
            port,
            params,
            line_number: line_no,
            source: source.to_string(),
        },
        diagnostic,
    )))
}

fn parse_proxy_group_line(
    line: &str,
    line_no: usize,
    source: &str,
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> Result<ProxyGroup, ParseDiagnostic> {
    let Some((raw_name, rhs)) = line.split_once('=') else {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy Group".to_string(),
            message: "策略组格式错误（缺少 '='）".to_string(),
        });
    };

    let name = raw_name.trim().to_string();
    let tokens = split_surge_csv(rhs);
    if tokens.is_empty() {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy Group".to_string(),
            message: format!("策略组 '{name}' 内容为空"),
        });
    }

    let kind = match tokens[0].to_ascii_lowercase().as_str() {
        "select" => ProxyGroupKind::Select,
        "url-test" => ProxyGroupKind::UrlTest,
        "fallback" => ProxyGroupKind::Fallback,
        "load-balance" => ProxyGroupKind::LoadBalance,
        "smart" => ProxyGroupKind::Smart,
        "subnet" | "ssid" => ProxyGroupKind::Subnet,
        _ => ProxyGroupKind::Select,
    };

    let mut proxies = Vec::new();
    let mut include_other_groups = Vec::new();
    let mut policy_path = None;
    let mut policy_regex_filter = None;
    let mut include_all_proxies = false;
    let mut update_interval_secs = None;
    let mut hidden = false;
    let mut no_alert = false;
    let mut test_url = None;
    let mut interval_secs = None;
    let mut tolerance_ms = None;

    for token in tokens.iter().skip(1) {
        if let Some((k, v)) = token.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = unquote(v);
            match key.as_str() {
                "url" => test_url = Some(val),
                "interval" => interval_secs = val.parse::<u64>().ok(),
                "tolerance" => tolerance_ms = val.parse::<u64>().ok(),
                "policy-path" => policy_path = Some(val),
                "policy-regex-filter" => policy_regex_filter = Some(val),
                "include-all-proxies" => include_all_proxies = parse_flag(&val),
                "update-interval" => {
                    update_interval_secs =
                        parse_update_interval(&val, line_no, "Proxy Group", diagnostics)
                }
                "hidden" => hidden = parse_flag(&val),
                "no-alert" => no_alert = parse_flag(&val),
                "include-other-group" => {
                    for g in split_surge_csv(&val) {
                        if !g.is_empty() {
                            include_other_groups.push(unquote(&g));
                        }
                    }
                }
                _ => {}
            }
        } else if !token.is_empty() {
            proxies.push(unquote(token));
        }
    }

    Ok(ProxyGroup {
        name,
        kind,
        proxies,
        include_other_groups,
        policy_path,
        policy_regex_filter,
        include_all_proxies,
        update_interval_secs,
        hidden,
        no_alert,
        test_url,
        interval_secs,
        tolerance_ms,
        line_number: line_no,
        source: source.to_string(),
    })
}

/// Parse the action-free clauses of a logical rule using the regular rule syntax.
pub fn parse_logical_rule_clauses(rule: &SurgeRule) -> Option<Vec<SurgeRule>> {
    fn unwrap(value: &str) -> &str {
        value
            .strip_prefix('(')
            .and_then(|value| value.strip_suffix(')'))
            .unwrap_or(value)
    }
    let inner = unwrap(rule.pattern.trim());
    let clauses = if rule.kind == RuleKind::Not && !inner.starts_with('(') {
        vec![inner.to_owned()]
    } else {
        split_surge_csv(inner)
    };
    if clauses.is_empty() || (rule.kind == RuleKind::Not && clauses.len() != 1) {
        return None;
    }
    clauses
        .iter()
        .map(|clause| {
            let parts = split_surge_csv(unwrap(clause.trim()));
            let [kind, pattern, options @ ..] = parts.as_slice() else {
                return None;
            };
            if kind.eq_ignore_ascii_case("FINAL") || pattern.is_empty() {
                return None;
            }
            let line = format!("{kind},{pattern},DIRECT,{}", options.join(","));
            parse_rule_line(&line, rule.line_number, &rule.source, &mut Vec::new()).ok()
        })
        .collect()
}

fn parse_rule_line(
    line: &str,
    line_no: usize,
    source: &str,
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> Result<SurgeRule, ParseDiagnostic> {
    let tokens = split_surge_csv(line);
    if tokens.len() < 2 {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Rule".to_string(),
            message: "规则字段不足".to_string(),
        });
    }

    let kind_raw = tokens[0].to_ascii_uppercase();
    let kind = match kind_raw.as_str() {
        "DOMAIN" => RuleKind::Domain,
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
        "IP-CIDR" => RuleKind::IpCidr,
        "IP-CIDR6" => RuleKind::IpCidr6,
        "GEOIP" => RuleKind::GeoIp,
        "PROCESS-NAME" => RuleKind::ProcessName,
        "PROCESS-PATH" => RuleKind::ProcessPath,
        "PACKAGE-NAME" => RuleKind::PackageName,
        "DEST-PORT" => RuleKind::DestPort,
        "SRC-IP" => RuleKind::SrcIp,
        "PROTOCOL" => RuleKind::Protocol,
        "RULE-SET" => RuleKind::RuleSet,
        "DOMAIN-SET" => RuleKind::DomainSet,
        "AND" => RuleKind::And,
        "OR" => RuleKind::Or,
        "NOT" => RuleKind::Not,
        "FINAL" => RuleKind::Final,
        _ => RuleKind::Unknown,
    };

    if kind == RuleKind::Final {
        let policy = unquote(&tokens[1]);
        let options: Vec<String> = tokens.into_iter().skip(2).map(|t| unquote(&t)).collect();
        let no_resolve = options.iter().any(|o| o.eq_ignore_ascii_case("no-resolve"));
        return Ok(SurgeRule {
            id: 0,
            line_number: line_no,
            raw: line.to_string(),
            source: source.to_string(),
            kind,
            pattern: "*".to_string(),
            policy,
            no_resolve,
            options,
            update_interval_secs: None,
        });
    }

    if tokens.len() < 3 {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Rule".to_string(),
            message: "规则缺少目标策略".to_string(),
        });
    }

    let pattern = unquote(&tokens[1]);
    let policy = unquote(&tokens[2]);
    if kind == RuleKind::PackageName && !is_valid_android_package_name(&pattern) {
        diagnostics.push(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Rule".to_string(),
            message: "PACKAGE-NAME 仅支持精确 Android 包名，不支持通配符。".to_string(),
        });
    }
    let options: Vec<String> = tokens.into_iter().skip(3).map(|t| unquote(&t)).collect();
    let no_resolve = options.iter().any(|o| o.eq_ignore_ascii_case("no-resolve"));
    let mut update_interval_secs = None;
    if matches!(kind, RuleKind::RuleSet | RuleKind::DomainSet) {
        for option in &options {
            if let Some((key, value)) = option.split_once('=') {
                if key.trim().eq_ignore_ascii_case("update-interval") {
                    update_interval_secs =
                        parse_update_interval(&unquote(value), line_no, "Rule", diagnostics);
                }
            }
        }
    }

    Ok(SurgeRule {
        id: 0,
        line_number: line_no,
        raw: line.to_string(),
        source: source.to_string(),
        kind,
        pattern,
        policy,
        no_resolve,
        options,
        update_interval_secs,
    })
}

fn parse_flag(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true")
}

fn parse_update_interval(
    value: &str,
    line_number: usize,
    section: &str,
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> Option<u64> {
    match value.parse::<u64>() {
        Ok(value) if value > 0 => Some(value),
        _ => {
            diagnostics.push(ParseDiagnostic {
                severity: DiagnosticSeverity::Warning,
                line_number,
                section: section.to_string(),
                message: "update-interval 必须为正整数，已使用默认值".to_string(),
            });
            None
        }
    }
}

fn mitm_diagnostic(
    severity: DiagnosticSeverity,
    line_number: usize,
    section: &str,
    message: &str,
) -> ParseDiagnostic {
    ParseDiagnostic {
        severity,
        line_number,
        section: section.to_string(),
        message: message.to_string(),
    }
}

fn rewrite_words(line: &str) -> Option<Vec<(usize, &str)>> {
    let mut words = Vec::new();
    let mut start = None;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if ch.is_whitespace() && !quoted {
            if let Some(offset) = start.take() {
                words.push((offset, &line[offset..index]));
            }
            continue;
        }
        start.get_or_insert(index);
        if escaped {
            escaped = false;
        } else if ch == '"' {
            quoted = !quoted;
        } else if quoted && ch == '\\' {
            escaped = true;
        }
    }
    if quoted {
        return None;
    }
    if let Some(offset) = start {
        words.push((offset, &line[offset..]));
    }
    Some(words)
}

fn rewrite_value(value: &str) -> String {
    let value = value.trim();
    match value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        Some(quoted) => quoted.replace(r#"\""#, "\""),
        None => value.to_string(),
    }
}

fn parse_url_rewrite_line(line: &str, line_no: usize, source: &str) -> Option<UrlRewriteEntry> {
    let words = rewrite_words(line)?;
    let (pattern, replacement, mode) = match words.as_slice() {
        [(_, pattern), (_, replacement), (_, mode)] => (
            *pattern,
            rewrite_value(replacement),
            UrlRewriteMode::from_keyword(mode)?,
        ),
        [(_, pattern), (_, value)] => match UrlRewriteMode::from_keyword(value) {
            Some(mode) if mode.is_reject() => (*pattern, "-".to_string(), mode),
            Some(_) => return None,
            None => (*pattern, rewrite_value(value), UrlRewriteMode::Header),
        },
        _ => return None,
    };
    Some(UrlRewriteEntry {
        pattern: rewrite_value(pattern),
        replacement,
        mode: mode.as_str().to_string(),
        line_number: line_no,
        source: source.to_string(),
    })
}

fn parse_header_rewrite_line(
    line: &str,
    line_no: usize,
    source: &str,
) -> Option<HeaderRewriteEntry> {
    let words = rewrite_words(line)?;
    let (scope, words) = match words.first()?.1.to_ascii_lowercase().as_str() {
        "http-request" => (HeaderRewriteScope::HttpRequest, &words[1..]),
        "http-response" => (HeaderRewriteScope::HttpResponse, &words[1..]),
        _ => (HeaderRewriteScope::HttpRequest, words.as_slice()),
    };
    let [(_, pattern), (_, action), (_, name), rest @ ..] = words else {
        return None;
    };
    let (action, value_regex, value) = match (action.to_ascii_lowercase().as_str(), rest) {
        ("header-del", []) => (HeaderRewriteAction::HeaderDel, None, None),
        ("header-add", [(start, _), ..]) => (
            HeaderRewriteAction::HeaderAdd,
            None,
            Some(rewrite_value(&line[*start..])),
        ),
        ("header-replace", [(start, _), ..]) => (
            HeaderRewriteAction::HeaderReplace,
            None,
            Some(rewrite_value(&line[*start..])),
        ),
        ("header-replace-regex", [(_, regex), (start, _), ..]) => (
            HeaderRewriteAction::HeaderReplaceRegex,
            Some(rewrite_value(regex)),
            Some(rewrite_value(&line[*start..])),
        ),
        _ => return None,
    };
    Some(HeaderRewriteEntry {
        scope,
        pattern: rewrite_value(pattern),
        action,
        header_name: rewrite_value(name),
        value_regex,
        value,
        line_number: line_no,
        source: source.to_string(),
    })
}

fn parse_map_local_line(
    line: &str,
    line_no: usize,
    source: &str,
) -> Result<MapLocalEntry, &'static str> {
    let invalid = "无效的 Map Local 条目";
    let words = rewrite_words(line).ok_or(invalid)?;
    let (pattern, fields) = words.split_first().ok_or(invalid)?;
    let mut entry = MapLocalEntry {
        pattern: rewrite_value(pattern.1),
        data_type: MapLocalDataType::Text,
        data: String::new(),
        status_code: 200,
        headers: Vec::new(),
        line_number: line_no,
        source: source.to_string(),
    };
    for (_, field) in fields {
        let (key, value) = field.split_once('=').ok_or(invalid)?;
        let value = rewrite_value(value);
        match key.to_ascii_lowercase().as_str() {
            "data-type" => {
                entry.data_type = match value.to_ascii_lowercase().as_str() {
                    "text" => MapLocalDataType::Text,
                    "base64" => MapLocalDataType::Base64,
                    "tiny-gif" => MapLocalDataType::TinyGif,
                    "file" => MapLocalDataType::File,
                    _ => return Err(invalid),
                }
            }
            "data" => entry.data = value,
            "status-code" => {
                entry.status_code = value
                    .parse::<u16>()
                    .ok()
                    .filter(|code| (200..=599).contains(code))
                    .ok_or("Map Local 的 status-code 必须在 200..=599 范围内")?
            }
            "header" => {
                for header in value.split('|') {
                    let (name, value) = header.split_once(':').ok_or(invalid)?;
                    entry
                        .headers
                        .push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            _ => return Err(invalid),
        }
    }
    Ok(entry)
}

fn parse_mitm_line(
    mitm: &mut MitmConfig,
    line: &str,
    line_no: usize,
    diagnostics: &mut Vec<ParseDiagnostic>,
) {
    let Some((raw_k, raw_v)) = line.split_once('=') else {
        return;
    };
    let key = raw_k.trim().to_ascii_lowercase();
    let val = raw_v.trim();
    match key.as_str() {
        "enable" => mitm.enable = parse_flag(val),
        "skip-server-cert-verify" => mitm.skip_server_cert_verify = parse_flag(val),
        "tcp-connection" => mitm.tcp_connection = parse_flag(val),
        "h2" => mitm.h2 = parse_flag(val),
        "ca-p12" => {
            mitm.has_ca_p12 = true;
            mitm.ca_p12 = Some(unquote(val));
            diagnostics.push(mitm_diagnostic(
                DiagnosticSeverity::Info,
                line_no,
                "MITM",
                "已识别 ca-p12，当前优先使用托管本地 Root CA",
            ));
        }
        "ca-passphrase" => {
            mitm.has_ca_passphrase = true;
            mitm.ca_passphrase = Some(unquote(val));
        }
        "hostname" => merge_list_values(&mut mitm.hostnames, val),
        _ => {}
    }
}

fn parse_script_line(line: &str, line_no: usize, source: &str) -> Option<ScriptEntry> {
    let (raw_name, rhs) = line.split_once('=')?;
    let name = raw_name.trim().to_string();
    let tokens = split_surge_csv(rhs);
    if name.is_empty() || tokens.is_empty() {
        return None;
    }
    let positional = !tokens[0].contains('=');
    let mut script = ScriptEntry {
        name,
        line_number: line_no,
        source: source.to_string(),
        ..ScriptEntry::default()
    };
    if positional {
        script.script_type = rewrite_value(&tokens[0]);
    }
    for (index, token) in tokens.iter().enumerate().skip(usize::from(positional)) {
        if let Some((k, v)) = token.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = rewrite_value(v);
            match key.as_str() {
                "type" => script.script_type = val,
                "pattern" => script.pattern = Some(val),
                "script-path" => script.script_path = val,
                "requires-body" => script.requires_body = parse_flag(&val),
                "max-size" => script.max_size = val.parse().ok(),
                "timeout" => script.timeout_secs = val.parse().ok(),
                "argument" => script.argument = Some(val),
                "debug" => script.debug = parse_flag(&val),
                "binary-body-mode" => script.binary_body_mode = parse_flag(&val),
                "script-update-interval" => script.script_update_interval_secs = val.parse().ok(),
                "enabled" => script.enabled = parse_flag(&val),
                _ if positional && index == 1 => script.pattern = Some(rewrite_value(token)),
                _ => {}
            }
        } else if positional && index == 1 {
            script.pattern = Some(rewrite_value(token));
        }
    }
    if script.script_type.is_empty() {
        return None;
    }
    script.kind = ScriptKind::from_keyword(&script.script_type);
    Some(script)
}

use crate::ast::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Split a Surge comma-delimited line while respecting nested parentheses and quotes.
pub fn split_surge_csv(input: &str) -> Vec<String> {
    surge_csv_fields(input)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn surge_csv_fields(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut paren_depth: usize = 0;
    let mut in_quotes = false;
    let mut prev_escape = false;

    for (index, ch) in input.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' => {
                prev_escape = true;
            }
            '"' => {
                in_quotes = !in_quotes;
            }
            '(' if !in_quotes => {
                paren_depth += 1;
            }
            ')' if !in_quotes => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            ',' if !in_quotes && paren_depth == 0 => {
                parts.push(input[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }

    let tail = input[start..].trim();
    if !tail.is_empty() || input.ends_with(',') {
        parts.push(tail);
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

/// Finds argument names used in credential fields before module substitution.
pub fn sensitive_module_arguments(content: &str) -> BTreeSet<&str> {
    let mut keys = mitm_module_arguments(content);
    keys.extend(proxy_key_module_arguments(content));
    keys
}

/// Finds MITM CA and other sensitive argument names across module expansion steps,
/// catching chained substitutions (`a:{{{b}}}`) and cross-syntax placeholders.
pub fn sensitive_module_arguments_with_args(
    content: &str,
    overrides: &BTreeMap<String, String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let meta = parse_sgmodule_meta(content);
    let mut resolved_args = meta.default_arguments;
    for (k, v) in overrides {
        resolved_args.insert(k.clone(), v.clone());
    }
    let mut ca_keys = BTreeSet::new();
    let mut sensitive_keys = BTreeSet::new();
    let mut scan = |text: &str| {
        ca_keys.extend(mitm_module_arguments(text).into_iter().map(str::to_owned));
        sensitive_keys.extend(
            proxy_key_module_arguments(text)
                .into_iter()
                .map(str::to_owned),
        );
    };
    let mut rendered = content.to_string();
    scan(&rendered);
    for (k, v) in &resolved_args {
        let placeholder = format!("{{{{{{{k}}}}}}}");
        if rendered.contains(&placeholder) {
            rendered = rendered.replace(&placeholder, v);
            scan(&rendered);
        }
    }
    (ca_keys, sensitive_keys)
}

fn mitm_module_arguments(content: &str) -> BTreeSet<&str> {
    let mut keys = BTreeSet::new();
    for (_, range) in mitm_ca_values(content) {
        collect_argument_keys(&content[range], &mut keys);
    }
    keys
}

fn proxy_key_module_arguments(content: &str) -> BTreeSet<&str> {
    let mut keys = BTreeSet::new();
    let mut section = String::new();
    for line in content
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
    {
        if line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        let line = strip_inline_comment(line);
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            collect_argument_keys(header, &mut keys);
            section = header.trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            if matches!(section.as_str(), "mitm" | "keystore" | "proxy")
                || wireguard_section_name(&section).is_some()
            {
                collect_argument_keys(line, &mut keys);
            }
            continue;
        };
        collect_argument_keys(key, &mut keys);
        match section.as_str() {
            "keystore" => {
                collect_sensitive_fields(
                    value,
                    |key| matches!(key, "base64" | "passphrase" | "private-key-passphrase"),
                    &mut keys,
                );
                collect_bare_argument_fields(value, &mut keys);
            }
            "proxy" => {
                collect_sensitive_fields(value, ProxyNode::is_sensitive_param, &mut keys);
                let tokens = surge_csv_fields(value);
                let credential_indices = match tokens
                    .first()
                    .map(|token| token.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("http" | "https" | "socks5" | "socks5-tls") => 3..5,
                    Some("custom") => 4..5,
                    _ => 0..0,
                };
                for (index, field) in tokens
                    .into_iter()
                    .filter(|token| !token.is_empty())
                    .enumerate()
                {
                    if credential_indices.contains(&index) || (index >= 3 && !field.contains('=')) {
                        collect_argument_keys(field, &mut keys);
                    }
                }
            }
            section if wireguard_section_name(section).is_some() => {
                match key.trim().to_ascii_lowercase().as_str() {
                    "private-key" | "preshared-key" => collect_argument_keys(value, &mut keys),
                    "peer" => {
                        let fields = value.trim().trim_matches('"').trim();
                        let inner = fields
                            .strip_prefix('(')
                            .map(|s| s.strip_suffix(')').unwrap_or(s))
                            .unwrap_or(fields);
                        collect_sensitive_fields(inner, |key| key == "preshared-key", &mut keys);
                        collect_bare_argument_fields(inner, &mut keys);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    keys
}

fn collect_argument_keys<'a>(value: &'a str, keys: &mut BTreeSet<&'a str>) {
    let mut pos = 0;
    while let Some(rel) = value[pos..].find("{{{") {
        let start = pos + rel + 3;
        let Some(end_rel) = value[start..].find("}}}") else {
            break;
        };
        keys.insert(&value[start..start + end_rel]);
        pos = pos + rel + 1;
    }
}

fn collect_bare_argument_fields<'a>(fields: &'a str, keys: &mut BTreeSet<&'a str>) {
    for field in surge_csv_fields(fields) {
        if !field.contains('=') {
            collect_argument_keys(field, keys);
        }
    }
}

fn collect_sensitive_fields<'a>(
    fields: &'a str,
    is_sensitive: impl Fn(&str) -> bool,
    keys: &mut BTreeSet<&'a str>,
) {
    for field in surge_csv_fields(fields) {
        if let Some((key, value)) = field.split_once('=') {
            if is_sensitive(&key.trim().to_ascii_lowercase()) {
                collect_argument_keys(value, keys);
            }
        }
    }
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
        let (ca_arguments, sensitive) =
            sensitive_module_arguments_with_args(module_content, overrides);
        meta.default_arguments
            .retain(|key, _| !ca_arguments.contains(key));
        for (key, value) in &mut meta.default_arguments {
            if sensitive.contains(key) || is_sensitive_module_argument(key) {
                *value = "<redacted>".to_owned();
            }
        }
        self.applied_modules.push(meta);
    }
}

pub fn is_sensitive_module_argument(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "p12",
        "pass",
        "pwd",
        "auth",
        "key",
        "secret",
        "token",
        "private",
        "psk",
        "preshared",
        "base64",
        "keystore",
        "salamander",
        "uuid",
        "fingerprint",
    ]
    .iter()
    .any(|part| key.contains(part))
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
                effective.allow_local_keys = false;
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
    let mut wireguard_section = None;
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
            let name = clean_line[1..clean_line.len() - 1].trim();
            current_section = name.to_ascii_lowercase();
            wireguard_section = wireguard_section_name(name).map(|name| {
                let key = name.to_lowercase();
                cfg.wireguard_sections.insert(
                    key.clone(),
                    WireGuardSection {
                        section_name: name.to_string(),
                        line_number: line_no,
                        source: source.to_string(),
                        ..Default::default()
                    },
                );
                key
            });
            continue;
        }

        if let Some(section) = wireguard_section
            .as_ref()
            .and_then(|key| cfg.wireguard_sections.get_mut(key))
        {
            if let Err(message) = parse_wireguard_line(section, clean_line) {
                section.invalid = true;
                cfg.diagnostics.push(mitm_diagnostic(
                    DiagnosticSeverity::Warning,
                    line_no,
                    "WireGuard",
                    message,
                ));
            }
            continue;
        }

        match current_section.as_str() {
            "general" => parse_general_line(&mut cfg.general, clean_line),
            "proxy" => match parse_proxy_line(clean_line, line_no, source) {
                Ok(Some((mut node, maybe_diag))) => {
                    node.allow_local_keys = true;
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
            "keystore" => match parse_keystore_line(clean_line, line_no, source) {
                Some(entry) => {
                    cfg.keystores.insert(entry.name.to_lowercase(), entry);
                }
                None => cfg.diagnostics.push(mitm_diagnostic(
                    DiagnosticSeverity::Warning,
                    line_no,
                    "Keystore",
                    "无效的 Keystore 条目",
                )),
            },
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

/// Return the trimmed name of a WireGuard section, independent of prefix case.
pub fn wireguard_section_name(header: &str) -> Option<&str> {
    let (prefix, name) = header.split_at_checked("wireguard ".len())?;
    let name = name.trim();
    (prefix.eq_ignore_ascii_case("wireguard ")
        && !name.is_empty()
        && !name.chars().any(char::is_control))
    .then_some(name)
}

fn split_address_list(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_wireguard_line(section: &mut WireGuardSection, line: &str) -> Result<(), &'static str> {
    let (key, raw_value) = line.split_once('=').ok_or("无效的 WireGuard 条目")?;
    let value = unquote(raw_value);
    match key.trim().to_ascii_lowercase().as_str() {
        "private-key" => section.private_key = Some(value),
        "self-ip" => section.self_ip = Some(value),
        "self-ip-v6" => section.self_ip_v6 = Some(value),
        "dns-server" => section.dns_server = split_address_list(&value),
        "mtu" => section.mtu = Some(value.parse().map_err(|_| "WireGuard 的 mtu 无效")?),
        "prefer-ipv6" => {
            section.prefer_ipv6 = Some(match value.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return Err("WireGuard 的 prefer-ipv6 无效"),
            });
        }
        "peer" => {
            let fields = value
                .strip_prefix('(')
                .and_then(|value| value.strip_suffix(')'))
                .ok_or("WireGuard 的 peer 必须用括号包裹")?;
            let mut peer = WireGuardPeer::default();
            let mut list_field = "";
            for field in split_surge_csv(fields) {
                if !field.contains('=') {
                    match list_field {
                        "client-id" => {
                            let client_id = peer.client_id.as_mut().unwrap();
                            client_id.push(',');
                            client_id.push_str(&field);
                            continue;
                        }
                        "allowed-ips" if !field.is_empty() => {
                            peer.allowed_ips.extend(split_address_list(&field));
                            continue;
                        }
                        _ => {}
                    }
                }
                let (key, value) = field.split_once('=').ok_or("无效的 WireGuard peer 条目")?;
                let value = unquote(value);
                list_field = "";
                match key.trim().to_ascii_lowercase().as_str() {
                    "public-key" => peer.public_key = value,
                    "allowed-ips" => {
                        peer.allowed_ips = split_address_list(&value);
                        list_field = "allowed-ips";
                    }
                    "endpoint" => peer.endpoint = value,
                    "preshared-key" => peer.preshared_key = Some(value),
                    "keepalive" => {
                        peer.keepalive = Some(
                            value
                                .parse()
                                .map_err(|_| "WireGuard peer 的 keepalive 无效")?,
                        );
                    }
                    "client-id" => {
                        peer.client_id = Some(value);
                        list_field = "client-id";
                    }
                    _ => {}
                }
            }
            section.peers.push(peer);
        }
        _ => {}
    }
    Ok(())
}

fn parse_keystore_line(line: &str, line_number: usize, source: &str) -> Option<KeystoreEntry> {
    let (name, fields) = line.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return None;
    }
    let mut entry = KeystoreEntry {
        name: name.to_string(),
        line_number,
        source: source.to_string(),
        ..Default::default()
    };
    for field in split_surge_csv(fields) {
        let (key, value) = field.split_once('=')?;
        match key.trim().to_ascii_lowercase().as_str() {
            "type" => entry.kind = unquote(value).to_ascii_lowercase(),
            "base64" => entry.base64 = unquote(value),
            "passphrase" | "private-key-passphrase" => entry.passphrase = Some(unquote(value)),
            _ => {}
        }
    }
    Some(entry)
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
            Ok(Some((mut node, warning))) if valid_remote_proxy(&node) => {
                node.allow_local_keys = false;
                if let Some(warning) = warning {
                    if !matches!(node.protocol, ProxyProtocol::Unsupported(_)) {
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
    (wireguard_section_name(name).is_some()
        || (name.starts_with(|c: char| c.is_alphabetic())
            && !matches!(name, "true" | "false" | "null")
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-'))))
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
            if !matches!(protocol.as_str(), "snell" | "tuic-v4" | "mieru") =>
        {
            return false
        }
        _ => {}
    }
    (node.port > 0
        || (node.protocol == ProxyProtocol::Hysteria2
            && node
                .params
                .get("port-hopping")
                .is_some_and(|v| !v.trim().is_empty())))
        && valid_remote_server(&node.server)
}

fn valid_remote_server(server: &str) -> bool {
    if server.contains([':', '[', ']']) {
        let address = server
            .strip_prefix('[')
            .and_then(|address| address.strip_suffix(']'))
            .unwrap_or(server);
        return address.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !server.is_empty()
        && server
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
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
                allow_local_keys: false,
            },
            None,
        )));
    }

    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let mut positional = Vec::new();
    let mut extra_positionals = 0;
    let mut seen_kv = false;
    let mut reading_host_keys = false;
    for token in tokens.iter().skip(1) {
        let assignment = token.split_once('=');
        if reading_host_keys
            && !assignment.is_some_and(|(key, _)| {
                let key = key.trim();
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        {
            let keys = params.get_mut("server-fingerprint").unwrap();
            keys.push(',');
            keys.push_str(&unquote(token));
        } else if let Some((k, v)) = assignment {
            seen_kv = true;
            reading_host_keys =
                proto_raw == "ssh" && k.trim().eq_ignore_ascii_case("server-fingerprint");
            params.insert(k.trim().to_ascii_lowercase(), unquote(v));
        } else if !token.is_empty() {
            if seen_kv {
                extra_positionals += 1;
            } else {
                positional.push(unquote(token));
            }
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
        "shadowtls" | "shadow-tls" => ProxyProtocol::ShadowTls,
        "ssh" => ProxyProtocol::Ssh,
        "http" => ProxyProtocol::Http,
        "https" => ProxyProtocol::Https,
        "socks5" => ProxyProtocol::Socks5,
        "socks5-tls" => ProxyProtocol::Socks5Tls,
        "anytls" => ProxyProtocol::AnyTls,
        "external" => ProxyProtocol::External,
        other => ProxyProtocol::Unsupported(other.to_string()),
    };

    let server = positional.first().cloned().unwrap_or_default();
    let port = match positional.get(1).map(String::as_str) {
        None | Some("") => 0,
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|_| port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| {
                proxy_list_diagnostic(line_no, DiagnosticSeverity::Warning, "代理端口无效。")
            })?,
    };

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
        ProxyProtocol::Hysteria2 if extra_positionals > 0 || positional.len() > 2 => Some(proxy_list_diagnostic(
            line_no,
            DiagnosticSeverity::Warning,
            &format!("节点 '{name}' 包含未识别的额外位置参数。port-hopping 或 alpn 包含多个值时请用引号包裹。"),
        )),
        ProxyProtocol::Vless
        | ProxyProtocol::Tuic
        | ProxyProtocol::AnyTls
        | ProxyProtocol::Trojan
        | ProxyProtocol::VMess
        | ProxyProtocol::ShadowTls
        | ProxyProtocol::Ssh if extra_positionals > 0 || positional.len() > 2 => Some(proxy_list_diagnostic(
            line_no,
            DiagnosticSeverity::Warning,
            &format!("节点 '{name}' 包含未识别的额外位置参数。alpn 包含多个值时请用引号包裹。"),
        )),
        ProxyProtocol::Unsupported(raw) if raw == "snell" => Some(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy".to_string(),
            message: format!(
                "节点 '{name}' 暂未启用 Snell 编译，编译时将安全降级跳过。"
            ),
        }),
        ProxyProtocol::Unsupported(_) => Some(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy".to_string(),
            message: format!("节点 '{name}' 使用暂未映射的协议。"),
        }),
        _ if extra_positionals > 0 => Some(proxy_list_diagnostic(
            line_no,
            DiagnosticSeverity::Warning,
            &format!("节点 '{name}' 包含未识别的额外位置参数。"),
        )),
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
            allow_local_keys: false,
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

/// Redacts all sensitive credentials, keys, passphrases, URL userinfo/query tokens,
/// and sensitive `[Header Rewrite]` values from a Surge profile for safe export or backup.
/// Uses the same inline-comment stripping and section/field parsing rules as `parse_surge_conf`.
pub fn redact_profile_for_export(raw: &str) -> String {
    let ca_redacted = redact_mitm_ca_values(raw);
    let mut section = String::new();
    let mut out = String::with_capacity(ca_redacted.len());

    for (line_idx, line) in ca_redacted.split_inclusive('\n').enumerate() {
        let (content, ending) = if let Some(stripped) = line.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = line.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (line, "")
        };

        let (bom, content_no_bom) = if line_idx == 0 {
            if let Some(stripped) = content.strip_prefix('\u{feff}') {
                ("\u{feff}", stripped)
            } else {
                ("", content)
            }
        } else {
            ("", content)
        };
        out.push_str(bom);

        let trimmed = content_no_bom.trim();
        if trimmed.is_empty() {
            out.push_str(content_no_bom);
            out.push_str(ending);
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("#!MANAGED-CONFIG") {
            out.push_str(&redact_managed_header_line(rest));
            out.push_str(ending);
            continue;
        }

        if trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//") {
            out.push_str(content_no_bom);
            out.push_str(ending);
            continue;
        }

        let clean_line = strip_inline_comment(trimmed);
        if clean_line.is_empty() {
            out.push_str(content_no_bom);
            out.push_str(ending);
            continue;
        }

        if clean_line.starts_with('[') && clean_line.ends_with(']') {
            let name = clean_line[1..clean_line.len() - 1].trim();
            section = name.to_ascii_lowercase();
            out.push_str(content_no_bom);
            out.push_str(ending);
            continue;
        }

        if wireguard_section_name(&section).is_some() {
            out.push_str(&redact_wireguard_export_line(clean_line));
        } else {
            match section.as_str() {
                "proxy" => out.push_str(&redact_proxy_export_line(clean_line)),
                "keystore" => out.push_str(&redact_keystore_export_line(clean_line)),
                "proxy group" => out.push_str(&redact_proxy_group_export_line(clean_line)),
                "rule" => out.push_str(&redact_rule_export_line(clean_line)),
                "script" => out.push_str(&redact_script_export_line(clean_line)),
                "header rewrite" => out.push_str(&redact_header_rewrite_export_line(clean_line)),
                _ => out.push_str(content_no_bom),
            }
        }
        out.push_str(ending);
    }

    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "key"
            | "secret"
            | "auth"
            | "password"
            | "passwd"
            | "pass"
            | "pwd"
            | "sig"
            | "signature"
            | "sign"
            | "jwt"
            | "session"
            | "cookie"
            | "credential"
            | "access_token"
            | "api_key"
            | "apikey"
    ) || [
        "token", "secret", "key", "auth", "pass", "pwd", "sig", "cookie", "session",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_sensitive_header_rewrite_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth"
    ) || [
        "token", "secret", "api-key", "apikey", "password", "passwd", "auth",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn redact_url_secrets(raw: &str) -> String {
    let trimmed = raw.trim();
    let (quoted, inner) =
        if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            (true, &trimmed[1..trimmed.len() - 1])
        } else {
            (false, trimmed)
        };
    let Ok(mut url) = url::Url::parse(inner) else {
        return trimmed.to_owned();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return trimmed.to_owned();
    }
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if has_userinfo {
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }

    let query_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let has_sensitive_query = query_pairs.iter().any(|(k, _)| is_sensitive_query_key(k));
    let fragment = url.fragment().map(str::to_owned);
    let sensitive_fragment = fragment.as_deref().is_some_and(|frag| {
        let lower = frag.to_ascii_lowercase();
        ["token=", "key=", "secret=", "auth=", "password=", "sig="]
            .iter()
            .any(|needle| lower.contains(needle))
    });

    if !has_userinfo && !has_sensitive_query && !sensitive_fragment {
        return trimmed.to_owned();
    }

    let mut base = url.clone();
    base.set_query(None);
    base.set_fragment(None);
    let mut rendered = base.to_string();
    if !query_pairs.is_empty() {
        rendered.push('?');
        for (idx, (k, v)) in query_pairs.iter().enumerate() {
            if idx > 0 {
                rendered.push('&');
            }
            let encoded_k: String = url::form_urlencoded::byte_serialize(k.as_bytes()).collect();
            rendered.push_str(&encoded_k);
            rendered.push('=');
            if is_sensitive_query_key(k) {
                rendered.push_str("<redacted>");
            } else {
                let encoded_v: String =
                    url::form_urlencoded::byte_serialize(v.as_bytes()).collect();
                rendered.push_str(&encoded_v);
            }
        }
    }
    if let Some(frag) = fragment {
        rendered.push('#');
        if sensitive_fragment {
            rendered.push_str("<redacted>");
        } else {
            rendered.push_str(&frag);
        }
    }
    if quoted {
        format!("\"{rendered}\"")
    } else {
        rendered
    }
}

fn redact_embedded_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        let rest_lower = &lower[cursor..];
        let next_http = rest_lower.find("http://");
        let next_https = rest_lower.find("https://");
        let rel = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                out.push_str(&text[cursor..]);
                break;
            }
        };
        out.push_str(&text[cursor..cursor + rel]);
        let start = cursor + rel;
        let url_tail = &text[start..];
        let end_rel = url_tail
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | '"' | '\''))
            .unwrap_or(url_tail.len());
        let candidate = &url_tail[..end_rel];
        out.push_str(&redact_url_secrets(candidate));
        cursor = start + end_rel;
    }
    out
}

fn redact_managed_header_line(rest: &str) -> String {
    let mut tokens: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
    if let Some(first) = tokens.first_mut() {
        *first = redact_url_secrets(first);
    }
    if tokens.is_empty() {
        "#!MANAGED-CONFIG".to_owned()
    } else {
        format!("#!MANAGED-CONFIG {}", tokens.join(" "))
    }
}

fn redact_proxy_export_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let tokens = split_surge_csv(rhs);
    if tokens.is_empty() {
        return line.to_owned();
    }
    let proto_raw = tokens[0].trim().to_ascii_lowercase();
    let mut out_parts = Vec::with_capacity(tokens.len());
    out_parts.push(tokens[0].trim().to_owned());

    let mut seen_kv = false;
    let mut positional_idx = 0usize;
    let mut reading_host_keys = false;

    for token in tokens.iter().skip(1) {
        let trimmed = token.trim();
        let assignment = trimmed.split_once('=');
        if reading_host_keys
            && !assignment.is_some_and(|(key, _)| {
                let key = key.trim();
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        {
            out_parts.push(trimmed.to_owned());
        } else if let Some((k, _)) = assignment {
            seen_kv = true;
            let key = k.trim();
            reading_host_keys =
                proto_raw == "ssh" && key.eq_ignore_ascii_case("server-fingerprint");
            if ProxyNode::is_sensitive_param(key) {
                out_parts.push(format!("{key}=<redacted>"));
            } else {
                out_parts.push(trimmed.to_owned());
            }
        } else if !trimmed.is_empty() {
            if !seen_kv {
                let redact_positional = match proto_raw.as_str() {
                    "custom" => positional_idx == 3,
                    "http" | "https" | "socks5" | "socks5-tls" => matches!(positional_idx, 2 | 3),
                    _ => false,
                };
                positional_idx += 1;
                if redact_positional {
                    out_parts.push("<redacted>".to_owned());
                } else {
                    out_parts.push(trimmed.to_owned());
                }
            } else {
                out_parts.push(trimmed.to_owned());
            }
        }
    }

    format!("{} = {}", lhs.trim(), out_parts.join(", "))
}

fn redact_wireguard_export_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let key = lhs.trim();
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "private-key"
            | "private_key"
            | "pre-shared-key"
            | "preshared-key"
            | "psk"
            | "passphrase"
            | "password"
    ) {
        return format!("{key} = <redacted>");
    }
    if lower == "peer" {
        let raw_rhs = rhs.trim();
        let (quoted, unquoted_rhs) =
            if raw_rhs.len() >= 2 && raw_rhs.starts_with('"') && raw_rhs.ends_with('"') {
                (true, raw_rhs[1..raw_rhs.len() - 1].trim())
            } else {
                (false, raw_rhs)
            };
        let (wrapped_parens, inner) = if let Some(inner) = unquoted_rhs
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
        {
            (true, inner)
        } else {
            (false, unquoted_rhs)
        };
        let redacted_items: Vec<String> = split_surge_csv(inner)
            .into_iter()
            .map(|item| {
                let item = item.trim();
                if let Some((k, _)) = item.split_once('=') {
                    let kk = k.trim().to_ascii_lowercase();
                    if matches!(
                        kk.as_str(),
                        "preshared-key"
                            | "pre-shared-key"
                            | "psk"
                            | "private-key"
                            | "private_key"
                            | "password"
                            | "secret"
                    ) {
                        return format!("{}=<redacted>", k.trim());
                    }
                }
                item.to_owned()
            })
            .collect();
        let joined = redacted_items.join(", ");
        let body = if wrapped_parens {
            format!("({joined})")
        } else {
            joined
        };
        return if quoted {
            format!("{key} = \"{body}\"")
        } else {
            format!("{key} = {body}")
        };
    }
    line.to_owned()
}

fn redact_keystore_export_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let key = lhs.trim();
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "private-key"
            | "private_key"
            | "private-key-passphrase"
            | "private_key_passphrase"
            | "passphrase"
            | "base64"
            | "key"
            | "password"
            | "secret"
    ) {
        return format!("{key} = <redacted>");
    }
    if rhs.contains('=') {
        let parts = split_surge_csv(rhs);
        let redacted: Vec<String> = parts
            .into_iter()
            .map(|p| {
                let trimmed = p.trim();
                if let Some((k, _)) = trimmed.split_once('=') {
                    let kk = k.trim().to_ascii_lowercase();
                    if matches!(
                        kk.as_str(),
                        "base64"
                            | "passphrase"
                            | "private-key-passphrase"
                            | "private_key_passphrase"
                            | "private-key"
                            | "private_key"
                            | "password"
                            | "secret"
                            | "key"
                    ) {
                        return format!("{}=<redacted>", k.trim());
                    }
                }
                trimmed.to_owned()
            })
            .collect();
        return format!("{key} = {}", redacted.join(", "));
    }
    line.to_owned()
}

fn redact_proxy_group_export_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let parts = split_surge_csv(rhs);
    let mut changed = false;
    let redacted: Vec<String> = parts
        .into_iter()
        .map(|part| {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("policy-path") {
                    let new_v = redact_url_secrets(v);
                    if new_v != v.trim() {
                        changed = true;
                    }
                    return format!("{}={new_v}", k.trim());
                }
            }
            trimmed.to_owned()
        })
        .collect();
    if changed {
        format!("{} = {}", lhs.trim(), redacted.join(", "))
    } else {
        line.to_owned()
    }
}

fn redact_rule_export_line(line: &str) -> String {
    let parts = split_surge_csv(line);
    if parts.is_empty() {
        return line.to_owned();
    }
    let kind = parts[0].trim().to_ascii_uppercase();
    if matches!(kind.as_str(), "RULE-SET" | "DOMAIN-SET") && parts.len() >= 2 {
        let mut out = parts;
        let new_url = redact_url_secrets(&out[1]);
        if new_url != out[1].trim() {
            out[1] = new_url;
            return out.join(",");
        }
        return line.to_owned();
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let lower = line.to_ascii_lowercase();
        if lower.contains("http://") || lower.contains("https://") {
            return redact_embedded_urls(line);
        }
    }
    line.to_owned()
}

fn redact_script_export_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return line.to_owned();
    };
    let parts = split_surge_csv(rhs);
    let mut changed = false;
    let redacted: Vec<String> = parts
        .into_iter()
        .map(|part| {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("script-path") {
                    let new_v = redact_url_secrets(v);
                    if new_v != v.trim() {
                        changed = true;
                    }
                    return format!("{}={new_v}", k.trim());
                }
            }
            trimmed.to_owned()
        })
        .collect();
    if changed {
        format!("{} = {}", lhs.trim(), redacted.join(", "))
    } else {
        line.to_owned()
    }
}

fn redact_header_rewrite_export_line(line: &str) -> String {
    let Some(words) = rewrite_words(line) else {
        return line.to_owned();
    };
    let slice = match words
        .first()
        .map(|(_, w)| w.to_ascii_lowercase())
        .as_deref()
    {
        Some("http-request" | "http-response") => &words[1..],
        _ => words.as_slice(),
    };
    let [(_, _pattern), (_, action), (_, name), rest @ ..] = slice else {
        return line.to_owned();
    };
    if !is_sensitive_header_rewrite_name(&rewrite_value(name)) {
        return line.to_owned();
    }
    let val_start = match (action.to_ascii_lowercase().as_str(), rest) {
        ("header-add" | "header-replace", [(start, _), ..]) => Some(*start),
        ("header-replace-regex", [(_, _regex), (start, _), ..]) => Some(*start),
        _ => None,
    };
    match val_start {
        Some(start) => format!("{}<redacted>", &line[..start]),
        None => line.to_owned(),
    }
}

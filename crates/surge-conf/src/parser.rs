use crate::ast::*;
use std::collections::BTreeMap;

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
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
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
    let mut cfg = SurgeConfig::default();
    parse_into_config(&mut cfg, content, "profile", false);
    finalize_config(&mut cfg);
    cfg
}

pub fn parse_sgmodule_meta(content: &str) -> SgModuleMeta {
    let mut meta = SgModuleMeta {
        name: "Unnamed Module".to_string(),
        ..Default::default()
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("#!name") {
            meta.name = rest.trim_start_matches('=').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("#!desc") {
            meta.desc = rest.trim_start_matches('=').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("#!category") {
            meta.category = Some(rest.trim_start_matches('=').trim().to_string());
        } else if let Some(rest) = line.strip_prefix("#!arguments") {
            if !line.starts_with("#!arguments-desc") {
                let args_str = rest.trim_start_matches('=').trim();
                for pair in split_surge_csv(args_str) {
                    if let Some((k, v)) = pair.split_once(':') {
                        meta.default_arguments
                            .insert(k.trim().to_string(), unquote(v));
                    }
                }
            }
        }
    }
    meta
}

impl SurgeConfig {
    /// Merge a Surge `.sgmodule` with `#!arguments` substitution (`{{{key}}}`) and `%APPEND%` / `%INSERT%`.
    pub fn apply_sgmodule(&mut self, module_content: &str, overrides: &BTreeMap<String, String>) {
        let meta = parse_sgmodule_meta(module_content);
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
        self.applied_modules.push(meta);
        finalize_config(self);
    }
}

fn finalize_config(cfg: &mut SurgeConfig) {
    // Expand `include-other-group` and `policy-regex-filter` inside ProxyGroup
    let all_proxy_names: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
    let group_snapshot: BTreeMap<String, Vec<String>> = cfg
        .proxy_groups
        .iter()
        .map(|g| (g.name.clone(), g.proxies.clone()))
        .collect();

    for group in &mut cfg.proxy_groups {
        for other_name in &group.include_other_groups {
            if let Some(other_proxies) = group_snapshot.get(other_name) {
                for p in other_proxies {
                    if !group.proxies.contains(p) {
                        group.proxies.push(p.clone());
                    }
                }
            }
        }

        if let Some(pattern) = &group.policy_regex_filter {
            if let Ok(re) = regex::Regex::new(pattern) {
                group.proxies.retain(|p| {
                    matches!(p.as_str(), "DIRECT" | "REJECT" | "REJECT-TINYGIF") || re.is_match(p)
                });
                for node_name in &all_proxy_names {
                    if re.is_match(node_name) && !group.proxies.contains(node_name) {
                        group.proxies.push(node_name.clone());
                    }
                }
            }
        }

        if group.proxies.is_empty() {
            group.proxies.push("DIRECT".to_string());
        }
    }

    // Re-number rules sequentially so Rule IDs match evaluation priority (module rules before FINAL)
    for (idx, rule) in cfg.rules.iter_mut().enumerate() {
        rule.id = idx + 1;
    }
}

fn parse_into_config(
    cfg: &mut SurgeConfig,
    content: &str,
    source: &str,
    is_module: bool,
) {
    let mut current_section = String::new();
    let mut module_rules: Vec<SurgeRule> = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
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
            "proxy group" => match parse_proxy_group_line(clean_line, line_no, source) {
                Ok(group) => {
                    cfg.proxy_groups.retain(|existing| existing.name != group.name);
                    cfg.proxy_groups.push(group);
                }
                Err(diag) => cfg.diagnostics.push(diag),
            },
            "rule" => match parse_rule_line(clean_line, line_no, source) {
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
            "url rewrite" => {
                if let Some(entry) = parse_url_rewrite_line(clean_line, line_no, source) {
                    cfg.url_rewrites.push(entry);
                }
            }
            "mitm" => parse_mitm_line(&mut cfg.mitm, clean_line),
            "script" => {
                if let Some(script) = parse_script_line(clean_line, line_no, source) {
                    cfg.scripts.push(script);
                }
            }
            _ => {
                // Keep compatibility with [Header Rewrite], [Map Local], [WireGuard *], [Panel], etc.
            }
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
                general.test_timeout_secs = secs;
            }
        }
        "tun-included-routes" => merge_list_values(&mut general.tun_included_routes, val),
        "tun-excluded-routes" => merge_list_values(&mut general.tun_excluded_routes, val),
        _ => {
            general.extra.insert(key, val.to_string());
        }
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
            message: format!("无法解析代理定义（缺少 '='）：{line}"),
        });
    };

    let name = raw_name.trim().to_string();
    let tokens = split_surge_csv(rhs);
    if tokens.is_empty() {
        return Ok(None);
    }

    let proto_raw = tokens[0].to_ascii_lowercase();
    if matches!(proto_raw.as_str(), "direct" | "reject" | "reject-tinygif" | "reject-drop") {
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
    } else if matches!(protocol, ProxyProtocol::Http | ProxyProtocol::Https | ProxyProtocol::Socks5 | ProxyProtocol::Socks5Tls) {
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
) -> Result<ProxyGroup, ParseDiagnostic> {
    let Some((raw_name, rhs)) = line.split_once('=') else {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Proxy Group".to_string(),
            message: format!("策略组格式错误（缺少 '='）：{line}"),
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
        test_url,
        interval_secs,
        tolerance_ms,
        line_number: line_no,
        source: source.to_string(),
    })
}

fn parse_rule_line(
    line: &str,
    line_no: usize,
    source: &str,
) -> Result<SurgeRule, ParseDiagnostic> {
    let tokens = split_surge_csv(line);
    if tokens.len() < 2 {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Rule".to_string(),
            message: format!("规则字段不足：{line}"),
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
        });
    }

    if tokens.len() < 3 {
        return Err(ParseDiagnostic {
            severity: DiagnosticSeverity::Warning,
            line_number: line_no,
            section: "Rule".to_string(),
            message: format!("规则缺少目标策略：{line}"),
        });
    }

    let pattern = unquote(&tokens[1]);
    let policy = unquote(&tokens[2]);
    let options: Vec<String> = tokens.into_iter().skip(3).map(|t| unquote(&t)).collect();
    let no_resolve = options.iter().any(|o| o.eq_ignore_ascii_case("no-resolve"));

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
    })
}

fn parse_url_rewrite_line(line: &str, line_no: usize, source: &str) -> Option<UrlRewriteEntry> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 2 {
        let pattern = parts[0].to_string();
        let (replacement, mode) = if parts.len() >= 3 {
            (parts[1].to_string(), parts[2].to_string())
        } else {
            ("-".to_string(), parts[1].to_string())
        };
        Some(UrlRewriteEntry {
            pattern,
            replacement,
            mode,
            line_number: line_no,
            source: source.to_string(),
        })
    } else {
        None
    }
}

fn parse_mitm_line(mitm: &mut MitmConfig, line: &str) {
    let Some((raw_k, raw_v)) = line.split_once('=') else {
        return;
    };
    let key = raw_k.trim().to_ascii_lowercase();
    let val = raw_v.trim();
    match key.as_str() {
        "skip-server-cert-verify" => {
            mitm.skip_server_cert_verify = val.eq_ignore_ascii_case("true") || val == "1";
        }
        "tcp-connection" => {
            mitm.tcp_connection = val.eq_ignore_ascii_case("true") || val == "1";
        }
        "hostname" => merge_list_values(&mut mitm.hostnames, val),
        _ => {}
    }
}

fn parse_script_line(line: &str, line_no: usize, source: &str) -> Option<ScriptEntry> {
    let (raw_name, rhs) = line.split_once('=')?;
    let name = raw_name.trim().to_string();
    let tokens = split_surge_csv(rhs);
    if tokens.is_empty() {
        return None;
    }

    let script_type = tokens[0].clone();
    let mut pattern = None;
    let mut script_path = String::new();
    let mut requires_body = false;

    for token in tokens.iter().skip(1) {
        if let Some((k, v)) = token.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = unquote(v);
            match key.as_str() {
                "pattern" => pattern = Some(val),
                "script-path" => script_path = val,
                "requires-body" => {
                    requires_body = val.eq_ignore_ascii_case("true") || val == "1";
                }
                _ => {}
            }
        }
    }

    Some(ScriptEntry {
        name,
        script_type,
        pattern,
        script_path,
        requires_body,
        line_number: line_no,
        source: source.to_string(),
    })
}

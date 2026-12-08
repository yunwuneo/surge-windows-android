use crate::ast::{is_valid_android_package_name, RuleKind, SurgeConfig, SurgeRule};
use crate::parser::parse_logical_rule_clauses;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleEvalInput {
    pub url_or_host: String,
    pub resolved_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub protocol: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    pub src_ip: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CachedRuleSet {
    pub domains: HashSet<String>,
    pub domain_suffixes: HashSet<String>,
    pub domain_keywords: Vec<String>,
    pub ip_cidrs: Vec<IpNet>,
    pub process_names: Vec<String>,
    pub package_names: Vec<String>,
}

impl CachedRuleSet {
    pub fn new(
        domains: Vec<String>,
        domain_suffixes: Vec<String>,
        domain_keywords: Vec<String>,
        ip_cidrs: Vec<String>,
        process_names: Vec<String>,
        package_names: Vec<String>,
    ) -> Self {
        Self {
            domains: domains
                .into_iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .collect(),
            domain_suffixes: domain_suffixes
                .into_iter()
                .map(|name| name.trim().trim_start_matches('.').to_ascii_lowercase())
                .collect(),
            domain_keywords: domain_keywords
                .into_iter()
                .map(|keyword| keyword.to_ascii_lowercase())
                .collect(),
            ip_cidrs: ip_cidrs
                .into_iter()
                .filter_map(|value| value.parse().ok())
                .collect(),
            process_names,
            package_names,
        }
    }

    fn matches(&self, domain: Option<&str>, ip: Option<IpAddr>, input: &RuleEvalInput) -> bool {
        domain.is_some_and(|domain| {
            self.domains.contains(domain)
                || self.domain_suffixes.contains(domain)
                || domain
                    .match_indices('.')
                    .any(|(boundary, _)| self.domain_suffixes.contains(&domain[boundary + 1..]))
                || self
                    .domain_keywords
                    .iter()
                    .any(|keyword| domain.contains(keyword))
        }) || ip.is_some_and(|ip| self.ip_cidrs.iter().any(|cidr| cidr.contains(&ip)))
            || input_process_name(input).is_some_and(|name| {
                self.process_names
                    .iter()
                    .any(|pattern| process_name_matches(name, pattern))
            })
            || input
                .package_name
                .as_ref()
                .is_some_and(|name| self.package_names.contains(name))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTraceResult {
    pub normalized_domain: Option<String>,
    pub normalized_ip: Option<String>,
    pub dest_port: u16,
    pub protocol: String,
    pub matched_rule: Option<SurgeRule>,
    pub policy_chain: Vec<String>,
    pub final_leaf_policy: String,
    pub evaluated_count: usize,
    pub elapsed_micros: u64,
    pub notes: Vec<String>,
}

/// Normalize a user-supplied URL, `host:port`, or bare domain/IP into `(domain, ip, port, proto)`.
pub fn normalize_eval_target(
    input: &RuleEvalInput,
) -> (Option<String>, Option<IpAddr>, u16, String) {
    let trimmed = input.url_or_host.trim();
    let mut detected_proto = input
        .protocol
        .clone()
        .unwrap_or_else(|| "TCP".to_string())
        .to_ascii_uppercase();
    let mut detected_port = input.dest_port;
    let mut host_candidate = trimmed.to_string();

    if trimmed.contains("://") {
        if let Ok(parsed_url) = url::Url::parse(trimmed) {
            detected_proto = parsed_url.scheme().to_ascii_uppercase();
            if let Some(h) = parsed_url.host_str() {
                host_candidate = h.trim_matches(['[', ']']).to_string();
            }
            if detected_port.is_none() {
                detected_port = parsed_url.port_or_known_default();
            }
        }
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port_num) = p.parse::<u16>() {
                host_candidate = h.to_string();
                if detected_port.is_none() {
                    detected_port = Some(port_num);
                }
            }
        }
    }

    let port = detected_port.unwrap_or(443);
    let parsed_ip = host_candidate.parse::<IpAddr>().ok().or_else(|| {
        input
            .resolved_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
    });

    let domain = if host_candidate.is_empty() || host_candidate.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host_candidate.trim_end_matches('.').to_ascii_lowercase())
    };

    (domain, parsed_ip, port, detected_proto)
}

pub fn evaluate_rules(
    config: &SurgeConfig,
    input: &RuleEvalInput,
    selected_policies: &BTreeMap<String, String>,
) -> RuleTraceResult {
    evaluate_rules_with_rulesets(config, input, selected_policies, &BTreeMap::new())
}

pub fn evaluate_rules_with_rulesets(
    config: &SurgeConfig,
    input: &RuleEvalInput,
    selected_policies: &BTreeMap<String, String>,
    rulesets: &BTreeMap<String, CachedRuleSet>,
) -> RuleTraceResult {
    let start = Instant::now();
    let (domain, ip, port, proto) = normalize_eval_target(input);
    let mut evaluated_count = 0usize;
    let mut matched: Option<SurgeRule> = None;
    let mut notes = Vec::new();

    if let Some(ref d) = domain {
        for host in &config.hosts {
            if domain_matches_wildcard(d, &host.pattern) {
                notes.push(format!(
                    "[Host] 本地映射命中: {} -> {} (L{})",
                    host.pattern, host.value, host.line_number
                ));
                break;
            }
        }
    }

    for rule in &config.rules {
        evaluated_count += 1;
        let matches = match rule.kind {
            RuleKind::RuleSet | RuleKind::DomainSet
                if !(rule.kind == RuleKind::RuleSet
                    && rule.pattern.eq_ignore_ascii_case("LAN")) =>
            {
                rulesets
                    .get(rule.pattern.trim())
                    .is_some_and(|ruleset| ruleset.matches(domain.as_deref(), ip, input))
            }
            RuleKind::And | RuleKind::Or | RuleKind::Not => {
                eval_logical_expr(rule, domain.as_deref(), ip, port, &proto, input, 1)
                    .unwrap_or(false)
            }
            _ => rule_matches(rule, domain.as_deref(), ip, port, &proto, input),
        };
        if matches {
            matched = Some(rule.clone());
            break;
        }
    }

    let root_policy = matched
        .as_ref()
        .map(|r| r.policy.clone())
        .unwrap_or_else(|| "DIRECT".to_string());

    let policy_chain = resolve_policy_chain(config, &root_policy, selected_policies);
    let final_leaf_policy = policy_chain
        .last()
        .cloned()
        .unwrap_or_else(|| root_policy.clone());

    RuleTraceResult {
        normalized_domain: domain,
        normalized_ip: ip.map(|addr| addr.to_string()),
        dest_port: port,
        protocol: proto,
        matched_rule: matched,
        policy_chain,
        final_leaf_policy,
        evaluated_count,
        elapsed_micros: start.elapsed().as_micros() as u64,
        notes,
    }
}

pub fn resolve_policy_chain(
    config: &SurgeConfig,
    start_policy: &str,
    selected_policies: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut chain = vec![start_policy.to_string()];
    let mut cursor = start_policy.to_string();

    loop {
        let Some(group) = config.proxy_groups.iter().find(|g| g.name == cursor) else {
            break;
        };
        let next = selected_policies
            .get(&group.name)
            .filter(|choice| group.proxies.contains(choice))
            .cloned()
            .or_else(|| group.proxies.first().cloned())
            .unwrap_or_else(|| "DIRECT".to_string());

        if chain.contains(&next) {
            break;
        }
        chain.push(next.clone());
        cursor = next;
    }

    chain
}

fn domain_matches_wildcard(domain: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        domain == suffix || domain.ends_with(&format!(".{suffix}"))
    } else {
        domain == pat
    }
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let suffix = suffix.trim().trim_start_matches('.');
    let Some(start) = domain.len().checked_sub(suffix.len()) else {
        return false;
    };
    (start == 0 || domain.as_bytes()[start - 1] == b'.')
        && domain
            .get(start..)
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    cidr.parse::<IpNet>().is_ok_and(|net| net.contains(&ip))
        || cidr.parse::<IpAddr>().is_ok_and(|address| address == ip)
}

fn input_process_name(input: &RuleEvalInput) -> Option<&str> {
    input.process_name.as_deref().or_else(|| {
        input
            .process_path
            .as_deref()
            .and_then(|path| path.rsplit(['\\', '/']).next())
    })
}

fn process_name_matches(name: &str, pattern: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let pattern = pattern.trim().to_ascii_lowercase();
    name.trim_end_matches(".exe") == pattern.trim_end_matches(".exe")
}

fn rule_matches(
    rule: &SurgeRule,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    port: u16,
    proto: &str,
    input: &RuleEvalInput,
) -> bool {
    match rule.kind {
        RuleKind::Domain => domain
            .map(|d| d.eq_ignore_ascii_case(rule.pattern.trim()))
            .unwrap_or(false),
        RuleKind::DomainSuffix => domain.is_some_and(|d| domain_matches_suffix(d, &rule.pattern)),
        RuleKind::DomainKeyword => domain
            .map(|d| d.contains(&rule.pattern.trim().to_ascii_lowercase()))
            .unwrap_or(false),
        RuleKind::IpCidr | RuleKind::IpCidr6 => {
            ip.is_some_and(|ip| cidr_contains(&rule.pattern, ip))
        }
        RuleKind::SrcIp => {
            let Some(src_str) = input.src_ip.as_deref() else {
                return false;
            };
            let Ok(src_addr) = src_str.parse::<IpAddr>() else {
                return false;
            };
            if let Ok(net) = rule.pattern.parse::<IpNet>() {
                net.contains(&src_addr)
            } else if let Ok(exact) = rule.pattern.parse::<IpAddr>() {
                exact == src_addr
            } else {
                false
            }
        }
        RuleKind::DestPort => rule
            .pattern
            .parse::<u16>()
            .map(|p| p == port)
            .unwrap_or(false),
        RuleKind::Protocol => proto.eq_ignore_ascii_case(rule.pattern.trim()),
        RuleKind::ProcessName => {
            input_process_name(input).is_some_and(|name| process_name_matches(name, &rule.pattern))
        }
        RuleKind::ProcessPath => input
            .process_path
            .as_deref()
            .map(|path| {
                path.replace('/', "\\")
                    .to_ascii_lowercase()
                    .contains(&rule.pattern.replace('/', "\\").to_ascii_lowercase())
            })
            .unwrap_or(false),
        RuleKind::PackageName => {
            let package = rule.pattern.trim();
            is_valid_android_package_name(package) && input.package_name.as_deref() == Some(package)
        }
        RuleKind::RuleSet => {
            if rule.pattern.eq_ignore_ascii_case("LAN") {
                if let Some(addr) = ip {
                    match addr {
                        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    }
                } else if let Some(d) = domain {
                    d == "localhost" || d.ends_with(".local") || d.ends_with(".lan")
                } else {
                    false
                }
            } else {
                false
            }
        }
        RuleKind::GeoIp => {
            // Heuristic CN check for common domestic TLDs or private test hints in offline mode;
            // live sing-box traffic carries resolved GeoIP routing too.
            if rule.pattern.eq_ignore_ascii_case("CN") {
                if let Some(d) = domain {
                    d.ends_with(".cn")
                } else {
                    false
                }
            } else {
                false
            }
        }
        RuleKind::Final => true,
        _ => false,
    }
}

fn eval_logical_expr(
    rule: &SurgeRule,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    port: u16,
    proto: &str,
    input: &RuleEvalInput,
    depth: usize,
) -> Option<bool> {
    const MAX_DEPTH: usize = 16;
    if depth > MAX_DEPTH {
        return None;
    }
    let clauses = parse_logical_rule_clauses(rule)?;
    let evaluate = |clause: &SurgeRule| match clause.kind {
        RuleKind::And | RuleKind::Or | RuleKind::Not => {
            eval_logical_expr(clause, domain, ip, port, proto, input, depth + 1)
        }
        RuleKind::Unknown => None,
        _ => Some(rule_matches(clause, domain, ip, port, proto, input)),
    };

    match rule.kind {
        RuleKind::And => clauses
            .iter()
            .try_fold(true, |matched, clause| Some(evaluate(clause)? && matched)),
        RuleKind::Or => clauses
            .iter()
            .try_fold(false, |matched, clause| Some(evaluate(clause)? || matched)),
        RuleKind::Not => evaluate(&clauses[0]).map(|matched| !matched),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_depth_limit_fails_closed_under_not() {
        let input = RuleEvalInput::default();
        let evaluate = |nested: usize| {
            let expr = (1..nested).fold("((DOMAIN,example.com))".to_owned(), |expr, _| {
                format!("((NOT,{expr}))")
            });
            let config = crate::parse_surge_conf_raw(&format!("[Rule]\nNOT,{expr},REJECT"));
            eval_logical_expr(
                &config.rules[0],
                Some("example.com"),
                None,
                443,
                "TCP",
                &input,
                1,
            )
        };
        assert_eq!(evaluate(16), Some(true));
        assert_eq!(evaluate(17), None);
    }
}

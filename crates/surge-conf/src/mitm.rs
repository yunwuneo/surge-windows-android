use regex::{Captures, Regex};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmPortSpec {
    Default,
    Any,
    Exact(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitmHostAtom {
    Any,
    Exact(String),
    ExactIp(IpAddr),
    SubdomainSuffix(String),
    WildcardRegex(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmHostRule {
    pub atom: MitmHostAtom,
    pub port: MitmPortSpec,
}

#[derive(Debug, Clone, Default)]
struct RuleSet {
    rules: Vec<MitmHostRule>,
    wildcards: Vec<Option<Regex>>,
}

impl RuleSet {
    fn push(&mut self, pattern: &str) {
        let Some((host, port)) = split_port(pattern) else {
            return;
        };
        let host = normalize_host(host);
        if host.is_empty() {
            return;
        }
        let (atom, regex) = if host == "*" {
            (MitmHostAtom::Any, None)
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            (MitmHostAtom::ExactIp(ip.to_canonical()), None)
        } else if let Some(suffix) = host
            .strip_prefix("*.")
            .filter(|suffix| !suffix.is_empty() && !suffix.contains(['*', '?']))
        {
            (MitmHostAtom::SubdomainSuffix(suffix.to_string()), None)
        } else if host.contains(['*', '?']) {
            let mut pattern = "^".to_string();
            for (index, ch) in host.char_indices() {
                match ch {
                    '*' => pattern.push_str(".*"),
                    '?' => pattern.push('.'),
                    _ => pattern.push_str(&regex::escape(&host[index..index + ch.len_utf8()])),
                }
            }
            pattern.push('$');
            let Ok(regex) = Regex::new(&pattern) else {
                return;
            };
            (MitmHostAtom::WildcardRegex(pattern), Some(regex))
        } else if host.contains(':') {
            return;
        } else {
            (MitmHostAtom::Exact(host), None)
        };
        self.rules.push(MitmHostRule { atom, port });
        self.wildcards.push(regex);
    }

    fn matches(&self, host: &str, ip: Option<IpAddr>, port: u16, tcp_connection: bool) -> bool {
        self.rules.iter().zip(&self.wildcards).any(|(rule, regex)| {
            let port_matches = match rule.port {
                MitmPortSpec::Default => tcp_connection || matches!(port, 80 | 443),
                MitmPortSpec::Any => true,
                MitmPortSpec::Exact(expected) => expected == port,
            };
            port_matches
                && match &rule.atom {
                    MitmHostAtom::Any => true,
                    MitmHostAtom::Exact(expected) => expected == host,
                    MitmHostAtom::ExactIp(expected) => ip == Some(*expected),
                    MitmHostAtom::SubdomainSuffix(suffix) => host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
                    MitmHostAtom::WildcardRegex(_) => {
                        regex.as_ref().is_some_and(|regex| regex.is_match(host))
                    }
                }
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct MitmHostnameMatcher {
    include: RuleSet,
    exclude: RuleSet,
    tcp_connection: bool,
}

impl MitmHostnameMatcher {
    pub fn new(hostnames: &[String], tcp_connection: bool) -> Self {
        let mut matcher = Self {
            tcp_connection,
            ..Self::default()
        };
        for hostname in hostnames {
            if let Some(excluded) = hostname.trim().strip_prefix('-') {
                matcher.exclude.push(excluded.trim());
            } else {
                matcher.include.push(hostname.trim());
            }
        }
        matcher
    }

    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.allowed_host(host, port)
            .is_some_and(|(host, ip)| self.include.matches(&host, ip, port, self.tcp_connection))
    }

    pub fn allows_plaintext(&self, host: &str, port: u16) -> bool {
        self.allowed_host(host, port).is_some()
    }

    fn allowed_host(&self, host: &str, port: u16) -> Option<(String, Option<IpAddr>)> {
        let host = normalize_host(host);
        let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        let blocked_ip = ip.is_some_and(|ip| {
            ip.is_loopback()
                || ip.is_unspecified()
                || matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 0)
        }) || matches!(
            url::Host::parse(&host),
            Ok(url::Host::Ipv4(ip)) if ip.is_loopback() || ip.is_unspecified() || ip.octets()[0] == 0
        );
        if host.is_empty() || host == "localhost" || host.ends_with(".localhost") || blocked_ip {
            return None;
        }
        (!self.exclude.matches(&host, ip, port, self.tcp_connection)).then_some((host, ip))
    }

    /// Returns the configured inclusion and exclusion rules, in that order.
    /// Loopback exclusions also apply to `matches` and precede these rules.
    pub fn compiled_rules(&self) -> (&[MitmHostRule], &[MitmHostRule]) {
        (&self.include.rules, &self.exclude.rules)
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.to_ascii_lowercase()
}

fn split_port(pattern: &str) -> Option<(&str, MitmPortSpec)> {
    let (host, port) = if let Some(bracketed) = pattern.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        if rest.is_empty() {
            return Some((host, MitmPortSpec::Default));
        }
        (host, rest.strip_prefix(':')?)
    } else if pattern.parse::<IpAddr>().is_ok() {
        return Some((pattern, MitmPortSpec::Default));
    } else if let Some(parts) = pattern.split_once(':') {
        parts
    } else {
        return Some((pattern, MitmPortSpec::Default));
    };
    let port = match port.parse().ok()? {
        0 => MitmPortSpec::Any,
        number => MitmPortSpec::Exact(number),
    };
    Some((host, port))
}

pub fn expand_surge_captures(template: &str, caps: &Captures<'_>) -> String {
    let mut output = String::with_capacity(template.len());
    let mut remainder = template;
    while let Some((literal, after_dollar)) = remainder.split_once('$') {
        output.push_str(literal);
        remainder = after_dollar;
        if let Some(rest) = remainder.strip_prefix('$') {
            output.push('$');
            remainder = rest;
            continue;
        }
        let capture = if let Some(digit) = remainder
            .as_bytes()
            .first()
            .filter(|byte| byte.is_ascii_digit())
        {
            Some((usize::from(digit - b'0'), &remainder[1..]))
        } else {
            remainder
                .strip_prefix('{')
                .and_then(|rest| rest.split_once('}'))
                .and_then(|(index, rest)| {
                    if !(1..=2).contains(&index.len())
                        || !index.as_bytes().iter().all(u8::is_ascii_digit)
                        || index.starts_with('0')
                    {
                        return None;
                    }
                    Some((index.parse().ok()?, rest))
                })
        };
        if let Some((index, rest)) = capture {
            if let Some(value) = caps.get(index) {
                output.push_str(value.as_str());
            }
            remainder = rest;
        } else {
            output.push('$');
        }
    }
    output.push_str(remainder);
    output
}

pub mod ast;
pub mod parser;
pub mod rule_engine;

pub use ast::*;
pub use parser::{parse_sgmodule_meta, parse_surge_conf, split_surge_csv};
pub use rule_engine::{
    evaluate_rules, evaluate_rules_with_rulesets, normalize_eval_target, resolve_policy_chain,
    CachedRuleSet, RuleEvalInput, RuleTraceResult,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const SAMPLE_CONF: &str = r#"
#!MANAGED-CONFIG https://sub.example.com/surge.conf interval=43200 strict=true

[General]
loglevel = info
dns-server = 223.5.5.5, 1.1.1.1
http-listen = 127.0.0.1:6152

[Proxy]
HK-SS = ss, hk.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
JP-Trojan = trojan, jp.example.com, 443, password=pass, sni=jp.example.com
Legacy-Snell = snell, snell.example.com, 9000, psk=abc, version=4

[Proxy Group]
Proxy = select, DIRECT, HK-SS, JP-Trojan
AI = select, Proxy, JP-Trojan

[Rule]
AND,((DOMAIN-SUFFIX,googleapis.com),(DEST-PORT,443)),Proxy
DOMAIN-SUFFIX,openai.com,AI
PROCESS-NAME,Telegram.exe,Proxy
IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
FINAL,Proxy,dns-failed

[MITM]
hostname = *.example.com
"#;

    #[test]
    fn parses_conf_and_reports_snell_warning() {
        let cfg = parse_surge_conf(SAMPLE_CONF);
        assert_eq!(
            cfg.managed.as_ref().unwrap().url,
            "https://sub.example.com/surge.conf"
        );
        assert_eq!(cfg.proxies.len(), 3);
        assert_eq!(cfg.proxy_groups.len(), 2);
        assert_eq!(cfg.rules.len(), 5);
        assert_eq!(cfg.diagnostics.len(), 1);
        assert!(cfg.diagnostics[0].message.contains("Snell"));
    }

    #[test]
    fn applies_sgmodule_with_arguments_and_inserts_before_final() {
        let mut cfg = parse_surge_conf(SAMPLE_CONF);
        let sgmodule = r#"
#!name=YouTube Unlock
#!desc=Route YouTube via custom policy
#!arguments=policy:JP-Trojan,extra_host:*.googlevideo.com

[Rule]
DOMAIN-SUFFIX,youtube.com,{{{policy}}}

[MITM]
hostname = %APPEND% {{{extra_host}}}
"#;

        let mut overrides = BTreeMap::new();
        overrides.insert("policy".to_string(), "HK-SS".to_string());
        cfg.apply_sgmodule(sgmodule, &overrides);

        assert_eq!(cfg.applied_modules.len(), 1);
        assert_eq!(cfg.rules.len(), 6);
        assert_eq!(cfg.rules[4].pattern, "youtube.com");
        assert_eq!(cfg.rules[4].policy, "HK-SS");
        assert_eq!(cfg.rules[5].kind, RuleKind::Final);
        assert_eq!(
            cfg.mitm.hostnames,
            vec!["*.example.com".to_string(), "*.googlevideo.com".to_string()]
        );
    }

    #[test]
    fn evaluates_logical_domain_ip_and_process_rules() {
        let cfg = parse_surge_conf(SAMPLE_CONF);
        let mut selections = BTreeMap::new();
        selections.insert("AI".to_string(), "JP-Trojan".to_string());
        selections.insert("Proxy".to_string(), "HK-SS".to_string());

        let ai_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "https://api.openai.com/v1/responses".to_string(),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(ai_trace.matched_rule.unwrap().pattern, "openai.com");
        assert_eq!(ai_trace.policy_chain, vec!["AI", "JP-Trojan"]);
        assert_eq!(ai_trace.final_leaf_policy, "JP-Trojan");

        let and_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "storage.googleapis.com:443".to_string(),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(and_trace.matched_rule.unwrap().kind, RuleKind::And);
        assert_eq!(and_trace.final_leaf_policy, "HK-SS");

        let proc_trace = evaluate_rules(
            &cfg,
            &RuleEvalInput {
                url_or_host: "149.154.167.50:443".to_string(),
                process_path: Some(
                    r"C:\Users\zewen\AppData\Roaming\Telegram Desktop\Telegram.exe".to_string(),
                ),
                ..Default::default()
            },
            &selections,
        );
        assert_eq!(proc_trace.matched_rule.unwrap().kind, RuleKind::ProcessName);
        assert_eq!(proc_trace.final_leaf_policy, "HK-SS");
    }

    #[test]
    fn evaluates_each_cached_ruleset_matcher_and_preserves_surge_lines() {
        let rules_url = "https://example.com/rules.list";
        let domains_url = "https://example.com/domains.list";
        let config = parse_surge_conf(&format!(
            "[Rule]\nDOMAIN,override.example,DIRECT\nRULE-SET,{rules_url},Rules\nDOMAIN-SET,{domains_url},Domains\nFINAL,DIRECT\n"
        ));
        let rulesets = BTreeMap::from([
            (
                rules_url.to_string(),
                CachedRuleSet {
                    domains: vec!["exact.example".into(), "override.example".into()],
                    domain_suffixes: vec!["suffix.example".into()],
                    domain_keywords: vec!["marker".into()],
                    ip_cidrs: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                    process_names: vec!["Client.exe".into()],
                },
            ),
            (
                domains_url.to_string(),
                CachedRuleSet {
                    domains: vec!["domain-set.example".into()],
                    domain_suffixes: vec![".sub.example".into()],
                    ..Default::default()
                },
            ),
        ]);
        let selections = BTreeMap::new();
        for (host, resolved_ip, process_path, line, kind) in [
            ("override.example", None, None, 2, RuleKind::Domain),
            (
                "https://EXACT.example./path",
                None,
                None,
                3,
                RuleKind::RuleSet,
            ),
            ("child.suffix.example", None, None, 3, RuleKind::RuleSet),
            ("has-MARKER.example", None, None, 3, RuleKind::RuleSet),
            (
                "unknown.example",
                Some("203.0.113.5"),
                None,
                3,
                RuleKind::RuleSet,
            ),
            ("2001:db8::1", None, None, 3, RuleKind::RuleSet),
            (
                "unknown.example",
                None,
                Some(r"C:\Apps\client.EXE"),
                3,
                RuleKind::RuleSet,
            ),
            ("domain-set.example", None, None, 4, RuleKind::DomainSet),
            ("child.sub.example", None, None, 4, RuleKind::DomainSet),
            ("notsuffix.example", None, None, 5, RuleKind::Final),
        ] {
            let input = RuleEvalInput {
                url_or_host: host.into(),
                resolved_ip: resolved_ip.map(str::to_string),
                process_path: process_path.map(str::to_string),
                ..Default::default()
            };
            let result = evaluate_rules_with_rulesets(&config, &input, &selections, &rulesets);
            let matched = result.matched_rule.unwrap();
            assert_eq!((matched.line_number, matched.kind), (line, kind), "{host}");
        }
        let input = RuleEvalInput {
            url_or_host: "exact.example".into(),
            ..Default::default()
        };
        assert_eq!(
            evaluate_rules(&config, &input, &selections)
                .matched_rule
                .unwrap()
                .line_number,
            5
        );
    }
}

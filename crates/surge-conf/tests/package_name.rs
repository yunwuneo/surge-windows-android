use std::collections::BTreeMap;
use surge_conf::{
    evaluate_rules, evaluate_rules_with_rulesets, is_valid_android_package_name, parse_surge_conf,
    CachedRuleSet, DiagnosticSeverity, RuleEvalInput, RuleKind,
};

#[test]
fn validates_android_packages_and_preserves_desktop_ipc() {
    for valid in ["android", "com.Example.client_1"] {
        assert!(is_valid_android_package_name(valid));
    }
    for invalid in [
        "",
        ".",
        ".com",
        "com.",
        "com..test",
        "com.*",
        "com.?",
        "a b",
        "a\tb",
        "a\0b",
        "包",
    ] {
        assert!(!is_valid_android_package_name(invalid), "{invalid:?}");
    }
    assert_eq!(
        serde_json::to_value(RuleKind::PackageName).unwrap(),
        "PACKAGE-NAME"
    );
    let legacy = serde_json::from_str::<RuleEvalInput>(r#"{"urlOrHost":"example.com"}"#).unwrap();
    assert_eq!(legacy.package_name, None);
}

#[test]
fn package_rules_are_exact_and_wildcards_warn_without_matching() {
    let config = parse_surge_conf(
        "[Rule]\nPACKAGE-NAME,com.Example,REJECT\nPACKAGE-NAME,android,REJECT\n\
         PACKAGE-NAME,com.*,REJECT\nPACKAGE-NAME,com.?,REJECT\nFINAL,DIRECT",
    );
    let warnings: Vec<_> = config
        .diagnostics
        .iter()
        .filter(|warning| warning.severity == DiagnosticSeverity::Warning)
        .collect();
    assert_eq!(
        warnings
            .iter()
            .map(|warning| warning.line_number)
            .collect::<Vec<_>>(),
        [4, 5]
    );
    assert!(warnings
        .iter()
        .all(|warning| warning.message.contains("PACKAGE-NAME")));
    for (package, matches) in [
        ("com.Example", true),
        ("android", true),
        ("Android", false),
        ("com.example", false),
        ("com.Example.child", false),
        ("com.a", false),
        ("com.*", false),
        ("com.?", false),
    ] {
        let input = RuleEvalInput {
            package_name: Some(package.into()),
            ..Default::default()
        };
        let rule = evaluate_rules(&config, &input, &BTreeMap::new())
            .matched_rule
            .unwrap();
        assert_eq!(rule.kind == RuleKind::PackageName, matches, "{package}");
    }
}

#[test]
fn package_rules_support_logical_clauses_and_cached_sets() {
    let url = "https://example.com/rules.list";
    let config = parse_surge_conf(&format!(
        "[Rule]\nAND,((PACKAGE-NAME,android),(SRC-IP,192.0.2.0/24)),And\n\
         OR,((PACKAGE-NAME,android),(PACKAGE-NAME,com.Example)),Or\n\
         RULE-SET,{url},Cached\nNOT,((PACKAGE-NAME,com.Blocked)),Not\nFINAL,DIRECT"
    ));
    let sets = BTreeMap::from([(
        url.into(),
        CachedRuleSet {
            package_names: vec!["com.Cached".into()],
            ..Default::default()
        },
    )]);
    for (package, source, expected) in [
        ("android", "192.0.2.40", RuleKind::And),
        ("android", "198.51.100.40", RuleKind::Or),
        ("com.Example", "", RuleKind::Or),
        ("com.Cached", "", RuleKind::RuleSet),
        ("com.cached", "", RuleKind::Not),
        ("com.Blocked", "", RuleKind::Final),
    ] {
        let input = RuleEvalInput {
            package_name: Some(package.into()),
            src_ip: Some(source.into()),
            ..Default::default()
        };
        let rule = evaluate_rules_with_rulesets(&config, &input, &BTreeMap::new(), &sets)
            .matched_rule
            .unwrap();
        assert_eq!(rule.kind, expected, "{package} from {source}");
    }
}

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use surge_conf::{
    evaluate_rules, evaluate_rules_with_rulesets, CachedRuleSet, RuleEvalInput, RuleKind,
    RuleTraceResult, SurgeConfig,
};

const MAX_RECENT_REQUESTS: usize = 400;
const MAX_TRAFFIC_SAMPLES: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    Active,
    Completed,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackedRequest {
    pub id: String,
    pub target_host: String,
    pub target_ip: Option<String>,
    pub target_port: u16,
    pub network: String,
    pub process_name: String,
    pub process_path: Option<String>,
    pub policy_chain: Vec<String>,
    pub final_node: String,
    pub matched_rule_raw: String,
    pub matched_rule_line: Option<usize>,
    pub matched_rule_source: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub start_time: DateTime<Utc>,
    pub end_time: Option<DateTime<Utc>>,
    pub duration_ms: u64,
    pub status: RequestStatus,
    pub simulated: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPoint {
    pub timestamp_ms: i64,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySnapshot {
    pub upload_bps: u64,
    pub download_bps: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub active_connections: usize,
    pub history: Vec<TrafficPoint>,
    pub requests: Vec<TrackedRequest>,
    pub node_delays_ms: BTreeMap<String, Option<u64>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashConnectionsFrame {
    #[serde(default)]
    pub download_total: u64,
    #[serde(default)]
    pub upload_total: u64,
    #[serde(default)]
    pub connections: Option<Vec<ClashConnectionItem>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashConnectionItem {
    pub id: String,
    pub metadata: ClashConnMetadata,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    pub start: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub rule_payload: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ClashConnMetadata {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub host: String,
    #[serde(default, alias = "destinationIP")]
    pub destination_ip: String,
    #[serde(default)]
    pub destination_port: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub process_path: String,
}

pub struct TelemetryStore {
    inner: RwLock<TelemetryInner>,
}

struct TelemetryInner {
    upload_bps: u64,
    download_bps: u64,
    total_upload_bytes: u64,
    total_download_bytes: u64,
    history: VecDeque<TrafficPoint>,
    active_ids: HashMap<String, TrackedRequest>,
    completed: VecDeque<TrackedRequest>,
    node_delays_ms: BTreeMap<String, Option<u64>>,
    sim_counter: u64,
}

impl TelemetryStore {
    pub fn new() -> Arc<Self> {
        let mut history = VecDeque::with_capacity(MAX_TRAFFIC_SAMPLES);
        let now = Utc::now().timestamp_millis();
        for i in (0..MAX_TRAFFIC_SAMPLES).rev() {
            history.push_back(TrafficPoint {
                timestamp_ms: now - (i as i64 * 1000),
                upload_bps: 0,
                download_bps: 0,
            });
        }

        Arc::new(Self {
            inner: RwLock::new(TelemetryInner {
                upload_bps: 0,
                download_bps: 0,
                total_upload_bytes: 0,
                total_download_bytes: 0,
                history,
                active_ids: HashMap::new(),
                completed: VecDeque::with_capacity(MAX_RECENT_REQUESTS),
                node_delays_ms: BTreeMap::new(),
                sim_counter: 1,
            }),
        })
    }

    pub fn record_traffic_rate(&self, up_bps: u64, down_bps: u64) {
        let mut guard = self.inner.write();
        guard.upload_bps = up_bps;
        guard.download_bps = down_bps;
        if guard.history.len() >= MAX_TRAFFIC_SAMPLES {
            guard.history.pop_front();
        }
        guard.history.push_back(TrafficPoint {
            timestamp_ms: Utc::now().timestamp_millis(),
            upload_bps: up_bps,
            download_bps: down_bps,
        });
    }

    pub fn record_node_delay(&self, node: String, delay_ms: Option<u64>) {
        let mut guard = self.inner.write();
        guard.node_delays_ms.insert(node, delay_ms);
    }

    pub fn clear_requests(&self) {
        let mut guard = self.inner.write();
        guard.active_ids.clear();
        guard.completed.clear();
    }

    pub fn reset_on_stop(&self) {
        let mut guard = self.inner.write();
        let now = Utc::now();
        let drained: Vec<TrackedRequest> = guard
            .active_ids
            .drain()
            .map(|(_, mut req)| {
                req.status = RequestStatus::Completed;
                req.end_time = Some(now);
                req.duration_ms = (now - req.start_time).num_milliseconds().max(0) as u64;
                req
            })
            .collect();
        for req in drained {
            if guard.completed.len() >= MAX_RECENT_REQUESTS {
                guard.completed.pop_back();
            }
            guard.completed.push_front(req);
        }
        guard.upload_bps = 0;
        guard.download_bps = 0;
    }

    /// Reconcile live Clash API connections with the active Surge rules and cached lists.
    pub fn ingest_clash_frame(
        &self,
        frame: ClashConnectionsFrame,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
        rulesets: &BTreeMap<String, CachedRuleSet>,
    ) {
        let now = Utc::now();
        let mut guard = self.inner.write();
        guard.total_upload_bytes = frame.upload_total;
        guard.total_download_bytes = frame.download_total;

        let incoming_list = frame.connections.unwrap_or_default();
        let mut seen_ids = std::collections::HashSet::with_capacity(incoming_list.len());

        for item in incoming_list {
            seen_ids.insert(item.id.clone());
            if let Some(existing) = guard.active_ids.get_mut(&item.id) {
                existing.upload_bytes = item.upload;
                existing.download_bytes = item.download;
                existing.duration_ms = (now - existing.start_time).num_milliseconds().max(0) as u64;
                continue;
            }

            let port = item.metadata.destination_port.parse::<u16>().unwrap_or(443);
            let target_host = if !item.metadata.host.is_empty() {
                item.metadata.host.clone()
            } else if !item.metadata.destination_ip.is_empty() {
                item.metadata.destination_ip.clone()
            } else {
                "unknown".to_string()
            };

            let process_path_opt = if item.metadata.process_path.is_empty() {
                None
            } else {
                Some(item.metadata.process_path.clone())
            };
            let process_name = if !item.metadata.process.is_empty() {
                item.metadata.process.clone()
            } else if let Some(ref full) = process_path_opt {
                full.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("System")
                    .to_string()
            } else {
                "System".to_string()
            };

            // Enrich with exact Surge `.conf` rule line trace!
            let trace = evaluate_rules_with_rulesets(
                config,
                &RuleEvalInput {
                    url_or_host: target_host.clone(),
                    resolved_ip: if item.metadata.destination_ip.is_empty() {
                        None
                    } else {
                        Some(item.metadata.destination_ip.clone())
                    },
                    dest_port: Some(port),
                    protocol: Some(item.metadata.network.clone()),
                    process_name: Some(process_name.clone()),
                    process_path: process_path_opt.clone(),
                    src_ip: None,
                },
                selected_policies,
                rulesets,
            );

            // Clash chains are ordered `[leaf, ..., root]`; reverse to Surge's `[root, ..., leaf]`
            let mut chain: Vec<String> = item.chains.into_iter().rev().collect();
            if chain.is_empty() {
                chain = trace.policy_chain.clone();
            }
            let final_node = chain
                .last()
                .cloned()
                .unwrap_or_else(|| trace.final_leaf_policy.clone());

            let (matched_raw, matched_line, matched_src) =
                resolve_matched_rule_display(config, &trace, &item.rule, &item.rule_payload);

            let start_time = DateTime::parse_from_rfc3339(&item.start)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or(now);

            let status = if final_node.eq_ignore_ascii_case("REJECT") {
                RequestStatus::Rejected
            } else {
                RequestStatus::Active
            };

            let tracked = TrackedRequest {
                id: item.id.clone(),
                target_host,
                target_ip: if item.metadata.destination_ip.is_empty() {
                    None
                } else {
                    Some(item.metadata.destination_ip)
                },
                target_port: port,
                network: item.metadata.network.to_ascii_uppercase(),
                process_name,
                process_path: process_path_opt,
                policy_chain: chain,
                final_node,
                matched_rule_raw: matched_raw,
                matched_rule_line: matched_line,
                matched_rule_source: matched_src,
                upload_bytes: item.upload,
                download_bytes: item.download,
                start_time,
                end_time: None,
                duration_ms: (now - start_time).num_milliseconds().max(0) as u64,
                status,
                simulated: false,
            };

            guard.active_ids.insert(item.id, tracked);
        }

        // Move closed connections into `completed` ring buffer (Surge "Recent Requests" behavior)
        let closed_ids: Vec<String> = guard
            .active_ids
            .keys()
            .filter(|id| !seen_ids.contains(*id))
            .cloned()
            .collect();

        for closed_id in closed_ids {
            if let Some(mut req) = guard.active_ids.remove(&closed_id) {
                if req.status == RequestStatus::Active {
                    req.status = RequestStatus::Completed;
                }
                req.end_time = Some(now);
                req.duration_ms = (now - req.start_time).num_milliseconds().max(1) as u64;
                if guard.completed.len() >= MAX_RECENT_REQUESTS {
                    guard.completed.pop_back();
                }
                guard.completed.push_front(req);
            }
        }
    }

    /// Generate realistic Surge demo traffic evaluated against the user's ACTUAL `.conf` rules!
    pub fn tick_demo_traffic(
        &self,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
    ) {
        const SAMPLES: &[(&str, &str, u16, &str, &str, u64, u64)] = &[
            (
                "api.openai.com",
                "104.18.33.45",
                443,
                "TCP",
                r"C:\Users\zewen\AppData\Local\Programs\Cursor\Cursor.exe",
                4_820,
                68_400,
            ),
            (
                "github.com",
                "20.205.243.166",
                443,
                "TCP",
                r"C:\Program Files\Git\mingw64\bin\git-remote-https.exe",
                2_150,
                142_900,
            ),
            (
                "rr3---sn-i3b7kn76.googlevideo.com",
                "142.250.199.110",
                443,
                "UDP",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                12_400,
                1_284_000,
            ),
            (
                "pagead2.googlesyndication.com",
                "172.217.24.66",
                443,
                "TCP",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                540,
                0,
            ),
            (
                "api.bilibili.com",
                "119.3.70.188",
                443,
                "TCP",
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                1_890,
                54_200,
            ),
            (
                "149.154.167.91",
                "149.154.167.91",
                443,
                "TCP",
                r"C:\Users\zewen\AppData\Roaming\Telegram Desktop\Telegram.exe",
                6_300,
                92_100,
            ),
            (
                "claude.ai",
                "160.79.104.10",
                443,
                "TCP",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                3_400,
                48_700,
            ),
        ];

        let now = Utc::now();
        let mut guard = self.inner.write();
        let idx = (guard.sim_counter as usize) % SAMPLES.len();
        guard.sim_counter += 1;

        let (host, ip, port, net, proc_path, up_delta, down_delta) = SAMPLES[idx];
        let proc_name = proc_path
            .rsplit('\\')
            .next()
            .unwrap_or("app.exe")
            .to_string();

        let trace = evaluate_rules(
            config,
            &RuleEvalInput {
                url_or_host: host.to_string(),
                resolved_ip: Some(ip.to_string()),
                dest_port: Some(port),
                protocol: Some(net.to_string()),
                process_name: Some(proc_name.clone()),
                process_path: Some(proc_path.to_string()),
                src_ip: None,
            },
            selected_policies,
        );

        let rejected = trace.final_leaf_policy.eq_ignore_ascii_case("REJECT");
        let actual_down = if rejected { 0 } else { down_delta };
        let actual_up = if rejected { 320 } else { up_delta };

        let up_bps = actual_up * 3;
        let down_bps = actual_down * 3;
        guard.upload_bps = up_bps;
        guard.download_bps = down_bps;
        guard.total_upload_bytes += actual_up;
        guard.total_download_bytes += actual_down;

        if guard.history.len() >= MAX_TRAFFIC_SAMPLES {
            guard.history.pop_front();
        }
        guard.history.push_back(TrafficPoint {
            timestamp_ms: now.timestamp_millis(),
            upload_bps: up_bps,
            download_bps: down_bps,
        });

        // Retire oldest simulated active connection so list shows realistic Active + Completed mix
        if guard.active_ids.len() >= 5 {
            if let Some(oldest_key) = guard
                .active_ids
                .iter()
                .min_by_key(|(_, v)| v.start_time)
                .map(|(k, _)| k.clone())
            {
                if let Some(mut finished) = guard.active_ids.remove(&oldest_key) {
                    if finished.status == RequestStatus::Active {
                        finished.status = RequestStatus::Completed;
                    }
                    finished.end_time = Some(now);
                    finished.duration_ms =
                        (now - finished.start_time).num_milliseconds().max(38) as u64;
                    if guard.completed.len() >= MAX_RECENT_REQUESTS {
                        guard.completed.pop_back();
                    }
                    guard.completed.push_front(finished);
                }
            }
        }

        let (matched_raw, matched_line, matched_src) = if let Some(ref r) = trace.matched_rule {
            (r.raw.clone(), Some(r.line_number), r.source.clone())
        } else {
            ("FINAL".to_string(), None, "profile".to_string())
        };

        let id = format!("demo-{}", guard.sim_counter);
        let req = TrackedRequest {
            id: id.clone(),
            target_host: host.to_string(),
            target_ip: Some(ip.to_string()),
            target_port: port,
            network: net.to_string(),
            process_name: proc_name,
            process_path: Some(proc_path.to_string()),
            policy_chain: trace.policy_chain,
            final_node: trace.final_leaf_policy,
            matched_rule_raw: matched_raw,
            matched_rule_line: matched_line,
            matched_rule_source: matched_src,
            upload_bytes: actual_up,
            download_bytes: actual_down,
            start_time: now,
            end_time: if rejected { Some(now) } else { None },
            duration_ms: if rejected { 4 } else { 42 },
            status: if rejected {
                RequestStatus::Rejected
            } else {
                RequestStatus::Active
            },
            simulated: true,
        };

        if rejected {
            if guard.completed.len() >= MAX_RECENT_REQUESTS {
                guard.completed.pop_back();
            }
            guard.completed.push_front(req);
        } else {
            guard.active_ids.insert(id, req);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let guard = self.inner.read();
        let mut active_vec: Vec<TrackedRequest> = guard.active_ids.values().cloned().collect();
        active_vec.sort_by(|a, b| b.start_time.cmp(&a.start_time));

        let active_count = active_vec.len();
        for item in guard.completed.iter() {
            if active_vec.len() >= MAX_RECENT_REQUESTS {
                break;
            }
            active_vec.push(item.clone());
        }

        TelemetrySnapshot {
            upload_bps: guard.upload_bps,
            download_bps: guard.download_bps,
            total_upload_bytes: guard.total_upload_bytes,
            total_download_bytes: guard.total_download_bytes,
            active_connections: active_count,
            history: guard.history.iter().copied().collect(),
            requests: active_vec,
            node_delays_ms: guard.node_delays_ms.clone(),
        }
    }
}

fn resolve_matched_rule_display(
    config: &SurgeConfig,
    trace: &RuleTraceResult,
    clash_rule: &str,
    clash_payload: &str,
) -> (String, Option<usize>, String) {
    let clash_rule = clash_rule.trim();
    let clash_payload = clash_payload.trim();
    let expression = clash_rule.split("=>").next().unwrap_or_default().trim();
    let is_final = expression.eq_ignore_ascii_case("final")
        || (expression.is_empty() && clash_payload.is_empty());
    let rule_set = expression.strip_prefix("rule_set=").or_else(|| {
        (expression.eq_ignore_ascii_case("RuleSet") && !clash_payload.is_empty())
            .then_some(clash_payload)
    });

    let matched = if is_final {
        config
            .rules
            .iter()
            .find(|rule| rule.kind == RuleKind::Final)
    } else if let Some(tags) = rule_set {
        let tags = tags.split(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        config.rules.iter().find(|rule| {
            let tag = match rule.kind {
                RuleKind::GeoIp if rule.pattern.eq_ignore_ascii_case("CN") => {
                    "geoip-cn".to_string()
                }
                RuleKind::RuleSet | RuleKind::DomainSet => {
                    crate::ruleset::ruleset_tag_for_url(rule.pattern.trim())
                }
                _ => return false,
            };
            tags.clone().any(|value| value == tag)
        })
    } else if expression == "ip_is_private=true" {
        config.rules.iter().find(|rule| {
            rule.kind == RuleKind::RuleSet
                && rule.pattern.eq_ignore_ascii_case("LAN")
                && rule.policy.eq_ignore_ascii_case("DIRECT")
        })
    } else {
        trace
            .matched_rule
            .as_ref()
            .filter(|rule| rule.kind != RuleKind::Final)
    };

    if let Some(rule) = matched {
        (
            rule.raw.clone(),
            Some(rule.line_number),
            rule.source.clone(),
        )
    } else if is_final {
        ("FINAL".to_string(), None, "profile".to_string())
    } else {
        let label = match (clash_rule, clash_payload) {
            ("", payload) => payload.to_string(),
            (rule, "") => rule.to_string(),
            (rule, payload) => format!("{rule},{payload}"),
        };
        (label, None, "sing-box".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use surge_conf::parse_surge_conf;

    #[test]
    fn maps_singbox_rule_strings_to_surge_source_lines() {
        let remote = "https://example.com/rules.list";
        let domains = "https://example.com/domains.list";
        let config = parse_surge_conf(&format!(
            "[Rule]\nDOMAIN,local.example,DIRECT\nRULE-SET,{remote},Proxy\nDOMAIN-SET,{domains},DIRECT\nGEOIP,CN,DIRECT\nRULE-SET,LAN,DIRECT\nFINAL,Proxy\n"
        ));
        let input = RuleEvalInput {
            url_or_host: "local.example".into(),
            ..Default::default()
        };
        let trace = evaluate_rules(&config, &input, &BTreeMap::new());
        let remote_tag = crate::ruleset::ruleset_tag_for_url(remote);
        let domains_tag = crate::ruleset::ruleset_tag_for_url(domains);
        for (rule, payload, line) in [
            (format!("rule_set={remote_tag} => route(Proxy)"), "", 3),
            (format!("rule_set=[{domains_tag}] => route(DIRECT)"), "", 4),
            ("RuleSet".into(), remote_tag.as_str(), 3),
            ("rule_set=geoip-cn => route(DIRECT)".into(), "", 5),
            ("ip_is_private=true => route(DIRECT)".into(), "", 6),
            ("final".into(), "", 7),
            ("".into(), "", 7),
        ] {
            let matched = resolve_matched_rule_display(&config, &trace, &rule, payload);
            let expected = &config.rules[line - 2];
            assert_eq!(
                matched,
                (expected.raw.clone(), Some(line), expected.source.clone()),
                "{rule}"
            );
        }

        let private = "ip_is_private=true => route(DIRECT)";
        let without_lan = parse_surge_conf("[Rule]\nFINAL,DIRECT\n");
        assert_eq!(
            resolve_matched_rule_display(&without_lan, &trace, private, ""),
            (private.into(), None, "sing-box".into())
        );
    }

    #[test]
    fn live_connection_trace_uses_cached_rule_matchers() {
        let url = "https://example.com/remote.list";
        let config = parse_surge_conf(&format!("[Rule]\nRULE-SET,{url},Proxy\nFINAL,DIRECT\n"));
        let sets = BTreeMap::from([(
            url.to_string(),
            CachedRuleSet {
                ip_cidrs: vec!["203.0.113.0/24".into()],
                ..Default::default()
            },
        )]);
        let store = TelemetryStore::new();
        let frame = serde_json::from_value(serde_json::json!({"connections": [{
            "id": "connection",
            "metadata": { "host": "test.example", "destinationIP": "203.0.113.42" },
            "start": "2026-01-01T00:00:00Z",
            "rule": "RuleSet"
        }]}))
        .unwrap();
        store.ingest_clash_frame(frame, &config, &BTreeMap::new(), &sets);
        let snapshot = store.snapshot();
        let request = &snapshot.requests[0];
        assert_eq!(request.matched_rule_line, Some(2));
        assert_eq!(request.matched_rule_raw, config.rules[0].raw);
        assert_eq!(request.final_node, "Proxy");
    }
}

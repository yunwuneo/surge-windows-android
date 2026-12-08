use crate::remote_cache::sanitize_url_label;
use crate::OutboundMode;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use surge_conf::{
    evaluate_rules_with_rulesets, is_valid_android_package_name, resolve_policy_chain,
    CachedRuleSet, RuleEvalInput, RuleKind, RuleTraceResult, SurgeConfig, SurgeRule,
};
use surge_mitm::{
    events::is_sensitive_header, CapturedBodyData, HttpInspectionInfo, MitmRequestEvent,
    RawHeaderEntry, MAX_CAPTURED_BODY_BYTES,
};

const MAX_RECENT_REQUESTS: usize = 400;
const BODY_CACHE_BUDGET: usize = 16 * 1024 * 1024;
const MAX_MITM_LEG1_KEYS: usize = 4096;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_rule_payload: Option<String>,
    pub network: String,
    pub process_name: String,
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpInspectionInfo>,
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
    #[serde(default, rename = "type")]
    pub conn_type: String,
    #[serde(default, alias = "dns_mode", alias = "DNSMode")]
    pub dns_mode: String,
    #[serde(default, rename = "sourceIP", alias = "sourceIp")]
    pub source_ip: String,
    #[serde(default, deserialize_with = "deserialize_source_port")]
    pub source_port: Option<u16>,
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
    #[serde(default, alias = "package_name")]
    pub package_name: String,
    #[serde(default, alias = "userId", alias = "user_id")]
    pub uid: Option<u32>,
}

impl ClashConnMetadata {
    fn package_name<'a>(
        &'a self,
        android_packages: Option<&'a HashMap<u32, String>>,
    ) -> Option<&'a str> {
        if !self.package_name.is_empty() {
            return Some(&self.package_name);
        }
        let resolved = android_packages?;
        self.uid
            .and_then(|uid| resolved.get(&uid))
            .map(String::as_str)
            .or_else(|| {
                is_valid_android_package_name(&self.process_path)
                    .then_some(self.process_path.as_str())
            })
    }
}

fn deserialize_source_port<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Number(u16),
        Text(String),
    }
    Ok(
        Option::<Port>::deserialize(deserializer)?.and_then(|port| match port {
            Port::Number(value) => Some(value),
            Port::Text(value) => value.parse().ok(),
        }),
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedBodyPayload {
    pub request_id: String,
    pub phase: String,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub total_bytes: u64,
    pub captured_bytes: usize,
    pub truncated: bool,
    pub is_binary: bool,
    pub text_preview: Option<String>,
    pub bytes_base64: String,
}

#[derive(Default)]
struct CapturedBodies {
    request: Option<Arc<CapturedBodyData>>,
    response: Option<Arc<CapturedBodyData>>,
}

impl CapturedBodies {
    fn bytes(&self) -> usize {
        [&self.request, &self.response]
            .into_iter()
            .flatten()
            .map(|body| body.bytes.capacity())
            .sum()
    }
}

struct BodyCache {
    entries: lru::LruCache<String, CapturedBodies>,
    bytes: usize,
}

impl Default for BodyCache {
    fn default() -> Self {
        Self {
            entries: lru::LruCache::unbounded(),
            bytes: 0,
        }
    }
}

impl BodyCache {
    fn remove(&mut self, request_id: &str) {
        if let Some(removed) = self.entries.pop(request_id) {
            self.bytes -= removed.bytes();
        }
    }

    fn insert(
        &mut self,
        request_id: &str,
        request: Option<CapturedBodyData>,
        response: Option<CapturedBodyData>,
    ) -> Vec<String> {
        let cap = |mut body: CapturedBodyData| {
            if body.bytes.len() > MAX_CAPTURED_BODY_BYTES {
                body.bytes.truncate(MAX_CAPTURED_BODY_BYTES);
                body.truncated = true;
            }
            body.truncated |= body.total_bytes > body.bytes.len() as u64;
            body.bytes.shrink_to_fit();
            Arc::new(body)
        };
        let bodies = CapturedBodies {
            request: request.filter(|body| !body.bytes.is_empty()).map(cap),
            response: response.filter(|body| !body.bytes.is_empty()).map(cap),
        };
        let size = bodies.bytes();
        let mut evicted = Vec::new();
        if size != 0 {
            self.remove(request_id);
            while self.bytes + size > BODY_CACHE_BUDGET {
                let (id, removed) = self
                    .entries
                    .pop_lru()
                    .expect("body budget depends on existing entries");
                self.bytes -= removed.bytes();
                evicted.push(id);
            }
            self.entries.put(request_id.to_owned(), bodies);
            self.bytes += size;
        }
        evicted
    }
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
    mitm_leg1_index: HashMap<(String, u16), Vec<MitmLeg1>>,
    mitm_leg2_index: HashMap<u16, MitmLeg2>,
    mitm_requests: HashMap<String, MitmRequestDetails>,
    bodies: BodyCache,
    observed_leg1_bytes: HashMap<String, (u64, u64)>,
    hidden_upload: u64,
    hidden_download: u64,
    adjusted_sample: Option<(std::time::Instant, u64, u64)>,
}

#[derive(Clone)]
struct MitmLeg1 {
    id: String,
    process_name: String,
    process_path: Option<String>,
    package_name: Option<String>,
    started_at: DateTime<Utc>,
    seen_at: DateTime<Utc>,
}

#[derive(Clone)]
struct MitmLeg2 {
    chains: Vec<String>,
    rule: String,
    rule_payload: String,
    target_ip: Option<String>,
    started_at: DateTime<Utc>,
    seen_at: DateTime<Utc>,
}

struct MitmRequestDetails {
    original_host: String,
    conn_started_at: DateTime<Utc>,
    upstream_local_port: Option<u16>,
    leg1_distance_ms: Option<i64>,
    policy_rejected: bool,
    leg2_applied: bool,
    request_headers: Vec<RawHeaderEntry>,
    response_headers: Vec<RawHeaderEntry>,
}

impl TelemetryInner {
    fn push_completed(&mut self, request: TrackedRequest) {
        if self.completed.len() >= MAX_RECENT_REQUESTS {
            if let Some(evicted) = self.completed.pop_back() {
                self.mitm_requests.remove(&evicted.id);
                self.bodies.remove(&evicted.id);
            }
        }
        self.completed.push_front(request);
    }

    fn push_rate(&mut self, up_bps: u64, down_bps: u64) {
        self.upload_bps = up_bps;
        self.download_bps = down_bps;
        if self.history.len() >= MAX_TRAFFIC_SAMPLES {
            self.history.pop_front();
        }
        self.history.push_back(TrafficPoint {
            timestamp_ms: Utc::now().timestamp_millis(),
            upload_bps: up_bps,
            download_bps: down_bps,
        });
    }

    fn reset_bridge_indexes(&mut self) {
        self.mitm_leg1_index.clear();
        self.mitm_leg2_index.clear();
        self.observed_leg1_bytes.clear();
        self.hidden_upload = 0;
        self.hidden_download = 0;
        self.adjusted_sample = None;
    }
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
                mitm_leg1_index: HashMap::new(),
                mitm_leg2_index: HashMap::new(),
                mitm_requests: HashMap::new(),
                bodies: BodyCache::default(),
                observed_leg1_bytes: HashMap::new(),
                hidden_upload: 0,
                hidden_download: 0,
                adjusted_sample: None,
            }),
        })
    }

    pub fn record_traffic_rate(&self, up_bps: u64, down_bps: u64) {
        self.inner.write().push_rate(up_bps, down_bps);
    }

    pub fn record_node_delay(&self, node: String, delay_ms: Option<u64>) {
        let mut guard = self.inner.write();
        guard.node_delays_ms.insert(node, delay_ms);
    }

    pub(crate) fn clear_node_delays(&self) {
        self.inner.write().node_delays_ms.clear();
    }

    pub fn clear_requests(&self) {
        let mut guard = self.inner.write();
        guard.active_ids.clear();
        guard.completed.clear();
        guard.mitm_requests.clear();
        guard.bodies = BodyCache::default();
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
            guard.push_completed(req);
        }
        guard.reset_bridge_indexes();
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
        self.ingest_clash_frame_with_mitm(frame, config, selected_policies, rulesets, None, None);
    }

    pub(crate) fn ingest_clash_frame_with_mitm(
        &self,
        frame: ClashConnectionsFrame,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
        rulesets: &BTreeMap<String, CachedRuleSet>,
        mitm_wire_bytes: Option<(u64, u64)>,
        android_packages: Option<&HashMap<u32, String>>,
    ) {
        let now = Utc::now();
        let mut guard = self.inner.write();

        let incoming_list = frame.connections.unwrap_or_default();
        let mut seen_ids = std::collections::HashSet::with_capacity(incoming_list.len());
        let mut seen_leg1 = std::collections::HashSet::new();
        let retain_since = now - chrono::TimeDelta::seconds(120);
        guard.mitm_leg1_index.retain(|_, items| {
            items.retain(|item| item.seen_at >= retain_since);
            !items.is_empty()
        });
        guard
            .mitm_leg2_index
            .retain(|_, item| item.seen_at >= retain_since);

        for item in incoming_list {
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
            let package_name = item
                .metadata
                .package_name(android_packages)
                .map(str::to_owned);
            let process_name = if !item.metadata.process.is_empty() {
                item.metadata.process.clone()
            } else if let Some(package) =
                package_name.as_ref().filter(|_| android_packages.is_some())
            {
                package.clone()
            } else if let Some(ref full) = process_path_opt {
                full.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("System")
                    .to_string()
            } else {
                "System".to_string()
            };
            let start_time = DateTime::parse_from_rfc3339(&item.start)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or(now);
            if item.chains.iter().any(|value| value == "mitm-out") {
                seen_leg1.insert(item.id.clone());
                let (up, down) = guard
                    .observed_leg1_bytes
                    .insert(item.id.clone(), (item.upload, item.download))
                    .unwrap_or_default();
                guard.hidden_upload += item.upload.saturating_sub(up);
                guard.hidden_download += item.download.saturating_sub(down);
                if !item.metadata.process.is_empty()
                    || process_path_opt.is_some()
                    || package_name.is_some()
                {
                    let leg = MitmLeg1 {
                        id: item.id,
                        process_name,
                        process_path: process_path_opt,
                        package_name,
                        started_at: start_time,
                        seen_at: now,
                    };
                    let host = normalize_mitm_host(&target_host);
                    let aliases = std::iter::once(host.as_str()).chain(
                        Some(item.metadata.destination_ip.as_str())
                            .filter(|ip| !ip.is_empty() && *ip != host),
                    );
                    for key in aliases {
                        let key = (key.to_owned(), port);
                        if guard.mitm_leg1_index.len() >= MAX_MITM_LEG1_KEYS
                            && !guard.mitm_leg1_index.contains_key(&key)
                        {
                            continue;
                        }
                        let entries = guard.mitm_leg1_index.entry(key).or_default();
                        if let Some(old) = entries.iter_mut().find(|old| old.id == leg.id) {
                            *old = leg.clone();
                        } else {
                            if entries.len() >= 32 {
                                entries.remove(0);
                            }
                            entries.push(leg.clone());
                        }
                    }
                    let TelemetryInner {
                        completed,
                        mitm_requests,
                        ..
                    } = &mut *guard;
                    for request in completed
                        .iter_mut()
                        .filter(|request| request.target_port == port)
                    {
                        if let Some(details) = mitm_requests.get_mut(&request.id) {
                            if request.target_host == host
                                || details.original_host == host
                                || details.original_host == item.metadata.destination_ip
                            {
                                apply_mitm_leg1(request, details, &leg);
                            }
                        }
                    }
                }
                continue;
            }
            if item.metadata.conn_type.ends_with("/mitm-in") {
                if let Some(source_port) = item.metadata.source_port {
                    let leg = MitmLeg2 {
                        chains: item.chains.into_iter().rev().collect(),
                        rule: item.rule,
                        rule_payload: item.rule_payload,
                        target_ip: Some(item.metadata.destination_ip)
                            .filter(|value| !value.is_empty()),
                        started_at: start_time,
                        seen_at: now,
                    };
                    guard.mitm_leg2_index.insert(source_port, leg.clone());
                    let TelemetryInner {
                        completed,
                        mitm_requests,
                        ..
                    } = &mut *guard;
                    for request in completed {
                        if let Some(details) =
                            mitm_requests.get_mut(&request.id).filter(|details| {
                                details.upstream_local_port == Some(source_port)
                                    && !details.policy_rejected
                                    && !details.leg2_applied
                            })
                        {
                            details.leg2_applied =
                                apply_mitm_leg2(request, &leg, config, selected_policies, rulesets);
                        }
                    }
                }
                continue;
            }

            seen_ids.insert(item.id.clone());
            if let Some(existing) = guard.active_ids.get_mut(&item.id).filter(|existing| {
                android_packages.is_none()
                    || package_name.is_none()
                    || existing.package_name == package_name
            }) {
                existing.upload_bytes = item.upload;
                existing.download_bytes = item.download;
                existing.duration_ms = (now - existing.start_time).num_milliseconds().max(0) as u64;
                continue;
            }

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
                    package_name: package_name.clone(),
                    src_ip: Some(item.metadata.source_ip.clone()).filter(|ip| !ip.is_empty()),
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
                source_ip: nonempty(item.metadata.source_ip),
                source_port: item.metadata.source_port,
                inbound_type: nonempty(item.metadata.conn_type),
                dns_mode: nonempty(item.metadata.dns_mode),
                kernel_rule: nonempty(item.rule),
                kernel_rule_payload: nonempty(item.rule_payload),
                network: item.metadata.network.to_ascii_uppercase(),
                process_name,
                process_path: process_path_opt,
                package_name,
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
                http: None,
            };

            guard.active_ids.insert(item.id, tracked);
        }

        guard
            .observed_leg1_bytes
            .retain(|id, _| seen_leg1.contains(id));
        let (hidden_up, hidden_down) =
            mitm_wire_bytes.unwrap_or((guard.hidden_upload, guard.hidden_download));
        let up = frame.upload_total.saturating_sub(hidden_up);
        let down = frame.download_total.saturating_sub(hidden_down);
        guard.total_upload_bytes = up;
        guard.total_download_bytes = down;
        if mitm_wire_bytes.is_some() {
            let tick = std::time::Instant::now();
            if let Some((since, prev_up, prev_down)) = guard.adjusted_sample {
                let seconds = (tick - since).as_secs_f64();
                if seconds >= 0.9 {
                    guard.push_rate(
                        (up.saturating_sub(prev_up) as f64 / seconds) as u64,
                        (down.saturating_sub(prev_down) as f64 / seconds) as u64,
                    );
                    guard.adjusted_sample = Some((tick, up, down));
                }
            } else {
                guard.adjusted_sample = Some((tick, up, down));
            }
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
                guard.push_completed(req);
            }
        }
    }

    pub fn record_mitm_event(
        &self,
        event: MitmRequestEvent,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
        rulesets: &BTreeMap<String, CachedRuleSet>,
    ) {
        self.record_mitm_event_in_mode(
            event,
            config,
            selected_policies,
            rulesets,
            OutboundMode::Rule,
        );
    }

    pub(crate) fn record_mitm_event_in_mode(
        &self,
        event: MitmRequestEvent,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
        rulesets: &BTreeMap<String, CachedRuleSet>,
        mode: OutboundMode,
    ) {
        let mut guard = self.inner.write();
        if guard.mitm_requests.contains_key(&event.request_id) {
            return;
        }
        let original_host = normalize_mitm_host(&event.orig_host);
        let host = url::Url::parse(&event.http.sanitized_url)
            .ok()
            .and_then(|url| url.host_str().map(normalize_mitm_host))
            .unwrap_or_else(|| original_host.clone());
        let mut request = TrackedRequest {
            id: event.request_id,
            target_host: host,
            target_ip: None,
            target_port: event.orig_port,
            source_ip: None,
            source_port: None,
            inbound_type: None,
            dns_mode: None,
            kernel_rule: None,
            kernel_rule_payload: None,
            network: "TCP".to_string(),
            process_name: if event.http.mitm_decrypted {
                "HTTPS MITM"
            } else {
                "HTTP MITM"
            }
            .into(),
            process_path: None,
            package_name: None,
            policy_chain: Vec::new(),
            final_node: String::new(),
            matched_rule_raw: String::new(),
            matched_rule_line: None,
            matched_rule_source: "profile".to_string(),
            upload_bytes: event.upload_bytes,
            download_bytes: event.download_bytes,
            start_time: event.request_started_at,
            end_time: Some(Utc::now()),
            duration_ms: event.duration_ms,
            status: if event.policy_rejected {
                RequestStatus::Rejected
            } else {
                RequestStatus::Completed
            },
            simulated: false,
            http: Some(event.http),
        };
        let mut details = MitmRequestDetails {
            original_host,
            conn_started_at: event.conn_started_at,
            upstream_local_port: event.upstream_local_port,
            leg1_distance_ms: None,
            policy_rejected: event.policy_rejected,
            leg2_applied: false,
            request_headers: event.raw_request_headers,
            response_headers: event.raw_response_headers,
        };
        for host in [&request.target_host.clone(), &details.original_host.clone()] {
            if let Some(legs) = guard.mitm_leg1_index.get(&(host.clone(), event.orig_port)) {
                for leg in legs {
                    apply_mitm_leg1(&mut request, &mut details, leg);
                }
            }
        }
        let trace = mitm_rule_trace(&request, config, selected_policies, rulesets);
        if event.policy_rejected {
            request.policy_chain = vec!["REJECT".into()];
        } else {
            request.policy_chain = match mode {
                OutboundMode::Rule => trace.policy_chain.clone(),
                OutboundMode::Global => resolve_policy_chain(config, "GLOBAL", selected_policies),
                OutboundMode::Direct => vec!["DIRECT".into()],
            };
        }
        request.final_node = request
            .policy_chain
            .last()
            .cloned()
            .unwrap_or_else(|| trace.final_leaf_policy.clone());
        if mode == OutboundMode::Rule {
            if let Some(rule) = trace.matched_rule.as_ref() {
                (
                    request.matched_rule_raw,
                    request.matched_rule_line,
                    request.matched_rule_source,
                ) = matched_rule_display(rule);
            }
        }
        if !event.policy_rejected {
            if let Some(leg) = event
                .upstream_local_port
                .and_then(|port| guard.mitm_leg2_index.get(&port))
            {
                details.leg2_applied =
                    apply_mitm_leg2(&mut request, leg, config, selected_policies, rulesets);
            }
        }
        let evicted = guard.bodies.insert(
            &request.id,
            event.captured_request_body,
            event.captured_response_body,
        );
        if let Some(http) = &mut request.http {
            let entry = guard.bodies.entries.peek(&request.id);
            http.has_captured_request_body = entry.is_some_and(|body| body.request.is_some());
            http.has_captured_response_body = entry.is_some_and(|body| body.response.is_some());
        }
        if !evicted.is_empty() {
            for row in &mut guard.completed {
                if evicted.contains(&row.id) {
                    if let Some(http) = &mut row.http {
                        http.has_captured_request_body = false;
                        http.has_captured_response_body = false;
                    }
                }
            }
        }
        guard.mitm_requests.insert(request.id.clone(), details);
        guard.push_completed(request);
    }

    pub(crate) fn request_http_inspection(&self, request_id: &str) -> Option<HttpInspectionInfo> {
        let guard = self.inner.read();
        guard
            .active_ids
            .get(request_id)
            .or_else(|| {
                guard
                    .completed
                    .iter()
                    .find(|request| request.id == request_id)
            })?
            .http
            .clone()
    }

    pub fn get_request_body(&self, request_id: &str, phase: &str) -> Option<CapturedBodyPayload> {
        let body = {
            let guard = self.inner.read();
            let bodies = guard.bodies.entries.peek(request_id)?;
            match phase {
                "request" => bodies.request.clone(),
                "response" => bodies.response.clone(),
                _ => None,
            }?
        };
        let text_preview = body_text(&body);
        Some(CapturedBodyPayload {
            request_id: request_id.into(),
            phase: phase.into(),
            content_type: body.content_type.clone(),
            content_encoding: body.content_encoding.clone(),
            total_bytes: body.total_bytes,
            captured_bytes: body.bytes.len(),
            truncated: body.truncated,
            is_binary: text_preview.is_none(),
            text_preview,
            bytes_base64: STANDARD.encode(&body.bytes),
        })
    }

    pub fn reveal_request_header(
        &self,
        request_id: &str,
        phase: &str,
        header_index: usize,
    ) -> Option<RawHeaderEntry> {
        let guard = self.inner.read();
        let entry = guard.mitm_requests.get(request_id)?;
        let headers = match phase {
            "request" => &entry.request_headers,
            "response" => &entry.response_headers,
            _ => return None,
        };
        headers
            .get(header_index)
            .filter(|header| is_sensitive_header(&header.name))
            .cloned()
    }

    /// Generate realistic Surge demo traffic evaluated against the user's ACTUAL `.conf` rules!
    pub fn tick_demo_traffic(
        &self,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
    ) {
        self.tick_demo_traffic_with_rulesets(config, selected_policies, &BTreeMap::new());
    }

    pub(crate) fn tick_demo_traffic_with_rulesets(
        &self,
        config: &SurgeConfig,
        selected_policies: &BTreeMap<String, String>,
        cached_rulesets: &BTreeMap<String, CachedRuleSet>,
    ) {
        const SAMPLES: &[(&str, &str, u16, &str, &str, u64, u64)] = &[
            (
                "api.openai.com",
                "104.18.33.45",
                443,
                "TCP",
                r"C:\Users\Demo\AppData\Local\Programs\Cursor\Cursor.exe",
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
                r"C:\Users\Demo\AppData\Roaming\Telegram Desktop\Telegram.exe",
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

        let trace = evaluate_rules_with_rulesets(
            config,
            &RuleEvalInput {
                url_or_host: host.to_string(),
                resolved_ip: Some(ip.to_string()),
                dest_port: Some(port),
                protocol: Some(net.to_string()),
                process_name: Some(proc_name.clone()),
                process_path: Some(proc_path.to_string()),
                package_name: None,
                src_ip: None,
            },
            selected_policies,
            cached_rulesets,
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
                    guard.push_completed(finished);
                }
            }
        }

        let (matched_raw, matched_line, matched_src) = trace
            .matched_rule
            .as_ref()
            .map(matched_rule_display)
            .unwrap_or_else(|| ("FINAL".to_string(), None, "profile".to_string()));

        let id = format!("demo-{}", guard.sim_counter);
        let req = TrackedRequest {
            id: id.clone(),
            target_host: host.to_string(),
            target_ip: Some(ip.to_string()),
            target_port: port,
            source_ip: Some("127.0.0.1".into()),
            source_port: Some(49152 + (guard.sim_counter % 16384) as u16),
            inbound_type: Some(if net == "UDP" { "TUN" } else { "Mixed" }.into()),
            dns_mode: Some("normal".into()),
            kernel_rule: trace
                .matched_rule
                .as_ref()
                .map(|rule| rule.raw.split(',').next().unwrap_or_default().trim().into()),
            kernel_rule_payload: trace
                .matched_rule
                .as_ref()
                .and_then(|rule| nonempty(rule.pattern.clone())),
            network: net.to_string(),
            process_name: proc_name,
            process_path: Some(proc_path.to_string()),
            package_name: None,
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
            http: None,
        };

        if rejected {
            guard.push_completed(req);
        } else {
            guard.active_ids.insert(id, req);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let guard = self.inner.read();
        let mut active: Vec<_> = guard.active_ids.values().collect();
        let active_count = active.len();
        let newest_first =
            |a: &&TrackedRequest, b: &&TrackedRequest| b.start_time.cmp(&a.start_time);
        if active.len() > MAX_RECENT_REQUESTS {
            active.select_nth_unstable_by(MAX_RECENT_REQUESTS, newest_first);
            active.truncate(MAX_RECENT_REQUESTS);
        }
        active.sort_unstable_by(newest_first);
        let requests = active
            .into_iter()
            .chain(guard.completed.iter())
            .take(MAX_RECENT_REQUESTS)
            .cloned()
            .collect();

        TelemetrySnapshot {
            upload_bps: guard.upload_bps,
            download_bps: guard.download_bps,
            total_upload_bytes: guard.total_upload_bytes,
            total_download_bytes: guard.total_download_bytes,
            active_connections: active_count,
            history: guard.history.iter().copied().collect(),
            requests,
            node_delays_ms: guard.node_delays_ms.clone(),
        }
    }
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn body_text(body: &CapturedBodyData) -> Option<String> {
    if body.content_encoding.as_deref().is_some_and(|encoding| {
        encoding.split(',').any(|part| {
            let part = part.trim();
            !part.is_empty() && !part.eq_ignore_ascii_case("identity")
        })
    }) {
        return None;
    }
    let text = match std::str::from_utf8(&body.bytes) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(error) if body.truncated && error.error_len().is_none() => {
            String::from_utf8_lossy(&body.bytes)
        }
        Err(_) => return None,
    };
    let controls = text
        .chars()
        .filter(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'));
    if text.contains('\0') || controls.take(text.len() / 20 + 1).count() > text.len() / 20 {
        return None;
    }
    Some(text.into_owned())
}

fn normalize_mitm_host(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn apply_mitm_leg1(request: &mut TrackedRequest, details: &mut MitmRequestDetails, leg: &MitmLeg1) {
    let distance = (leg.started_at - details.conn_started_at)
        .num_milliseconds()
        .abs();
    if distance <= 2_000
        && details
            .leg1_distance_ms
            .is_none_or(|previous| distance < previous)
    {
        details.leg1_distance_ms = Some(distance);
        request.process_name.clone_from(&leg.process_name);
        request.process_path.clone_from(&leg.process_path);
        request.package_name.clone_from(&leg.package_name);
    }
}

fn mitm_rule_trace(
    request: &TrackedRequest,
    config: &SurgeConfig,
    selections: &BTreeMap<String, String>,
    rulesets: &BTreeMap<String, CachedRuleSet>,
) -> RuleTraceResult {
    let mut host = request.target_host.as_str();
    let protocol = request.http.as_ref().map(|http| {
        if let Some(url) = &http.rewritten_url {
            host = url.as_str();
        }
        if http.mitm_decrypted {
            "HTTPS"
        } else {
            "HTTP"
        }
    });
    evaluate_rules_with_rulesets(
        config,
        &RuleEvalInput {
            url_or_host: host.to_owned(),
            resolved_ip: request.target_ip.clone(),
            dest_port: Some(request.target_port),
            protocol: protocol.map(str::to_owned),
            process_name: request
                .process_path
                .as_ref()
                .map(|_| request.process_name.clone()),
            process_path: request.process_path.clone(),
            package_name: request.package_name.clone(),
            src_ip: None,
        },
        selections,
        rulesets,
    )
}

fn apply_mitm_leg2(
    request: &mut TrackedRequest,
    leg: &MitmLeg2,
    config: &SurgeConfig,
    selections: &BTreeMap<String, String>,
    rulesets: &BTreeMap<String, CachedRuleSet>,
) -> bool {
    if let Some(end) = request.end_time {
        let start = end
            - chrono::TimeDelta::milliseconds(request.duration_ms.min(i64::MAX as u64 / 2) as i64);
        if leg.started_at < start - chrono::TimeDelta::seconds(1)
            || leg.started_at > end + chrono::TimeDelta::milliseconds(250)
        {
            return false;
        }
    }
    request.target_ip.clone_from(&leg.target_ip);
    if let Some(last) = leg.chains.last() {
        request.policy_chain.clone_from(&leg.chains);
        request.final_node.clone_from(last);
    }
    let trace = mitm_rule_trace(request, config, selections, rulesets);
    (
        request.matched_rule_raw,
        request.matched_rule_line,
        request.matched_rule_source,
    ) = resolve_matched_rule_display(config, &trace, &leg.rule, &leg.rule_payload);
    true
}

fn matched_rule_display(rule: &SurgeRule) -> (String, Option<usize>, String) {
    let kind = match rule.kind {
        RuleKind::RuleSet if !rule.pattern.eq_ignore_ascii_case("LAN") => Some("RULE-SET"),
        RuleKind::DomainSet => Some("DOMAIN-SET"),
        _ => None,
    };
    let raw = if let Some(kind) = kind {
        format!(
            "{kind},{},{}",
            sanitize_url_label(rule.pattern.trim()),
            rule.policy
        )
    } else {
        rule.raw.clone()
    };
    (raw, Some(rule.line_number), rule.source.clone())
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
        matched_rule_display(rule)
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
    use surge_conf::{evaluate_rules, parse_surge_conf};

    #[test]
    fn caches_body_bytes_with_a_fifo_budget_and_exposes_explicit_preview() {
        let store = TelemetryStore::new();
        let config = surge_conf::parse_surge_conf_raw("[Rule]\nFINAL,DIRECT");
        let empty = BTreeMap::new();
        let body = |bytes: Vec<u8>, encoding: Option<&str>, truncated| CapturedBodyData {
            total_bytes: bytes.len() as u64 + u64::from(truncated),
            bytes,
            truncated,
            content_type: Some("text/plain".into()),
            content_encoding: encoding.map(str::to_owned),
        };
        let event = |id: String, request, response| MitmRequestEvent {
            request_id: id,
            orig_host: "example.test".into(),
            orig_port: 443,
            request_started_at: Utc::now(),
            conn_started_at: Utc::now(),
            upstream_local_port: None,
            policy_rejected: false,
            upload_bytes: 0,
            download_bytes: 0,
            duration_ms: 0,
            http: HttpInspectionInfo::default(),
            raw_request_headers: Vec::new(),
            raw_response_headers: Vec::new(),
            captured_request_body: request,
            captured_response_body: response,
        };
        let slots = BODY_CACHE_BUDGET / (2 * MAX_CAPTURED_BODY_BYTES);
        for index in 0..=slots {
            let fake_body = || body(vec![b'x'; MAX_CAPTURED_BODY_BYTES], None, false);
            store.record_mitm_event(
                event(index.to_string(), Some(fake_body()), Some(fake_body())),
                &config,
                &empty,
                &BTreeMap::new(),
            );
        }
        assert_eq!(store.inner.read().bodies.bytes, BODY_CACHE_BUDGET);
        assert!(store.get_request_body("0", "request").is_none());
        assert!(store.get_request_body("0", "response").is_none());
        assert!(store.get_request_body("1", "response").is_some());
        let snapshot = store.snapshot();
        assert!(
            !snapshot
                .requests
                .iter()
                .find(|row| row.id == "0")
                .unwrap()
                .http
                .as_ref()
                .unwrap()
                .has_captured_request_body
        );
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains("bytesBase64"));
        assert!(!json.contains("xxxxxxxxxxxxxxxx"));

        store.record_mitm_event(
            event(
                "content".into(),
                Some(body(b"cut utf8: \xf0\x9f".to_vec(), None, true)),
                Some(body(b"looks like UTF-8".to_vec(), Some("gzip"), false)),
            ),
            &config,
            &empty,
            &BTreeMap::new(),
        );
        let request = store.get_request_body("content", "request").unwrap();
        assert!(!request.is_binary);
        assert_eq!(request.text_preview.as_deref(), Some("cut utf8: \u{fffd}"));
        let response = store.get_request_body("content", "response").unwrap();
        assert!(response.is_binary);
        assert_eq!(response.bytes_base64, "bG9va3MgbGlrZSBVVEYtOA==");
        assert!(response.text_preview.is_none());
        assert!(store.get_request_body("content", "REQUEST").is_none());
        assert!(body_text(&body(b"n\0l".to_vec(), None, false)).is_none());
        store.clear_requests();
        assert_eq!(store.inner.read().bodies.bytes, 0);
        assert!(store.get_request_body("content", "request").is_none());
    }

    #[test]
    fn clash_inbound_metadata_and_surge_rule_are_both_visible() {
        let store = TelemetryStore::new();
        let config = surge_conf::parse_surge_conf_raw("[Rule]\nDOMAIN,example.test,DIRECT");
        let frame = serde_json::from_value(serde_json::json!({
            "connections": [{
                "id": "udp", "start": Utc::now(), "rule": "Domain", "rulePayload": "example.test",
                "metadata": {"host": "example.test", "network": "udp", "type": "TUN",
                    "sourceIP": "192.0.2.3", "sourcePort": "5151", "dnsMode": "normal",
                    "destinationPort": "443"}
            }]
        }))
        .unwrap();
        store.ingest_clash_frame(frame, &config, &BTreeMap::new(), &BTreeMap::new());
        let row = &store.snapshot().requests[0];
        assert_eq!(row.source_ip.as_deref(), Some("192.0.2.3"));
        assert_eq!(row.source_port, Some(5151));
        assert_eq!(row.inbound_type.as_deref(), Some("TUN"));
        assert_eq!(row.dns_mode.as_deref(), Some("normal"));
        assert_eq!(row.kernel_rule.as_deref(), Some("Domain"));
        assert_eq!(row.kernel_rule_payload.as_deref(), Some("example.test"));
        assert_eq!(row.matched_rule_raw, "DOMAIN,example.test,DIRECT");
    }

    #[test]
    fn snapshot_retains_total_active_count_and_bounds_returned_requests() {
        let store = TelemetryStore::new();
        let config = surge_conf::parse_surge_conf_raw("[Rule]\nFINAL,DIRECT");
        store.tick_demo_traffic_with_rulesets(&config, &BTreeMap::new(), &BTreeMap::new());
        let mut inner = store.inner.write();
        let sample = inner
            .active_ids
            .values()
            .next()
            .or_else(|| inner.completed.front())
            .unwrap()
            .clone();
        let count = MAX_RECENT_REQUESTS + 20;
        for index in 0..count {
            let mut request = sample.clone();
            request.id = index.to_string();
            request.start_time += chrono::TimeDelta::milliseconds(index as i64);
            inner.active_ids.insert(request.id.clone(), request);
        }
        let actual_count = inner.active_ids.len();
        drop(inner);
        let snapshot = store.snapshot();
        assert_eq!(snapshot.active_connections, actual_count);
        assert_eq!(snapshot.requests.len(), MAX_RECENT_REQUESTS);
        assert_eq!(snapshot.requests[0].id, (count - 1).to_string());
    }

    #[test]
    fn hides_mitm_legs_and_backfills_by_source_port_and_process() {
        let store = TelemetryStore::new();
        let profile = parse_surge_conf("[Rule]\nDOMAIN,fixture.test,Fallback\nFINAL,DIRECT");
        let empty = BTreeMap::new();
        let rulesets = BTreeMap::new();
        let now = Utc::now();
        let conn_started_at = now - chrono::Duration::minutes(2);
        let mut http = HttpInspectionInfo {
            mitm_decrypted: true,
            sanitized_url: "https://fixture.test/safe".into(),
            ..Default::default()
        };
        http.request_headers.push(surge_mitm::HttpHeaderSummary {
            index: 0,
            name: "authorization".into(),
            value: "Bearer <redacted>".into(),
            sensitive: true,
            value_length: 18,
            modified_by: None,
        });
        let event = MitmRequestEvent {
            request_id: "mitm-telemetry".into(),
            orig_host: "fixture.test".into(),
            orig_port: 443,
            request_started_at: now,
            conn_started_at,
            upstream_local_port: Some(25001),
            policy_rejected: false,
            upload_bytes: 100,
            download_bytes: 200,
            duration_ms: 50,
            http,
            raw_request_headers: vec![RawHeaderEntry {
                name: "authorization".into(),
                value: "Bearer secret-value".into(),
            }],
            raw_response_headers: vec![RawHeaderEntry {
                name: "set-cookie".into(),
                value: "session=very-secret".into(),
            }],
            captured_request_body: None,
            captured_response_body: None,
        };
        store.record_mitm_event(event.clone(), &profile, &empty, &rulesets);
        assert_eq!(store.snapshot().requests[0].process_name, "HTTPS MITM");
        assert_eq!(store.snapshot().requests[0].matched_rule_line, Some(2));
        let frame = |leg1_up: u64, leg1_down: u64, total_up: u64, total_down: u64| {
            serde_json::from_value(serde_json::json!({
                "uploadTotal": total_up, "downloadTotal": total_down,
                "connections": [
                    { "id": "front", "start": conn_started_at, "chains": ["mitm-out"], "upload": leg1_up, "download": leg1_down,
                      "metadata": {"type": "mixed/mixed-in", "host":"fixture.test", "destinationPort":"443",
                        "processPath": "C:\\Apps\\browser.exe", "network": "tcp" }},
                    { "id": "wrong-back", "start": now, "chains": ["OtherPolicy"], "rule":"final",
                      "metadata": {"type": "socks/mitm-in", "sourceIP": "127.0.0.1", "sourcePort":25002,
                        "host":"fixture.test", "processPath":"C:\\Apps\\app.exe", "destinationPort":"443" }},
                    { "id": "back", "start": now, "chains": ["Node", "Group"], "rule":"domain=fixture.test",
                      "metadata": {"type": "socks/mitm-in", "sourceIP": "127.0.0.1", "sourcePort":"25001",
                        "host":"fixture.test", "destinationIP":"1.1.1.1", "destinationPort":"443" }}
                ]
            })).unwrap()
        };
        for stats in [(100, 150, 400, 500), (150, 250, 450, 600)] {
            store.ingest_clash_frame(
                frame(stats.0, stats.1, stats.2, stats.3),
                &profile,
                &empty,
                &rulesets,
            );
            let snapshot = store.snapshot();
            assert_eq!(
                (snapshot.total_upload_bytes, snapshot.total_download_bytes),
                (300, 350)
            );
            assert_eq!(snapshot.active_connections, 0);
            assert_eq!(snapshot.requests.len(), 1);
            let request = &snapshot.requests[0];
            assert_eq!(request.process_name, "browser.exe");
            assert_eq!(request.start_time, now);
            assert_eq!(request.policy_chain, ["Group", "Node"]);
            assert_eq!(request.target_ip.as_deref(), Some("1.1.1.1"));
            assert_eq!(request.matched_rule_line, Some(2));
            let snapshot = serde_json::to_string(&snapshot).unwrap();
            for hidden in [
                "app.exe",
                "OtherPolicy",
                "secret-value",
                "very-secret",
                "rawRequestHeaders",
            ] {
                assert!(!snapshot.contains(hidden), "{hidden}");
            }
        }
        assert_eq!(
            store
                .reveal_request_header("mitm-telemetry", "request", 0)
                .unwrap()
                .value,
            "Bearer secret-value"
        );
        assert_eq!(
            store
                .reveal_request_header("mitm-telemetry", "response", 0)
                .unwrap()
                .value,
            "session=very-secret"
        );
        assert!(store
            .reveal_request_header("mitm-telemetry", "other", 0)
            .is_none());
        assert!(store
            .reveal_request_header("mitm-telemetry", "request", 1)
            .is_none());
        store.record_mitm_event(event.clone(), &profile, &empty, &rulesets);
        assert_eq!(store.snapshot().requests.len(), 1);
        for id in 0..MAX_RECENT_REQUESTS {
            let mut newer = event.clone();
            newer.request_id = id.to_string();
            store.record_mitm_event(newer, &profile, &empty, &rulesets);
        }
        assert!(store
            .reveal_request_header("mitm-telemetry", "request", 0)
            .is_none());
        store.clear_requests();
        assert!(store.reveal_request_header("399", "request", 0).is_none());
    }

    #[test]
    fn maps_singbox_rule_strings_to_surge_source_lines() {
        let remote = "https://alice:password@example.com/rules.list?token=query-secret";
        let domains = "https://example.com/sub/path-secret/domains.list";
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
            let expected_raw = match line {
                3 => "RULE-SET,example.com/rules.list,Proxy",
                4 => "DOMAIN-SET,example.com/sub/•••/domains.list,DIRECT",
                _ => &expected.raw,
            };
            assert_eq!(
                matched,
                (
                    expected_raw.to_string(),
                    Some(line),
                    expected.source.clone()
                ),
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
                ip_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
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
        assert_eq!(
            request.matched_rule_raw,
            "RULE-SET,example.com/remote.list,Proxy"
        );
        assert_eq!(request.final_node, "Proxy");
    }
}

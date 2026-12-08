use super::serialized_label;
use std::collections::HashMap;
use surge_engine::{RequestStatus, TelemetrySnapshot, TrackedRequest, TrafficPoint};
use surge_mitm::{HttpHeaderSummary, HttpInspectionInfo, HttpPipelineStep};

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTrafficPoint {
    pub timestamp_ms: i64,
    pub upload_bps: u64,
    pub download_bps: u64,
}

impl From<TrafficPoint> for FfiTrafficPoint {
    fn from(point: TrafficPoint) -> Self {
        Self {
            timestamp_ms: point.timestamp_ms,
            upload_bps: point.upload_bps,
            download_bps: point.download_bps,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRequestStatus {
    Active,
    Completed,
    Rejected,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTrackedRequestSummary {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub package_name: Option<String>,
    pub process_name: String,
    pub policy: String,
    pub policy_chain: Vec<String>,
    pub rule_summary: String,
    pub rule_line: Option<u64>,
    pub rule_source: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub started_at_ms: i64,
    pub duration_ms: u64,
    pub status: FfiRequestStatus,
    pub is_mitm: bool,
    pub has_rewrite: bool,
    pub has_map_local: bool,
    pub has_script: bool,
    pub http_method: Option<String>,
    pub http_status_code: Option<u16>,
    pub http_path_preview: Option<String>,
}

impl From<TrackedRequest> for FfiTrackedRequestSummary {
    fn from(request: TrackedRequest) -> Self {
        let http = request.http.as_ref();
        Self {
            id: request.id,
            host: request.target_host,
            port: request.target_port,
            protocol: request.network,
            package_name: request.package_name,
            process_name: request.process_name,
            policy: request.final_node,
            policy_chain: request.policy_chain,
            rule_summary: request.matched_rule_raw,
            rule_line: request.matched_rule_line.map(|line| line as u64),
            rule_source: request.matched_rule_source,
            upload_bytes: request.upload_bytes,
            download_bytes: request.download_bytes,
            started_at_ms: request.start_time.timestamp_millis(),
            duration_ms: request.duration_ms,
            status: match request.status {
                RequestStatus::Active => FfiRequestStatus::Active,
                RequestStatus::Completed => FfiRequestStatus::Completed,
                RequestStatus::Rejected => FfiRequestStatus::Rejected,
            },
            is_mitm: http.is_some_and(|http| http.mitm_decrypted),
            has_rewrite: http.is_some_and(|http| http.has_rewrite),
            has_map_local: http.is_some_and(|http| http.has_map_local),
            has_script: http.is_some_and(|http| http.has_script),
            http_method: http.map(|http| http.method.clone()),
            http_status_code: http.and_then(|http| http.status_code),
            http_path_preview: request.http.map(|http| http.sanitized_path),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTelemetrySnapshot {
    pub upload_bps: u64,
    pub download_bps: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub active_connections: u64,
    pub history: Vec<FfiTrafficPoint>,
    pub requests: Vec<FfiTrackedRequestSummary>,
    pub node_delays_ms: HashMap<String, Option<u64>>,
}

impl From<TelemetrySnapshot> for FfiTelemetrySnapshot {
    fn from(snapshot: TelemetrySnapshot) -> Self {
        Self {
            upload_bps: snapshot.upload_bps,
            download_bps: snapshot.download_bps,
            total_upload_bytes: snapshot.total_upload_bytes,
            total_download_bytes: snapshot.total_download_bytes,
            active_connections: snapshot.active_connections as u64,
            history: snapshot.history.into_iter().map(Into::into).collect(),
            requests: snapshot.requests.into_iter().map(Into::into).collect(),
            node_delays_ms: snapshot.node_delays_ms.into_iter().collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiHttpPhase {
    Request,
    Response,
}

impl FfiHttpPhase {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHeaderEntry {
    pub name: String,
    pub value: String,
    pub redacted: bool,
    pub index: u32,
}

impl From<HttpHeaderSummary> for FfiHeaderEntry {
    fn from(header: HttpHeaderSummary) -> Self {
        let redacted = header.sensitive || surge_mitm::events::is_sensitive_header(&header.name);
        Self {
            name: header.name,
            value: if redacted {
                "<redacted>".into()
            } else {
                header.value
            },
            redacted,
            index: header.index as u32,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHttpPipelineStep {
    pub kind: String,
    pub phase: String,
    pub name: String,
    pub line_number: u64,
    pub source: String,
    pub outcome: String,
    pub duration_ms: u64,
    pub summary: String,
    pub script_log_id: Option<String>,
}

impl From<HttpPipelineStep> for FfiHttpPipelineStep {
    fn from(step: HttpPipelineStep) -> Self {
        Self {
            kind: serialized_label(step.kind),
            phase: step.phase,
            name: step.name,
            line_number: step.line_number as u64,
            source: step.source,
            outcome: serialized_label(step.outcome),
            duration_ms: step.duration_ms,
            summary: step.summary,
            script_log_id: step.script_log_id,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHttpInspectionDetail {
    pub mitm_decrypted: bool,
    pub protocol_version: String,
    pub method: String,
    pub sanitized_url: String,
    pub sanitized_path: String,
    pub rewritten_url: Option<String>,
    pub status_code: Option<u16>,
    pub status_text: Option<String>,
    pub content_type: Option<String>,
    pub request_headers: Vec<FfiHeaderEntry>,
    pub response_headers: Vec<FfiHeaderEntry>,
    pub pipeline: Vec<FfiHttpPipelineStep>,
    pub has_rewrite: bool,
    pub has_map_local: bool,
    pub has_script: bool,
    pub script_failed: bool,
}

impl From<HttpInspectionInfo> for FfiHttpInspectionDetail {
    fn from(http: HttpInspectionInfo) -> Self {
        Self {
            mitm_decrypted: http.mitm_decrypted,
            protocol_version: http.protocol_version,
            method: http.method,
            sanitized_url: http.sanitized_url,
            sanitized_path: http.sanitized_path,
            rewritten_url: http.rewritten_url,
            status_code: http.status_code,
            status_text: http.status_text,
            content_type: http.content_type,
            request_headers: http.request_headers.into_iter().map(Into::into).collect(),
            response_headers: http.response_headers.into_iter().map(Into::into).collect(),
            pipeline: http.pipeline.into_iter().map(Into::into).collect(),
            has_rewrite: http.has_rewrite,
            has_map_local: http.has_map_local,
            has_script: http.has_script,
            script_failed: http.script_failed,
        }
    }
}

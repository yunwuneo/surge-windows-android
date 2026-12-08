use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpPipelineStepKind {
    UrlRewrite,
    HeaderRewrite,
    MapLocal,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpPipelineStepOutcome {
    Applied,
    MatchedNoop,
    Timeout,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpPipelineStep {
    pub kind: HttpPipelineStepKind,
    pub phase: String,
    pub name: String,
    pub line_number: usize,
    pub source: String,
    pub outcome: HttpPipelineStepOutcome,
    pub duration_ms: u64,
    pub summary: String,
    pub script_log_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeaderSummary {
    pub index: usize,
    pub name: String,
    pub value: String,
    pub sensitive: bool,
    pub value_length: usize,
    pub modified_by: Option<HttpPipelineStepKind>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RawHeaderEntry {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for RawHeaderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawHeaderEntry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpInspectionInfo {
    pub mitm_decrypted: bool,
    pub protocol_version: String,
    pub method: String,
    pub sanitized_url: String,
    pub sanitized_path: String,
    pub rewritten_url: Option<String>,
    pub status_code: Option<u16>,
    pub status_text: Option<String>,
    pub content_type: Option<String>,
    #[serde(default)]
    pub request_content_type: Option<String>,
    #[serde(default)]
    pub request_content_encoding: Option<String>,
    #[serde(default)]
    pub response_content_encoding: Option<String>,
    #[serde(default)]
    pub request_body_size: Option<u64>,
    #[serde(default)]
    pub response_body_size: Option<u64>,
    #[serde(default)]
    pub has_captured_request_body: bool,
    #[serde(default)]
    pub has_captured_response_body: bool,
    #[serde(default)]
    pub timing_ttfb_ms: Option<u64>,
    pub request_headers: Vec<HttpHeaderSummary>,
    pub response_headers: Vec<HttpHeaderSummary>,
    pub pipeline: Vec<HttpPipelineStep>,
    pub has_rewrite: bool,
    pub has_map_local: bool,
    pub has_script: bool,
    pub script_failed: bool,
}

pub const MAX_CAPTURED_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct CapturedBodyData {
    pub bytes: Vec<u8>,
    pub total_bytes: u64,
    pub truncated: bool,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
}

impl std::fmt::Debug for CapturedBodyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturedBodyData")
            .field("captured_bytes", &self.bytes.len())
            .field("total_bytes", &self.total_bytes)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MitmRequestEvent {
    pub request_id: String,
    pub orig_host: String,
    pub orig_port: u16,
    pub request_started_at: DateTime<Utc>,
    #[serde(skip)]
    pub conn_started_at: DateTime<Utc>,
    pub upstream_local_port: Option<u16>,
    pub policy_rejected: bool,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub duration_ms: u64,
    pub http: HttpInspectionInfo,
    #[serde(skip)]
    pub raw_request_headers: Vec<RawHeaderEntry>,
    #[serde(skip)]
    pub raw_response_headers: Vec<RawHeaderEntry>,
    #[serde(skip)]
    pub captured_request_body: Option<CapturedBodyData>,
    #[serde(skip)]
    pub captured_response_body: Option<CapturedBodyData>,
}

pub trait MitmEventSink: Send + Sync + 'static {
    fn on_request_event(&self, event: MitmRequestEvent);
}

pub fn is_sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    ) || ["token", "secret", "api-key"]
        .iter()
        .any(|part| name.contains(part))
}

pub fn mask_header_value(name: &str, value: &str) -> String {
    const MASK: &str = "••••••••";
    if !is_sensitive_header(name) {
        return value.to_string();
    }
    if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
    {
        if let Some((scheme, _)) = value.split_once(char::is_whitespace) {
            for known in ["Bearer", "Basic", "Digest", "Negotiate"] {
                if scheme.eq_ignore_ascii_case(known) {
                    return format!("{known} {MASK}");
                }
            }
        }
    }
    MASK.to_string()
}

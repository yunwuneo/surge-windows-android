#![cfg(target_os = "linux")]

use super::security::{
    apply_api_no_store_headers, apply_default_security_headers, is_forbidden_mitm_hostname,
    json_error_response, json_response, revision_conflict_response, BoxBody,
};
use super::{sanitize_mitm_ca_info, WebState};
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ToggleBoolRequest {
    enabled: bool,
}

pub async fn handle_set_mitm_enabled(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ToggleBoolRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };
    match state.runtime.set_mitm_enabled(req.enabled).await {
        Ok(_) => {
            let status = state.build_runtime_status().await;
            state.sse.publish("runtimeStatus", &status);
            json_response(StatusCode::OK, &status)
        }
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "set_mitm_failed",
            &format!("{err:#}"),
        ),
    }
}

pub async fn handle_set_mitm_capture(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: ToggleBoolRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };
    let _ = state.runtime.set_http_capture_enabled(req.enabled).await;
    let status = state.build_runtime_status().await;
    state.sse.publish("runtimeStatus", &status);
    json_response(StatusCode::OK, &status)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AddMitmHostnameRequest {
    hostname: String,
    expected_revision: u64,
}

pub async fn handle_add_mitm_hostname(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: AddMitmHostnameRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };

    let prefs = state.get_preferences();
    let tls_sans = state.tls.sans();
    if is_forbidden_mitm_hostname(
        &req.hostname,
        state.listen_addr.ip(),
        &state.local_ips,
        state.hostname.as_deref(),
        &prefs.allowed_hosts,
        &tls_sans,
    ) {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            "forbidden_mitm_hostname",
            "禁止将本机管理地址、回环地址或管理域名加入 MITM 解密列表",
        );
    }

    let _lock = state.profile_mutation_lock.lock().await;
    let current_rev = state.current_profile_revision();
    if req.expected_revision != current_rev {
        return revision_conflict_response(
            "配置版本已变更，请刷新后重试",
            current_rev,
            req.expected_revision,
        );
    }

    match state.runtime.add_mitm_hostname(&req.hostname).await {
        Ok(_) => {
            let summary = state.build_profile_summary();
            json_response(StatusCode::OK, &summary)
        }
        Err(err) => json_error_response(StatusCode::BAD_REQUEST, "add_mitm_hostname_failed", &err),
    }
}

pub async fn handle_get_mitm_ca(state: &WebState) -> Response<BoxBody> {
    match state.runtime.get_mitm_ca_status().await {
        Ok(info) => json_response(StatusCode::OK, &sanitize_mitm_ca_info(info)),
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "mitm_ca_status_failed",
            &format!("{err:#}"),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GenerateCaRequest {
    #[serde(default)]
    force_reset: bool,
}

pub async fn handle_generate_mitm_ca(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req = if body.is_empty() {
        GenerateCaRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    &format!("请求体格式无效: {err}"),
                );
            }
        }
    };

    match state.runtime.generate_mitm_ca(req.force_reset).await {
        Ok(info) => {
            tracing::info!(
                log_type = "audit",
                action = "mitm.ca.generate",
                outcome = "success",
                force_reset = req.force_reset,
                fingerprint = %info.sha256_fingerprint.as_deref().unwrap_or("none"),
                "MITM CA certificate generated"
            );
            json_response(StatusCode::OK, &sanitize_mitm_ca_info(info))
        }
        Err(err) => {
            tracing::info!(
                log_type = "audit",
                action = "mitm.ca.generate",
                outcome = "failed",
                force_reset = req.force_reset,
                error = %format!("{err:#}"),
                "MITM CA certificate generation failed"
            );
            json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "mitm_ca_generate_failed",
                &format!("{err:#}"),
            )
        }
    }
}

pub async fn handle_get_mitm_ca_pem(state: &WebState) -> Response<BoxBody> {
    match state.runtime.mitm_ca_cert_pem().await {
        Ok(pem) => {
            // Defense-in-depth: guarantee we NEVER emit any private key material.
            if pem.contains("PRIVATE KEY") || !pem.starts_with("-----BEGIN CERTIFICATE-----") {
                return json_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ca_pem_invalid",
                    "拒绝输出异常 CA 证书内容",
                );
            }
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/x-pem-file")
                .header(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"surge-mitm-ca.crt\""),
                )
                .body(Full::new(Bytes::from(pem)).boxed())
                .expect("valid PEM response");
            apply_default_security_headers(resp.headers_mut());
            apply_api_no_store_headers(resp.headers_mut());
            resp
        }
        Err(err) => json_error_response(
            StatusCode::NOT_FOUND,
            "mitm_ca_not_found",
            &format!("{err:#}"),
        ),
    }
}

// --- Scripts Logs & Persistent Store ---

pub fn handle_get_script_logs(state: &WebState, query: Option<&str>) -> Response<BoxBody> {
    let script_name = query.and_then(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .find(|(k, _)| k == "scriptName")
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
    });
    let snap = state.runtime.get_script_logs(script_name.as_deref());
    json_response(StatusCode::OK, &snap)
}

pub fn handle_clear_script_logs(state: &WebState) -> Response<BoxBody> {
    state.runtime.clear_script_logs();
    json_response(StatusCode::OK, &json!({ "ok": true }))
}

pub fn handle_list_script_store(state: &WebState) -> Response<BoxBody> {
    json_response(
        StatusCode::OK,
        &state.runtime.list_persistent_store_entries(),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteStoreKeyRequest {
    key: String,
}

pub fn handle_delete_script_store_key(state: &WebState, body: &[u8]) -> Response<BoxBody> {
    let req: DeleteStoreKeyRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                &format!("请求体格式无效: {err}"),
            );
        }
    };
    match state.runtime.delete_persistent_store_key(&req.key) {
        Ok(deleted) => json_response(StatusCode::OK, &json!({ "deleted": deleted })),
        Err(err) => json_error_response(
            StatusCode::BAD_REQUEST,
            "delete_store_key_failed",
            &format!("{err:#}"),
        ),
    }
}

pub fn handle_clear_script_store(state: &WebState) -> Response<BoxBody> {
    match state.runtime.clear_persistent_store() {
        Ok(()) => json_response(StatusCode::OK, &json!({ "ok": true })),
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clear_store_failed",
            &format!("{err:#}"),
        ),
    }
}

#![cfg(target_os = "linux")]

use super::security::{
    has_forbidden_query_auth, is_write_method, json_error_response, require_json_content_type,
    validate_csrf_header, validate_same_origin, BoxBody,
};
use super::{handlers_gateway, handlers_mitm, handlers_profiles, handlers_runtime, WebState};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use rand::Rng as _;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tracing::Instrument as _;

const MAX_SMALL_JSON_BYTES: usize = 64 * 1024;
const MAX_DEFAULT_JSON_BYTES: usize = 1024 * 1024;
const MAX_LARGE_JSON_BYTES: usize = 6 * 1024 * 1024;
const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");
const X_REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

pub async fn handle_http_request(
    state: Arc<WebState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<BoxBody>, Infallible> {
    let started = Instant::now();
    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let client_ip = peer_addr.ip().to_canonical().to_string();
    let (trace_id, request_id) = generate_request_ids();

    let span = tracing::info_span!(
        "http_request",
        trace_id = %trace_id,
        request_id = %request_id
    );

    let mut response = dispatch(state, peer_addr, req).instrument(span.clone()).await;
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(X_REQUEST_ID_HEADER, val);
    }

    let status = response.status().as_u16();
    let latency_ms = started.elapsed().as_millis() as u64;
    let access_path = normalize_access_path(&raw_path);
    span.in_scope(|| {
        if raw_path.starts_with("/assets/") {
            tracing::debug!(
                log_type = "access",
                http_method = %method,
                http_path = %access_path,
                http_status = status,
                latency_ms = latency_ms,
                client_ip = %client_ip,
                "HTTP request completed"
            );
        } else {
            tracing::info!(
                log_type = "access",
                http_method = %method,
                http_path = %access_path,
                http_status = status,
                latency_ms = latency_ms,
                client_ip = %client_ip,
                "HTTP request completed"
            );
        }
    });

    Ok(response)
}

fn generate_request_ids() -> (String, String) {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    let mut trace_id = String::with_capacity(16);
    let mut request_id = String::with_capacity(20);
    request_id.push_str("req-");
    for b in &bytes[..8] {
        let _ = write!(trace_id, "{b:02x}");
    }
    for b in &bytes[8..] {
        let _ = write!(request_id, "{b:02x}");
    }
    (trace_id, request_id)
}

fn normalize_access_path(raw_path: &str) -> String {
    if let Some(subpath) = raw_path.strip_prefix("/api/v1") {
        let segments: Vec<&str> = subpath
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        match segments.as_slice() {
            ["requests", _, "body"] => return "/api/v1/requests/:id/body".to_owned(),
            ["requests", _, "reveal-header"] => {
                return "/api/v1/requests/:id/reveal-header".to_owned();
            }
            ["connections", _] => return "/api/v1/connections/:id".to_owned(),
            ["policies", _, "selection"] => return "/api/v1/policies/:group/selection".to_owned(),
            ["policies", _, "delay-test"] => return "/api/v1/policies/:group/delay-test".to_owned(),
            ["profiles", seg] if !matches!(*seg, "active" | "validate" | "import-url") => {
                return "/api/v1/profiles/:name".to_owned();
            }
            ["profiles", seg, "export"] if *seg != "active" => {
                return "/api/v1/profiles/:name/export".to_owned();
            }
            ["modules", _] => return "/api/v1/modules/:id".to_owned(),
            _ => {}
        }
    }

    let mut clean: String = raw_path
        .chars()
        .filter(|ch| !ch.is_control())
        .take(256)
        .collect();
    if clean.is_empty() {
        clean.push('/');
    }
    clean
}

async fn dispatch(
    state: Arc<WebState>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    // 1. Validate Host / :authority on EVERY request to defeat DNS rebinding (421).
    let authority = match state.host_allowlist.validate_request(&req) {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };

    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    // 2. Non-API paths go to static WebUI assets / SPA fallback.
    if path != "/api" && !path.starts_with("/api/") {
        return state.assets.serve(&method, &path, req.headers());
    }

    // 3. Anything under /api/ outside /api/v1/ returns JSON 404 (never HTML).
    let Some(subpath) = path.strip_prefix("/api/v1") else {
        return json_error_response(StatusCode::NOT_FOUND, "not_found", "API endpoint not found");
    };

    let peer_ip = peer_addr.ip().to_canonical();

    // 4. Public auth routes (no session required).
    match (&method, subpath) {
        (&Method::GET, "/auth/status") => {
            return handlers_runtime::handle_auth_status(&state, req.headers());
        }
        (&Method::POST, "/auth/setup") => {
            if let Err(resp) = validate_same_origin(req.headers(), &authority) {
                return resp;
            }
            if let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_body_limited(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            return handlers_runtime::handle_auth_setup(&state, peer_ip, &body).await;
        }
        (&Method::POST, "/auth/login") => {
            if let Err(resp) = validate_same_origin(req.headers(), &authority) {
                return resp;
            }
            if let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_body_limited(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            return handlers_runtime::handle_auth_login(&state, peer_ip, &body).await;
        }
        _ => {}
    }

    // 5. SSE stream route: forbid query-string auth tokens, enforce same-origin & Cookie session.
    if method == Method::GET && subpath == "/events" {
        if has_forbidden_query_auth(query.as_deref()) {
            return json_error_response(
                StatusCode::FORBIDDEN,
                "query_token_forbidden",
                "禁止通过 URL 查询参数传递认证令牌，请使用同源 Cookie",
            );
        }
        if let Err(resp) = validate_same_origin(req.headers(), &authority) {
            return resp;
        }
        let Some(session) = state
            .auth
            .validate_session_from_headers(req.headers(), true)
        else {
            return json_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "未登录或会话已失效",
            );
        };
        let last_event_id = req
            .headers()
            .get(&LAST_EVENT_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        return state.sse.open_stream(
            session.token_hash,
            last_event_id,
            Arc::clone(&state.auth),
            state.shutdown_rx.clone(),
        );
    }

    // 6. All remaining /api/v1/* endpoints require a valid session; write methods also
    //    require same-origin Origin/Sec-Fetch-Site AND constant-time X-Surge-Csrf.
    if is_write_method(&method) {
        if let Err(resp) = validate_same_origin(req.headers(), &authority) {
            return resp;
        }
    }

    let Some(session) = state
        .auth
        .validate_session_from_headers(req.headers(), true)
    else {
        return json_error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "未登录或会话已失效",
        );
    };

    if is_write_method(&method) {
        if let Err(resp) = validate_csrf_header(req.headers(), &session.csrf_token) {
            return resp;
        }
    }

    // 7. Dispatch authenticated endpoints.
    match (&method, subpath) {
        // --- Auth (authenticated) ---
        (&Method::GET, "/auth/session") => handlers_runtime::handle_auth_session(&session),
        (&Method::POST, "/auth/logout") => handlers_runtime::handle_auth_logout(&state, &session),
        (&Method::POST, "/auth/logout-all") => handlers_runtime::handle_auth_logout_all(&state),
        (&Method::POST, "/auth/password") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_auth_password(&state, peer_ip, &body).await
        }

        // --- Capabilities & System ---
        (&Method::GET, "/capabilities") => handlers_runtime::handle_capabilities(&state).await,
        (&Method::GET, "/system/info") => handlers_runtime::handle_system_info(&state).await,
        (&Method::GET, "/system/diagnostics") => {
            handlers_runtime::handle_system_diagnostics(&state).await
        }
        (&Method::GET, "/system/backup") => handlers_runtime::handle_system_backup(&state).await,
        (&Method::POST, "/system/restore") => {
            let body = match read_json_body(req, MAX_LARGE_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_system_restore(&state, &body).await
        }

        // --- Runtime & Engine ---
        (&Method::GET, "/status") => handlers_runtime::handle_status(&state).await,
        (&Method::POST, "/status/clear-error") => {
            handlers_runtime::handle_clear_error(&state).await
        }
        (&Method::POST, "/engine/start") => handlers_runtime::handle_engine_start(&state).await,
        (&Method::POST, "/engine/stop") => handlers_runtime::handle_engine_stop(&state).await,
        (&Method::POST, "/engine/restart") => handlers_runtime::handle_engine_restart(&state).await,

        // --- Telemetry, Requests, Connections, Rules ---
        (&Method::GET, "/telemetry") => handlers_runtime::handle_telemetry(&state),
        (&Method::DELETE, "/requests") => handlers_runtime::handle_clear_requests(&state),
        (&Method::POST, "/rules/evaluate") => {
            let body = match read_json_body(req, MAX_DEFAULT_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_evaluate_rule(&state, &body)
        }

        // --- Outbound ---
        (&Method::PUT, "/runtime/outbound-mode") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_set_outbound_mode(&state, &body).await
        }

        // --- Profiles (static subpaths first) ---
        (&Method::GET, "/profiles") => handlers_profiles::handle_list_profiles(&state),
        (&Method::GET, "/profiles/active") => handlers_profiles::handle_get_active_profile(&state),
        (&Method::POST, "/profiles/active") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_switch_profile(&state, &body).await
        }
        (&Method::POST, "/profiles/validate") => {
            let body = match read_json_body(req, MAX_LARGE_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_validate_profile(&state, &body).await
        }
        (&Method::POST, "/profiles/import-url") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_import_profile_url(&state, &body).await
        }
        (&Method::POST, "/profiles/active/update-managed") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_update_managed_profile(&state, &body).await
        }

        // --- Modules ---
        (&Method::GET, "/modules") => handlers_profiles::handle_list_modules(&state),
        (&Method::POST, "/modules") => {
            let body = match read_json_body(req, MAX_LARGE_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_apply_module(&state, &body).await
        }

        // --- External Resources ---
        (&Method::GET, "/resources") => handlers_profiles::handle_get_resources(&state),
        (&Method::POST, "/resources/refresh") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_refresh_resources(&state, &body).await
        }

        // --- MITM & Scripts ---
        (&Method::PUT, "/mitm/enabled") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_mitm::handle_set_mitm_enabled(&state, &body).await
        }
        (&Method::PUT, "/mitm/capture") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_mitm::handle_set_mitm_capture(&state, &body).await
        }
        (&Method::POST, "/mitm/hostnames") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_mitm::handle_add_mitm_hostname(&state, &body).await
        }
        (&Method::GET, "/mitm/ca") => handlers_mitm::handle_get_mitm_ca(&state).await,
        (&Method::POST, "/mitm/ca/generate") => {
            let body = match read_optional_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_mitm::handle_generate_mitm_ca(&state, &body).await
        }
        (&Method::GET, "/mitm/ca/pem") => handlers_mitm::handle_get_mitm_ca_pem(&state).await,
        (&Method::GET, "/scripts/logs") => {
            handlers_mitm::handle_get_script_logs(&state, query.as_deref())
        }
        (&Method::DELETE, "/scripts/logs") => handlers_mitm::handle_clear_script_logs(&state),
        (&Method::GET, "/scripts/store") => handlers_mitm::handle_list_script_store(&state),
        (&Method::POST, "/scripts/store/delete") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_mitm::handle_delete_script_store_key(&state, &body)
        }
        (&Method::DELETE, "/scripts/store") => handlers_mitm::handle_clear_script_store(&state),

        // --- Network & Gateway ---
        (&Method::PUT, "/network/local-tun") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_set_local_tun(&state, &body).await
        }
        (&Method::PUT, "/network/explicit-proxy") => {
            let body = match read_json_body(req, MAX_DEFAULT_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_set_explicit_proxy(&state, &body).await
        }
        (&Method::GET, "/gateway") => handlers_gateway::handle_get_gateway(&state).await,
        (&Method::POST, "/gateway/preflight") => {
            let body = match read_json_body(req, MAX_DEFAULT_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_preflight_gateway(&state, &body).await
        }
        (&Method::PUT, "/gateway/config") => {
            let body = match read_json_body(req, MAX_DEFAULT_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_put_gateway_config(&state, &body).await
        }
        (&Method::POST, "/gateway/trial/confirm") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_confirm_trial(&state, &body).await
        }
        (&Method::POST, "/gateway/trial/rollback") => {
            let body = match read_optional_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_rollback_trial(&state, &body).await
        }
        (&Method::POST, "/gateway/fallback") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_gateway_fallback(&state, &body).await
        }
        (&Method::POST, "/gateway/ipv6-confirm") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_gateway::handle_gateway_ipv6_confirm(&state, &body).await
        }

        // --- Management Server Settings ---
        (&Method::GET, "/server/tls") => handlers_runtime::handle_get_server_tls(&state),
        (&Method::PUT, "/server/tls") => {
            let body = match read_json_body(req, 256 * 1024).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_put_server_tls(&state, &body)
        }
        (&Method::GET, "/server/preferences") => {
            handlers_runtime::handle_get_server_preferences(&state).await
        }
        (&Method::PUT, "/server/preferences") => {
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_put_server_preferences(&state, &body).await
        }

        // --- Parameterized routes ---
        _ => dispatch_parameterized(&state, &method, subpath, query.as_deref(), req).await,
    }
}

async fn dispatch_parameterized(
    state: &Arc<WebState>,
    method: &Method,
    subpath: &str,
    query: Option<&str>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let segments: Vec<&str> = subpath
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match (method, segments.as_slice()) {
        // GET /api/v1/requests/{id}/body
        (&Method::GET, ["requests", raw_id, "body"]) => {
            let Some(id) = decode_path_segment(raw_id) else {
                return json_error_response(StatusCode::BAD_REQUEST, "invalid_id", "无效的请求 ID");
            };
            handlers_runtime::handle_get_request_body(state, &id, query)
        }
        // POST /api/v1/requests/{id}/reveal-header
        (&Method::POST, ["requests", raw_id, "reveal-header"]) => {
            let Some(id) = decode_path_segment(raw_id) else {
                return json_error_response(StatusCode::BAD_REQUEST, "invalid_id", "无效的请求 ID");
            };
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_reveal_request_header(state, &id, &body)
        }
        // DELETE /api/v1/connections/{id}
        (&Method::DELETE, ["connections", raw_id]) => {
            let Some(id) = decode_path_segment(raw_id) else {
                return json_error_response(StatusCode::BAD_REQUEST, "invalid_id", "无效的连接 ID");
            };
            handlers_runtime::handle_close_connection(state, &id).await
        }
        // PUT /api/v1/policies/{group}/selection
        (&Method::PUT, ["policies", raw_group, "selection"]) => {
            let Some(group) = decode_path_segment(raw_group) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_group",
                    "无效的策略组名称",
                );
            };
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_runtime::handle_select_policy(state, &group, &body).await
        }
        // POST /api/v1/policies/{group}/delay-test
        (&Method::POST, ["policies", raw_group, "delay-test"]) => {
            let Some(group) = decode_path_segment(raw_group) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_group",
                    "无效的策略组名称",
                );
            };
            handlers_runtime::handle_delay_test(state, &group).await
        }
        // PUT /api/v1/profiles/{name}
        (&Method::PUT, ["profiles", raw_name]) => {
            let Some(name) = decode_path_segment(raw_name) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_profile_name",
                    "无效的配置文件名称",
                );
            };
            let body = match read_json_body(req, MAX_LARGE_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_save_profile(state, &name, &body).await
        }
        // DELETE /api/v1/profiles/{name}
        (&Method::DELETE, ["profiles", raw_name]) => {
            let Some(name) = decode_path_segment(raw_name) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_profile_name",
                    "无效的配置文件名称",
                );
            };
            let body = match read_optional_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_delete_profile(state, &name, query, &body).await
        }
        // GET /api/v1/profiles/{name}/export
        (&Method::GET, ["profiles", raw_name, "export"]) => {
            let Some(name) = decode_path_segment(raw_name) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_profile_name",
                    "无效的配置文件名称",
                );
            };
            handlers_profiles::handle_export_profile(state, &name)
        }
        // PATCH /api/v1/modules/{id}
        (&Method::PATCH, ["modules", raw_id]) => {
            let Some(id) = decode_path_segment(raw_id) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_module_id",
                    "无效的模块 ID",
                );
            };
            let body = match read_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_toggle_module(state, &id, &body).await
        }
        // DELETE /api/v1/modules/{id}
        (&Method::DELETE, ["modules", raw_id]) => {
            let Some(id) = decode_path_segment(raw_id) else {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_module_id",
                    "无效的模块 ID",
                );
            };
            let body = match read_optional_json_body(req, MAX_SMALL_JSON_BYTES).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            handlers_profiles::handle_delete_module(state, &id, query, &body).await
        }
        // All unknown /api/v1/* endpoints (including the 5 desktop-only commands) -> JSON 404.
        _ => json_error_response(StatusCode::NOT_FOUND, "not_found", "API endpoint not found"),
    }
}

async fn read_json_body(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Bytes, Response<BoxBody>> {
    require_json_content_type(req.headers())?;
    read_body_limited(req, max_bytes).await
}

async fn read_optional_json_body(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Bytes, Response<BoxBody>> {
    let has_ct = req.headers().contains_key(http::header::CONTENT_TYPE);
    let ct_check = if has_ct {
        Some(require_json_content_type(req.headers()))
    } else {
        None
    };
    let bytes = read_body_limited(req, max_bytes).await?;
    if !bytes.is_empty() {
        match ct_check {
            Some(Ok(())) => {}
            Some(Err(resp)) => return Err(resp),
            None => {
                return Err(json_error_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "invalid_content_type",
                    "Content-Type must be application/json",
                ));
            }
        }
    }
    Ok(bytes)
}

async fn read_body_limited(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Bytes, Response<BoxBody>> {
    let limited = Limited::new(req.into_body(), max_bytes);
    match limited.collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(_) => Err(json_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "请求体超出大小限制或读取失败",
        )),
    }
}

fn decode_path_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.is_empty() || decoded.contains(['/', '\\', '\0']) {
        return None;
    }
    Some(decoded)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

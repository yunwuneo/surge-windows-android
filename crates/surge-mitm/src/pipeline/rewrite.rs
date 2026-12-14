use super::{
    body::ProxyBody, elapsed_ms, normalize_response_framing, response, rewrite_url,
    CompiledMitmPlan, CompiledRule, Exchange, Outcome, StepKind, MAX_BODY_SIZE,
};
use crate::{events::HttpPipelineStep, socks5::Socks5Server};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Uri};
use regex::Regex;
use std::time::Instant;
use surge_conf::{
    expand_surge_captures, DiagnosticSeverity, HeaderRewriteAction, HeaderRewriteEntry,
    HeaderRewriteScope, MapLocalDataType, MapLocalEntry, ParseDiagnostic, UrlRewriteMode,
};
use url::Url;

const TINY_GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b";

pub(super) fn compile_rules<T: Clone>(
    entries: &[T],
    section: &str,
    fields: impl Fn(&T) -> (&str, usize),
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> Vec<CompiledRule<T>> {
    entries
        .iter()
        .filter_map(|entry| {
            let (pattern, line_number) = fields(entry);
            match Regex::new(pattern) {
                Ok(pattern) => Some(CompiledRule {
                    pattern,
                    entry: entry.clone(),
                }),
                Err(_) => {
                    diagnostics.push(ParseDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        line_number,
                        section: section.to_string(),
                        message: "无效的 URL 正则表达式".to_string(),
                    });
                    None
                }
            }
        })
        .collect()
}

pub(super) struct HeaderRule {
    rule: CompiledRule<HeaderRewriteEntry>,
    value_regex: Option<Regex>,
}

pub(super) fn compile_header_rules(
    entries: &[HeaderRewriteEntry],
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> Vec<HeaderRule> {
    compile_rules(
        entries,
        "Header Rewrite",
        |rule| (&rule.pattern, rule.line_number),
        diagnostics,
    )
    .into_iter()
    .filter_map(|rule| {
        let value_regex = if rule.entry.action == HeaderRewriteAction::HeaderReplaceRegex {
            match rule
                .entry
                .value_regex
                .as_deref()
                .and_then(|pattern| Regex::new(pattern).ok())
            {
                Some(regex) => Some(regex),
                None => {
                    diagnostics.push(ParseDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        line_number: rule.entry.line_number,
                        section: "Header Rewrite".to_string(),
                        message: "无效或缺失的标头值正则表达式".to_string(),
                    });
                    return None;
                }
            }
        } else {
            None
        };
        Some(HeaderRule { rule, value_regex })
    })
    .collect()
}

pub(super) fn apply_header_rewrites(
    plan: &CompiledMitmPlan,
    url: &Url,
    headers: &mut HeaderMap,
    response_phase: bool,
    exchange: &mut Exchange,
) {
    let (phase, scope) = if response_phase {
        ("response", HeaderRewriteScope::HttpResponse)
    } else {
        ("request", HeaderRewriteScope::HttpRequest)
    };
    for header_rule in plan
        .headers
        .iter()
        .filter(|rule| rule.rule.entry.scope == scope && rule.rule.pattern.is_match(url.as_str()))
    {
        let rule = &header_rule.rule.entry;
        let started = Instant::now();
        let (outcome, summary) = match HeaderName::try_from(rule.header_name.as_str()) {
            Ok(name) => match edit_header(headers, &name, rule, header_rule.value_regex.as_ref()) {
                Ok(true) => {
                    let changes = if response_phase {
                        &mut exchange.response_changes
                    } else {
                        &mut exchange.request_changes
                    };
                    changes.insert(name, StepKind::HeaderRewrite);
                    (Outcome::Applied, "Header updated")
                }
                Ok(false) => (Outcome::MatchedNoop, "Header unchanged"),
                Err(()) => (Outcome::Error, "Invalid header rewrite value"),
            },
            Err(_) => (Outcome::Error, "Invalid header name"),
        };
        let name = match rule.action {
            HeaderRewriteAction::HeaderAdd => "header-add",
            HeaderRewriteAction::HeaderDel => "header-del",
            HeaderRewriteAction::HeaderReplace => "header-replace",
            HeaderRewriteAction::HeaderReplaceRegex => "header-replace-regex",
        };
        exchange.step(HttpPipelineStep {
            kind: StepKind::HeaderRewrite,
            phase: phase.to_string(),
            name: name.to_string(),
            line_number: rule.line_number,
            source: rule.source.clone(),
            outcome,
            duration_ms: elapsed_ms(started),
            summary: summary.to_string(),
            script_log_id: None,
        });
    }
}

fn edit_header(
    headers: &mut HeaderMap,
    name: &HeaderName,
    rule: &HeaderRewriteEntry,
    regex: Option<&Regex>,
) -> Result<bool, ()> {
    if rule.action == HeaderRewriteAction::HeaderDel {
        return Ok(headers.remove(name).is_some());
    }
    let replacement = rule.value.as_deref().ok_or(())?;
    match rule.action {
        HeaderRewriteAction::HeaderAdd => {
            headers.append(name, HeaderValue::from_str(replacement).map_err(|_| ())?);
            Ok(true)
        }
        HeaderRewriteAction::HeaderReplace => {
            if !headers.contains_key(name) {
                return Ok(false);
            }
            let value = HeaderValue::from_str(replacement).map_err(|_| ())?;
            if headers.get_all(name).iter().eq([&value]) {
                return Ok(false);
            }
            headers.insert(name, value);
            Ok(true)
        }
        HeaderRewriteAction::HeaderReplaceRegex => {
            let regex = regex.ok_or(())?;
            let mut values = Vec::new();
            let mut changed = false;
            for value in headers.get_all(name).iter() {
                let mut updated = value.clone();
                if let Ok(text) = std::str::from_utf8(value.as_bytes()) {
                    let expanded = regex.replace_all(text, |captures: &regex::Captures<'_>| {
                        expand_surge_captures(replacement, captures)
                    });
                    if expanded != text {
                        updated = HeaderValue::from_str(&expanded).map_err(|_| ())?;
                        updated.set_sensitive(value.is_sensitive());
                        changed = true;
                    }
                }
                values.push(updated);
            }
            if changed {
                headers.remove(name);
                for value in values {
                    headers.append(name, value);
                }
            }
            Ok(changed)
        }
        HeaderRewriteAction::HeaderDel => unreachable!(),
    }
}

pub(super) fn apply_map_local(
    plan: &CompiledMitmPlan,
    url: &Url,
    exchange: &mut Exchange,
) -> Option<Response<ProxyBody>> {
    for rule in plan
        .maps
        .iter()
        .filter(|rule| rule.pattern.is_match(url.as_str()))
    {
        let entry = &rule.entry;
        let started = Instant::now();
        let (mapped, outcome, summary) = if entry.data_type == MapLocalDataType::File {
            (None, Outcome::MatchedNoop, "Local file map skipped")
        } else if let Ok(mapped) = map_response(entry) {
            for name in mapped.headers().keys() {
                exchange
                    .response_changes
                    .insert(name.clone(), StepKind::MapLocal);
            }
            (Some(mapped), Outcome::Applied, "Returned inline response")
        } else {
            (None, Outcome::Error, "Invalid or oversized inline response")
        };
        exchange.step(HttpPipelineStep {
            kind: StepKind::MapLocal,
            phase: "request".to_string(),
            name: "Map Local".to_string(),
            line_number: entry.line_number,
            source: entry.source.clone(),
            outcome,
            duration_ms: elapsed_ms(started),
            summary: summary.to_string(),
            script_log_id: None,
        });
        if mapped.is_some() {
            return mapped;
        }
    }
    None
}

fn map_response(entry: &MapLocalEntry) -> Result<Response<ProxyBody>, ()> {
    if !(200..=599).contains(&entry.status_code) {
        return Err(());
    }
    let status = StatusCode::from_u16(entry.status_code).map_err(|_| ())?;
    let (body, content_type) = match entry.data_type {
        MapLocalDataType::Text if entry.data.len() <= MAX_BODY_SIZE => (
            Bytes::copy_from_slice(entry.data.as_bytes()),
            Some("text/plain; charset=utf-8"),
        ),
        MapLocalDataType::Base64 if entry.data.len() <= MAX_BODY_SIZE.div_ceil(3) * 4 => {
            let decoded = STANDARD.decode(&entry.data).map_err(|_| ())?;
            if decoded.len() > MAX_BODY_SIZE {
                return Err(());
            }
            (Bytes::from(decoded), None)
        }
        MapLocalDataType::TinyGif => (Bytes::from_static(TINY_GIF), Some("image/gif")),
        _ => return Err(()),
    };
    let mut mapped = response(status, body);
    for (name, value) in &entry.headers {
        let name = HeaderName::try_from(name).map_err(|_| ())?;
        let value = HeaderValue::from_str(value).map_err(|_| ())?;
        mapped.headers_mut().append(name, value);
    }
    if let Some(content_type) = content_type {
        mapped
            .headers_mut()
            .entry(header::CONTENT_TYPE)
            .or_insert(HeaderValue::from_static(content_type));
    }
    normalize_response_framing(&mut mapped, false, None);
    Ok(mapped)
}

pub(super) enum UrlAction {
    Respond(Response<ProxyBody>),
    Rewrite(Url, Uri, HeaderValue),
}

pub(super) fn apply_url_rewrite(
    plan: &CompiledMitmPlan,
    url: &Url,
    server: &Socks5Server,
    exchange: &mut Exchange,
) -> Option<UrlAction> {
    for rule in &plan.urls {
        let Some(captures) = rule.pattern.captures(url.as_str()) else {
            continue;
        };
        let started = Instant::now();
        let mode = UrlRewriteMode::from_keyword(&rule.entry.mode);
        let expanded = || expand_surge_captures(&rule.entry.replacement, &captures);
        let mut blocked_ssrf = false;
        let action = match mode {
            Some(UrlRewriteMode::Header) => match rewrite_url(url, &expanded()) {
                Some((updated, uri, authority)) => {
                    let port = updated.port_or_known_default().unwrap_or(80);
                    let host = updated.host_str().unwrap_or("");
                    if updated.origin() != url.origin()
                        && (server.is_blocked_port(port) || server.is_blocked_host_literal(host))
                    {
                        blocked_ssrf = true;
                        exchange.event.policy_rejected = true;
                        Some(UrlAction::Respond(response(
                            StatusCode::FORBIDDEN,
                            Bytes::new(),
                        )))
                    } else {
                        Some(UrlAction::Rewrite(updated, uri, authority))
                    }
                }
                None => None,
            },
            Some(UrlRewriteMode::Redirect302 | UrlRewriteMode::Redirect307) => {
                let status = if mode == Some(UrlRewriteMode::Redirect302) {
                    StatusCode::FOUND
                } else {
                    StatusCode::TEMPORARY_REDIRECT
                };
                HeaderValue::from_str(&expanded()).ok().map(|location| {
                    let mut redirected = response(status, Bytes::new());
                    redirected.headers_mut().insert(header::LOCATION, location);
                    exchange
                        .response_changes
                        .insert(header::LOCATION, StepKind::UrlRewrite);
                    UrlAction::Respond(redirected)
                })
            }
            Some(mode) => Some(UrlAction::Respond(reject_response(mode, exchange))),
            None => None,
        };
        let (outcome, summary) = if blocked_ssrf {
            (Outcome::Error, "URL rewrite blocked by SSRF policy")
        } else if action.is_some() {
            (Outcome::Applied, "URL rewrite applied")
        } else {
            (Outcome::Error, "Invalid URL rewrite")
        };
        exchange.step(HttpPipelineStep {
            kind: StepKind::UrlRewrite,
            phase: "request".to_string(),
            name: mode
                .map_or("URL Rewrite", UrlRewriteMode::as_str)
                .to_string(),
            line_number: rule.entry.line_number,
            source: rule.entry.source.clone(),
            outcome,
            duration_ms: elapsed_ms(started),
            summary: summary.to_string(),
            script_log_id: None,
        });
        if action.is_some() {
            return action;
        }
    }
    None
}

fn reject_response(mode: UrlRewriteMode, exchange: &mut Exchange) -> Response<ProxyBody> {
    use UrlRewriteMode::*;
    let (status, body, content_type): (_, &[u8], _) = match mode {
        Reject => (StatusCode::FORBIDDEN, b"", None),
        Reject200 => (StatusCode::OK, b"", None),
        RejectImg | RejectTinygif => (StatusCode::OK, TINY_GIF, Some("image/gif")),
        RejectDict => (StatusCode::OK, b"{}", Some("application/json")),
        RejectArray => (StatusCode::OK, b"[]", Some("application/json")),
        Header | Redirect302 | Redirect307 => unreachable!(),
    };
    let mut rejected = response(status, Bytes::from_static(body));
    if let Some(content_type) = content_type {
        rejected
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        exchange
            .response_changes
            .insert(header::CONTENT_TYPE, StepKind::UrlRewrite);
    }
    rejected
}

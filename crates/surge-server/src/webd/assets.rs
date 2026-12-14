#![cfg(target_os = "linux")]

use super::security::{apply_default_security_headers, json_error_response, BoxBody};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{header, HeaderMap, Method, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct EmbeddedAsset {
    pub path: &'static str,
    pub mime: &'static str,
    pub etag: &'static str,
    pub gzip_bytes: &'static [u8],
    pub raw_len: usize,
}

include!(concat!(env!("OUT_DIR"), "/embedded_webui_assets.rs"));

#[derive(Debug, Clone)]
pub enum AssetSource {
    Embedded,
    Directory(PathBuf),
    None,
}

impl AssetSource {
    pub fn from_dir_or_embedded(webui_dir: Option<PathBuf>) -> Result<Self> {
        if let Some(dir) = webui_dir {
            ensure!(dir.is_absolute(), "webui-dir must be an absolute path");
            let canonical = fs::canonicalize(&dir)
                .with_context(|| format!("Could not resolve webui-dir {}", dir.display()))?;
            ensure!(
                canonical.is_dir(),
                "webui-dir must be an existing directory"
            );
            return Ok(Self::Directory(canonical));
        }
        if !EMBEDDED_ASSETS.is_empty() {
            Ok(Self::Embedded)
        } else {
            Ok(Self::None)
        }
    }

    pub fn serve(
        &self,
        method: &Method,
        raw_path: &str,
        req_headers: &HeaderMap,
    ) -> Response<BoxBody> {
        if raw_path == "/api" || raw_path.starts_with("/api/") {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "API endpoint not found",
            );
        }

        if method != Method::GET && method != Method::HEAD {
            return json_error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Method not allowed for static asset",
            );
        }

        let clean_path = normalize_web_path(raw_path);
        let head_only = method == Method::HEAD;

        match self {
            Self::Embedded => serve_embedded(&clean_path, req_headers, head_only),
            Self::Directory(root) => serve_directory(root, &clean_path, req_headers, head_only),
            Self::None => {
                if clean_path == "/" || !looks_like_static_file(&clean_path) {
                    let body = Bytes::from_static(
                        b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Surge Server</title></head><body><h1>Surge Linux Server</h1><p>WebUI assets are not embedded in this build. Pass --webui-dir or compile with --features embed-webui.</p></body></html>",
                    );
                    let body_len = body.len();
                    let mut resp = build_static_response(
                        StatusCode::OK,
                        "text/html; charset=utf-8",
                        "no-cache",
                        None,
                        false,
                        if head_only { Bytes::new() } else { body },
                        Some(body_len),
                    );
                    apply_default_security_headers(resp.headers_mut());
                    resp
                } else {
                    json_error_response(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "Static asset not found",
                    )
                }
            }
        }
    }
}

fn serve_embedded(path: &str, req_headers: &HeaderMap, head_only: bool) -> Response<BoxBody> {
    let lookup = if path == "/" { "/index.html" } else { path };
    let (asset, is_spa_fallback) = match find_embedded(lookup) {
        Some(asset) => (asset, lookup == "/index.html"),
        None => {
            // Do not serve SPA fallback for missing asset files under /assets/ or explicit extensions.
            if lookup.starts_with("/assets/") || looks_like_static_file(lookup) {
                return json_error_response(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "Static asset not found",
                );
            }
            match find_embedded("/index.html") {
                Some(index) => (index, true),
                None => {
                    return json_error_response(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "WebUI index.html not found",
                    );
                }
            }
        }
    };

    let cache_control = if !is_spa_fallback && asset.path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else if asset.path == "/index.html" || is_spa_fallback {
        "no-cache"
    } else {
        "public, max-age=3600"
    };

    if matches_if_none_match(req_headers, asset.etag) {
        let mut resp = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, asset.etag)
            .header(header::CACHE_CONTROL, cache_control)
            .header(header::VARY, "Accept-Encoding")
            .body(Empty::<Bytes>::new().boxed())
            .expect("valid 304 response");
        apply_default_security_headers(resp.headers_mut());
        return resp;
    }

    let accepts_gzip = client_accepts_gzip(req_headers);
    if accepts_gzip {
        let content_len = asset.gzip_bytes.len();
        let body = if head_only {
            Bytes::new()
        } else {
            Bytes::from_static(asset.gzip_bytes)
        };
        let mut resp = build_static_response(
            StatusCode::OK,
            asset.mime,
            cache_control,
            Some(asset.etag),
            true,
            body,
            Some(content_len),
        );
        apply_default_security_headers(resp.headers_mut());
        resp
    } else {
        let body = if head_only {
            Bytes::new()
        } else {
            match gunzip(asset.gzip_bytes, asset.raw_len) {
                Ok(raw) => Bytes::from(raw),
                Err(_) => {
                    return json_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "asset_decode_error",
                        "Failed to decompress embedded static asset",
                    );
                }
            }
        };
        let mut resp = build_static_response(
            StatusCode::OK,
            asset.mime,
            cache_control,
            Some(asset.etag),
            false,
            body,
            Some(asset.raw_len),
        );
        apply_default_security_headers(resp.headers_mut());
        resp
    }
}

fn serve_directory(
    root: &Path,
    path: &str,
    req_headers: &HeaderMap,
    head_only: bool,
) -> Response<BoxBody> {
    let rel = if path == "/" {
        "index.html"
    } else {
        path.trim_start_matches('/')
    };

    let resolved = resolve_safe_file(root, rel);
    let (file_path, web_path, is_spa_fallback) = match resolved {
        Some(p) => (p, format!("/{rel}"), rel == "index.html"),
        None => {
            if path.starts_with("/assets/") || looks_like_static_file(path) {
                return json_error_response(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "Static asset not found",
                );
            }
            match resolve_safe_file(root, "index.html") {
                Some(index) => (index, "/index.html".to_owned(), true),
                None => {
                    return json_error_response(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "Static asset not found",
                    );
                }
            }
        }
    };

    let raw = match fs::read(&file_path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return json_error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "Static asset could not be read",
            );
        }
    };

    let digest = Sha256::digest(&raw);
    let etag = format!(
        "\"{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}-{}\"",
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6],
        digest[7],
        raw.len()
    );
    let cache_control = if !is_spa_fallback && web_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else if is_spa_fallback || web_path == "/index.html" {
        "no-cache"
    } else {
        "public, max-age=3600"
    };

    if matches_if_none_match(req_headers, &etag) {
        let mut resp = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .header(header::CACHE_CONTROL, cache_control)
            .header(header::VARY, "Accept-Encoding")
            .body(Empty::<Bytes>::new().boxed())
            .expect("valid 304 response");
        apply_default_security_headers(resp.headers_mut());
        return resp;
    }

    let mime = guess_mime(&web_path);
    let raw_len = raw.len();
    let body = if head_only {
        Bytes::new()
    } else {
        Bytes::from(raw)
    };
    let mut resp = build_static_response(
        StatusCode::OK,
        mime,
        cache_control,
        Some(&etag),
        false,
        body,
        Some(raw_len),
    );
    apply_default_security_headers(resp.headers_mut());
    resp
}

fn resolve_safe_file(canonical_root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let candidate = canonical_root.join(rel_path);
    let canonical = fs::canonicalize(&candidate).ok()?;
    if !canonical.starts_with(canonical_root) || !canonical.is_file() {
        return None;
    }
    Some(canonical)
}

fn find_embedded(path: &str) -> Option<&'static EmbeddedAsset> {
    EMBEDDED_ASSETS
        .binary_search_by_key(&path, |asset| asset.path)
        .ok()
        .map(|idx| &EMBEDDED_ASSETS[idx])
}

fn normalize_web_path(raw: &str) -> String {
    let path = raw.split('?').next().unwrap_or("/");
    if path.is_empty() || !path.starts_with('/') {
        return "/".to_owned();
    }
    path.to_owned()
}

fn looks_like_static_file(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    last.contains('.')
}

fn client_accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| {
            val.split(',').any(|item| {
                let mut parts = item.trim().split(';');
                let encoding = parts.next().unwrap_or("").trim();
                if !encoding.eq_ignore_ascii_case("gzip") {
                    return false;
                }
                for param in parts {
                    if let Some(q) = param.trim().strip_prefix("q=") {
                        if q.trim().parse::<f32>().ok().is_some_and(|n| n <= 0.0) {
                            return false;
                        }
                    }
                }
                true
            })
        })
}

fn matches_if_none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| {
            val.split(',').map(str::trim).any(|candidate| {
                candidate == "*" || candidate == etag || candidate.strip_prefix("W/") == Some(etag)
            })
        })
}

fn gunzip(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(compressed);
    let mut out = Vec::with_capacity(expected_len);
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

fn build_static_response(
    status: StatusCode,
    mime: &str,
    cache_control: &str,
    etag: Option<&str>,
    gzip: bool,
    body: Bytes,
    content_length: Option<usize>,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::VARY, "Accept-Encoding");
    if let Some(etag) = etag {
        builder = builder.header(header::ETAG, etag);
    }
    if gzip {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }
    if let Some(len) = content_length {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    builder
        .body(Full::new(body).boxed())
        .expect("valid static response")
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else if lower.ends_with(".wasm") {
        "application/wasm"
    } else if lower.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_asset_source_blocks_traversal_and_serves_spa_fallback() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();
        fs::create_dir_all(root.path().join("assets")).unwrap();
        fs::write(root.path().join("index.html"), "<html>ok</html>").unwrap();
        fs::write(root.path().join("assets/app.js"), "console.log(1)").unwrap();

        let source = AssetSource::from_dir_or_embedded(Some(root.path().to_path_buf())).unwrap();
        let headers = HeaderMap::new();

        // Unknown /api/* returns JSON 404, never HTML
        let api = source.serve(&Method::GET, "/api/v1/unknown", &headers);
        assert_eq!(api.status(), StatusCode::NOT_FOUND);
        assert!(api
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("application/json"));

        // Path traversal rejected
        let trav = source.serve(&Method::GET, "/../secret.txt", &headers);
        assert_eq!(trav.status(), StatusCode::NOT_FOUND);

        // /assets/* gets immutable cache-control
        let asset = source.serve(&Method::GET, "/assets/app.js", &headers);
        assert_eq!(asset.status(), StatusCode::OK);
        assert_eq!(
            asset.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );

        // SPA route falls back to index.html with no-cache
        let spa = source.serve(&Method::GET, "/settings/gateway", &headers);
        assert_eq!(spa.status(), StatusCode::OK);
        assert_eq!(
            spa.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
    }

    #[cfg(feature = "embed-webui")]
    #[test]
    fn embedded_assets_serve_gzip_and_plain_and_immutable_cache() {
        let source = AssetSource::from_dir_or_embedded(None).unwrap();
        assert!(matches!(source, AssetSource::Embedded));
        assert!(!EMBEDDED_ASSETS.is_empty());

        let mut gzip_hdrs = HeaderMap::new();
        gzip_hdrs.insert(header::ACCEPT_ENCODING, "br, gzip".parse().unwrap());
        let gz_resp = source.serve(&Method::GET, "/", &gzip_hdrs);
        assert_eq!(gz_resp.status(), StatusCode::OK);
        assert_eq!(
            gz_resp.headers().get(header::CONTENT_ENCODING).unwrap(),
            "gzip"
        );
        assert_eq!(
            gz_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );

        let plain_resp = source.serve(&Method::GET, "/settings", &HeaderMap::new());
        assert_eq!(plain_resp.status(), StatusCode::OK);
        assert!(plain_resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            plain_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
    }
}

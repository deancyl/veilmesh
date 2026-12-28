//! Lightweight pure-Tokio HTTP/1.1 API & static Panel Web server.
//!
//! Endpoints:
//! - `GET /api/health` -> 200 OK JSON `{ app: "veilmesh", status: "ok", version, epoch, exit_mode }`
//! - `GET /api/status` -> 200 OK JSON node identity, dual-stack IPs, peers, exit_mode, epoch, so_mark
//! - `GET /api/policy` -> 200 OK JSON `SignedPolicyDocument` or 404
//! - `POST /api/policy` -> verifies Ed25519 + monotonic epoch anti-rollback; 400/409 on failure
//! - `GET /*` -> serves static files from `--panel-dir` with canonical path traversal jail

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::state::{ApplyPolicyError, DaemonState};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MiB

pub async fn serve_http(
    listener: TcpListener,
    state: DaemonState,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, st).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, state: DaemonState) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return write_json(
                &mut stream,
                "431 Request Header Fields Too Large",
                &json!({ "error": "headers too large" }),
            )
            .await;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            return write_json(
                &mut stream,
                "400 Bad Request",
                &json!({ "error": "invalid UTF-8 headers" }),
            )
            .await;
        }
    };

    let mut lines = header_str.split("\r\n");
    let request_line = match lines.next() {
        Some(line) => line,
        None => {
            return write_json(
                &mut stream,
                "400 Bad Request",
                &json!({ "error": "empty request line" }),
            )
            .await;
        }
    };

    let mut parts = request_line.split_whitespace();
    let (method, raw_target) = match (parts.next(), parts.next()) {
        (Some(m), Some(t)) => (m, t),
        _ => {
            return write_json(
                &mut stream,
                "400 Bad Request",
                &json!({ "error": "malformed request line" }),
            )
            .await;
        }
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    if content_length > MAX_BODY_BYTES {
        return write_json(
            &mut stream,
            "413 Payload Too Large",
            &json!({ "error": "request body exceeds limit" }),
        )
        .await;
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    if body.len() > content_length {
        body.truncate(content_length);
    }

    let path = raw_target.split('?').next().unwrap_or(raw_target);

    if method == "OPTIONS" {
        return write_raw(&mut stream, "204 No Content", "text/plain; charset=utf-8", b"").await;
    }

    match (method, path) {
        ("GET", "/api/health") => {
            let resp = state.health().await;
            write_json(&mut stream, "200 OK", &resp).await
        }
        ("GET", "/api/status") => {
            let resp = state.status().await;
            write_json(&mut stream, "200 OK", &resp).await
        }
        ("GET", "/api/policy") => match state.current_policy().await {
            Some(policy) => write_json(&mut stream, "200 OK", &policy).await,
            None => {
                write_json(
                    &mut stream,
                    "404 Not Found",
                    &json!({ "error": "no signed policy loaded" }),
                )
                .await
            }
        },
        ("POST", "/api/policy") => match state.apply_policy_json(&body).await {
            Ok(applied) => write_json(&mut stream, "200 OK", &applied).await,
            Err(ApplyPolicyError::InvalidJson(msg)) => {
                write_json(&mut stream, "400 Bad Request", &json!({ "error": msg })).await
            }
            Err(ApplyPolicyError::StaleEpoch { got, min_exclusive }) => {
                write_json(
                    &mut stream,
                    "409 Conflict",
                    &json!({
                        "error": format!("stale policy epoch {got} (must be > {min_exclusive})"),
                        "code": "stale_epoch",
                        "got": got,
                        "min_exclusive": min_exclusive,
                    }),
                )
                .await
            }
            Err(ApplyPolicyError::VerificationFailed(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_policy" }),
                )
                .await
            }
        },
        ("GET", _) | ("HEAD", _) => {
            let Some(panel_dir) = state.panel_dir().await else {
                return write_json(
                    &mut stream,
                    "404 Not Found",
                    &json!({ "error": "panel static dir not configured" }),
                )
                .await;
            };
            serve_static(&mut stream, &panel_dir, path, method == "HEAD").await
        }
        _ => {
            write_json(
                &mut stream,
                "405 Method Not Allowed",
                &json!({ "error": "method not allowed" }),
            )
            .await
        }
    }
}

async fn serve_static(
    stream: &mut TcpStream,
    panel_dir: &Path,
    raw_path: &str,
    head_only: bool,
) -> std::io::Result<()> {
    let resolved = match resolve_static_path(panel_dir, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => {
            return write_json(stream, status, &json!({ "error": msg })).await;
        }
    };

    let bytes = match tokio::fs::read(&resolved).await {
        Ok(b) => b,
        Err(_) => {
            return write_json(
                stream,
                "404 Not Found",
                &json!({ "error": "file not found" }),
            )
            .await;
        }
    };

    let content_type = mime_for_path(&resolved);
    if head_only {
        write_head(stream, "200 OK", content_type, bytes.len()).await
    } else {
        write_raw(stream, "200 OK", content_type, &bytes).await
    }
}

/// Resolve a request path strictly inside `panel_dir` (canonical jail).
/// Rejects `..`, `%2e%2e`, backslashes, NUL bytes, and symlink escapes.
fn resolve_static_path(panel_dir: &Path, raw_path: &str) -> Result<PathBuf, (&'static str, &'static str)> {
    let lower = raw_path.to_ascii_lowercase();
    if raw_path.contains('\0')
        || raw_path.contains('\\')
        || lower.contains("%2e")
        || lower.contains("%5c")
        || raw_path.contains("..")
    {
        return Err(("403 Forbidden", "path traversal denied"));
    }

    let rel = raw_path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };

    let rel_path = Path::new(rel);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(("403 Forbidden", "invalid path component")),
        }
    }

    let base = panel_dir
        .canonicalize()
        .map_err(|_| ("404 Not Found", "panel dir unavailable"))?;
    let candidate = base.join(rel_path);
    let canon = candidate
        .canonicalize()
        .map_err(|_| ("404 Not Found", "file not found"))?;

    if !canon.starts_with(&base) || !canon.is_file() {
        return Err(("403 Forbidden", "path escapes panel directory"));
    }
    Ok(canon)
}

fn mime_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("mjs") | Some("js") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_json<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: &str,
    payload: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_raw(stream, status, "application/json; charset=utf-8", &body).await
}

async fn write_head(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_len: usize,
) -> std::io::Result<()> {
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {content_len}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.flush().await
}

async fn write_raw(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_head(stream, status, content_type, body.len()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
        stream.flush().await?;
    }
    Ok(())
}

//! Lightweight pure-Tokio HTTP/1.1 API & static Panel Web server.
//!
//! Endpoints:
//! - `GET /api/health` -> 200 OK JSON `{ app: "veilmesh", status: "ok", version, epoch, exit_mode }`
//! - `GET /api/status` -> 200 OK JSON node identity, dual-stack IPs, peers, exit_mode, epoch, so_mark, live metrics
//! - `GET /api/policy` -> 200 OK JSON `SignedPolicyDocument` or 404
//! - `POST /api/policy` -> strict same-origin + optional `X-VeilMesh-Token` check; verifies Ed25519 + monotonic epoch
//! - `GET /*` -> serves static files from `--panel-dir` with canonical path traversal jail

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::openwrt_fw4::run_openwrt_doctor;
use crate::state::{ApplyPolicyError, ClientExitError, ClientJoinError, DaemonState};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MiB

/// Validate `Origin` header for same-origin local loopback access.
/// - Absent `Origin` is allowed (CLI / curl / native desktop clients).
/// - `http://127.0.0.1`, `http://127.0.0.1:<port>`, `http://localhost`, `http://localhost:<port>` are allowed.
/// - Any foreign web origin is rejected with `false`.
pub fn is_allowed_origin(origin: Option<&str>) -> bool {
    let Some(raw) = origin else {
        return true;
    };
    let o = raw.trim().to_ascii_lowercase();
    let Some(rest) = o.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    if rest == "127.0.0.1" || rest == "localhost" {
        return true;
    }
    if let Some(port) = rest
        .strip_prefix("127.0.0.1:")
        .or_else(|| rest.strip_prefix("localhost:"))
    {
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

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
                None,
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
                None,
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
                None,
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
                None,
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

    let origin_header = headers.get("origin").map(String::as_str);
    let allowed_origin_echo = origin_header.filter(|o| is_allowed_origin(Some(*o)));

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    if content_length > MAX_BODY_BYTES {
        return write_json(
            &mut stream,
            "413 Payload Too Large",
            &json!({ "error": "request body exceeds limit" }),
            allowed_origin_echo,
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
        if !is_allowed_origin(origin_header) {
            return write_json(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "cross-origin request forbidden" }),
                None,
            )
            .await;
        }
        return write_raw(
            &mut stream,
            "204 No Content",
            "text/plain; charset=utf-8",
            b"",
            allowed_origin_echo,
        )
        .await;
    }

    // Strict same-origin check on all mutating methods.
    let is_mutating = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    if is_mutating {
        if !is_allowed_origin(origin_header) {
            return write_json(
                &mut stream,
                "403 Forbidden",
                &json!({ "error": "foreign origin rejected on mutating endpoint" }),
                None,
            )
            .await;
        }
        if let Some(expected_token) = state.api_token().await {
            let supplied = headers.get("x-veilmesh-token").map(String::as_str);
            if supplied != Some(expected_token.as_str()) {
                return write_json(
                    &mut stream,
                    "401 Unauthorized",
                    &json!({ "error": "missing or invalid X-VeilMesh-Token" }),
                    allowed_origin_echo,
                )
                .await;
            }
        }
    }

    match (method, path) {
        ("GET", "/api/health") => {
            let resp = state.health().await;
            write_json(&mut stream, "200 OK", &resp, allowed_origin_echo).await
        }
        ("GET", "/api/status") => {
            let resp = state.status().await;
            write_json(&mut stream, "200 OK", &resp, allowed_origin_echo).await
        }
        ("GET", "/api/doctor") => {
            let (tun_name, so_mark, dry_run_fw4) = state.doctor_params().await;
            let report = run_openwrt_doctor(&tun_name, so_mark, dry_run_fw4);
            write_json(&mut stream, "200 OK", &report, allowed_origin_echo).await
        }
        ("GET", "/api/routes") => {
            let resp = state.routes().await;
            write_json(&mut stream, "200 OK", &resp, allowed_origin_echo).await
        }
        ("POST", "/api/client/join") => match state.join_client_json(&body).await {
            Ok(joined) => write_json(&mut stream, "200 OK", &joined, allowed_origin_echo).await,
            Err(ClientJoinError::InvalidJson(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_json" }),
                    allowed_origin_echo,
                )
                .await
            }
            Err(ClientJoinError::ExpiredInvite(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invite_expired" }),
                    allowed_origin_echo,
                )
                .await
            }
            Err(ClientJoinError::InvalidInvite(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_invite" }),
                    allowed_origin_echo,
                )
                .await
            }
            Err(ClientJoinError::PersistenceFailed(msg)) => {
                write_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &json!({ "error": msg, "code": "persistence_failed" }),
                    allowed_origin_echo,
                )
                .await
            }
        },
        ("POST", "/api/client/exit") => match state.set_client_exit_json(&body).await {
            Ok(updated) => write_json(&mut stream, "200 OK", &updated, allowed_origin_echo).await,
            Err(ClientExitError::InvalidJson(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_json" }),
                    allowed_origin_echo,
                )
                .await
            }
            Err(ClientExitError::InvalidNodeId(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_node_id" }),
                    allowed_origin_echo,
                )
                .await
            }
        },
        ("GET", "/api/policy") => match state.current_policy().await {
            Some(policy) => write_json(&mut stream, "200 OK", &policy, allowed_origin_echo).await,
            None => {
                write_json(
                    &mut stream,
                    "404 Not Found",
                    &json!({ "error": "no signed policy loaded" }),
                    allowed_origin_echo,
                )
                .await
            }
        },
        ("POST", "/api/policy") => match state.apply_policy_json(&body).await {
            Ok(applied) => write_json(&mut stream, "200 OK", &applied, allowed_origin_echo).await,
            Err(ApplyPolicyError::InvalidJson(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg }),
                    allowed_origin_echo,
                )
                .await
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
                    allowed_origin_echo,
                )
                .await
            }
            Err(ApplyPolicyError::VerificationFailed(msg)) => {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": msg, "code": "invalid_policy" }),
                    allowed_origin_echo,
                )
                .await
            }
            Err(ApplyPolicyError::PersistenceFailed(msg)) => {
                write_json(
                    &mut stream,
                    "500 Internal Server Error",
                    &json!({ "error": msg, "code": "persistence_failed" }),
                    allowed_origin_echo,
                )
                .await
            }
        },
        ("GET", _) | ("HEAD", _) => {
            if path == "/client" || path.starts_with("/client/") {
                let Some(client_dir) = state.client_dir().await else {
                    return write_json(
                        &mut stream,
                        "404 Not Found",
                        &json!({ "error": "client static dir not configured" }),
                        allowed_origin_echo,
                    )
                    .await;
                };
                let rel_path = if path == "/client" || path == "/client/" {
                    "/"
                } else {
                    &path["/client".len()..]
                };
                return serve_static(
                    &mut stream,
                    &client_dir,
                    rel_path,
                    method == "HEAD",
                    allowed_origin_echo,
                )
                .await;
            }
            let Some(panel_dir) = state.panel_dir().await else {
                return write_json(
                    &mut stream,
                    "404 Not Found",
                    &json!({ "error": "panel static dir not configured" }),
                    allowed_origin_echo,
                )
                .await;
            };
            serve_static(
                &mut stream,
                &panel_dir,
                path,
                method == "HEAD",
                allowed_origin_echo,
            )
            .await
        }
        _ => {
            write_json(
                &mut stream,
                "405 Method Not Allowed",
                &json!({ "error": "method not allowed" }),
                allowed_origin_echo,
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
    allowed_origin: Option<&str>,
) -> std::io::Result<()> {
    let resolved = match resolve_static_path(panel_dir, raw_path) {
        Ok(p) => p,
        Err((status, msg)) => {
            return write_json(stream, status, &json!({ "error": msg }), allowed_origin).await;
        }
    };

    let bytes = match tokio::fs::read(&resolved).await {
        Ok(b) => b,
        Err(_) => {
            return write_json(
                stream,
                "404 Not Found",
                &json!({ "error": "file not found" }),
                allowed_origin,
            )
            .await;
        }
    };

    let content_type = mime_for_path(&resolved);
    if head_only {
        write_head(stream, "200 OK", content_type, bytes.len(), allowed_origin).await
    } else {
        write_raw(stream, "200 OK", content_type, &bytes, allowed_origin).await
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
    allowed_origin: Option<&str>,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_raw(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        allowed_origin,
    )
    .await
}

async fn write_head(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    content_len: usize,
    allowed_origin: Option<&str>,
) -> std::io::Result<()> {
    let cors_line = match allowed_origin {
        Some(origin) => format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-VeilMesh-Token\r\n"
        ),
        None => String::new(),
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {content_len}\r\n{cors_line}X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(headers.as_bytes()).await?;
    stream.flush().await
}

async fn write_raw(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    allowed_origin: Option<&str>,
) -> std::io::Result<()> {
    write_head(stream, status, content_type, body.len(), allowed_origin).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
        stream.flush().await?;
    }
    Ok(())
}

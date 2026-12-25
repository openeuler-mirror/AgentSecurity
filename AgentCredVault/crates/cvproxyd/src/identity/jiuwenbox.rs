//! Agent sandbox (jiuwenbox / supervisor) identity lookup.

use std::net::IpAddr;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    extract_user_from_text, lookup_timeout, IdentitySource, SandboxIdentity, SandboxRuntime,
};

const SANDBOXES_API: &str = "/api/v1/sandboxes";

pub(super) async fn load_identities(
    socket_path: &Path,
    state_dir: &Path,
    policy_dir: &Path,
) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    match load_from_api(socket_path, policy_dir).await {
        Ok(items) => Ok(items),
        Err(api_err) => {
            eprintln!(
                "cvproxyd: identity refresh: jiuwenbox API unavailable ({api_err:#}); \
                 falling back to local state files"
            );
            load_from_files(state_dir, policy_dir)
        }
    }
}

async fn load_from_api(
    socket_path: &Path,
    policy_dir: &Path,
) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    let value = uds_get_json(socket_path, SANDBOXES_API).await?;
    let list = value
        .as_array()
        .ok_or_else(|| anyhow!("jiuwenbox /api/v1/sandboxes returned non-array"))?;
    let mut result = Vec::new();
    for item in list {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(ip) = item
            .get("ip_address")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            continue;
        };
        let Some(user_name) = read_policy_user(policy_dir, id) else {
            continue;
        };
        result.push((
            ip,
            SandboxIdentity {
                user_name,
                runtime: SandboxRuntime::Supervisor,
                environment_id: None,
                source: IdentitySource::JiuwenboxApi,
            },
        ));
    }
    Ok(result)
}

fn load_from_files(state_dir: &Path, policy_dir: &Path) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    let entries = match std::fs::read_dir(state_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", state_dir.display())),
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(ip) = value
            .get("ip_address")
            .and_then(Value::as_str)
            .or_else(|| value.get("ip").and_then(Value::as_str))
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(user_name) = read_policy_user(policy_dir, stem) else {
            continue;
        };
        result.push((
            ip,
            SandboxIdentity {
                user_name,
                runtime: SandboxRuntime::Supervisor,
                environment_id: None,
                source: IdentitySource::JiuwenboxFile,
            },
        ));
    }
    Ok(result)
}

fn read_policy_user(policy_dir: &Path, sandbox_id: &str) -> Option<String> {
    let path = policy_dir.join(format!("{sandbox_id}_sandbox_policy.yaml"));
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!(
                "cvproxyd: identity refresh: read policy {} failed: {e}",
                path.display()
            );
            return None;
        }
    };
    let user = extract_user_from_text(&text);
    if user.is_none() {
        eprintln!(
            "cvproxyd: identity refresh: policy {} has no usable /users/<name> path",
            path.display()
        );
    }
    user
}

async fn uds_get_json(socket_path: &Path, path: &str) -> Result<Value> {
    let future = async {
        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .with_context(|| format!("connect {}", socket_path.display()))?;
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        parse_http_json(&buf)
    };
    match tokio::time::timeout(lookup_timeout(), future).await {
        Ok(result) => result,
        Err(_) => bail!(
            "jiuwenbox UDS request timed out after {} ms",
            lookup_timeout().as_millis()
        ),
    }
}

fn parse_http_json(buf: &[u8]) -> Result<Value> {
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("jiuwenbox HTTP response has no header terminator"))?;
    let header = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        bail!("jiuwenbox HTTP status {status}");
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    let body = &buf[header_end + 4..];
    let decoded = if chunked {
        decode_chunked(body)?
    } else if let Some(length) = content_length {
        if body.len() < length {
            bail!("jiuwenbox HTTP body shorter than content-length");
        }
        body[..length].to_vec()
    } else {
        body.to_vec()
    };
    serde_json::from_slice(&decoded).context("parse jiuwenbox JSON response")
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunked response"))?;
        let size_text = std::str::from_utf8(&input[..line_end])
            .context("chunk size is not UTF-8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_text, 16).context("invalid chunk size")?;
        input = &input[line_end + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            bail!("truncated chunked body");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

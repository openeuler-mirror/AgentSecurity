//! Agent sandbox (jiuwenbox / supervisor) identity lookup.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use ring::digest;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    extract_user_from_text, lookup_timeout, IdentitySource, SandboxIdentity, SandboxRuntime,
};

const SANDBOXES_API: &str = "/api/v1/sandboxes";
const SANDBOXES_DIR: &str = "sandboxes";
const POLICIES_DIR: &str = "policies";
const POLICY_SUFFIX: &str = "_sandbox_policy.yaml";

pub(super) async fn load_identities(
    socket_path: &Path,
    workers_dir: &Path,
) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    match load_from_api(socket_path, workers_dir).await {
        Ok(items) => Ok(items),
        Err(api_err) => {
            eprintln!(
                "cvproxyd: identity refresh: jiuwenbox API unavailable ({api_err:#}); \
                 falling back to local worker state files"
            );
            load_from_files(workers_dir)
        }
    }
}

pub(super) async fn load_identity_for_ip(
    socket_path: &Path,
    workers_dir: &Path,
    peer_ip: IpAddr,
) -> Result<Option<SandboxIdentity>> {
    // The per-worker state files are the local source behind the router's
    // aggregated sandbox list. Scanning them avoids an O(workers) UDS fan-out
    // on request-path misses; the UDS API remains an abnormal-path fallback.
    match load_identity_from_files(workers_dir, peer_ip) {
        Ok(identity) => Ok(identity),
        Err(file_err) => {
            eprintln!(
                "cvproxyd: identity on-demand: local worker state lookup failed ({file_err:#}); \
                 falling back to jiuwenbox API"
            );
            load_identity_from_api(socket_path, workers_dir, peer_ip).await
        }
    }
}

async fn load_identity_from_api(
    socket_path: &Path,
    workers_dir: &Path,
    peer_ip: IpAddr,
) -> Result<Option<SandboxIdentity>> {
    let value = uds_get_json(socket_path, SANDBOXES_API).await?;
    let list = value
        .as_array()
        .ok_or_else(|| anyhow!("jiuwenbox /api/v1/sandboxes returned non-array"))?;
    let workers = list_worker_dirs(workers_dir)?;
    let mut identities = Vec::new();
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
        if ip != peer_ip {
            continue;
        }
        if let Some(user_name) = read_policy_user(workers_dir, &workers, id) {
            identities.push(SandboxIdentity {
                user_name,
                runtime: SandboxRuntime::Supervisor,
                environment_id: None,
                source: IdentitySource::JiuwenboxApi,
            });
        }
    }
    unique_identity(peer_ip, identities)
}

fn load_identity_from_files(
    workers_dir: &Path,
    peer_ip: IpAddr,
) -> Result<Option<SandboxIdentity>> {
    let workers = list_worker_dirs(workers_dir)?;
    let mut identities = Vec::new();
    for (_, worker_dir) in &workers {
        let state_dir = worker_dir.join(SANDBOXES_DIR);
        let entries = match std::fs::read_dir(&state_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", state_dir.display())),
        };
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
            let Some(ip) = state_ip(&value) else {
                continue;
            };
            if ip != peer_ip {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(user_name) = read_policy_user(workers_dir, &workers, stem) {
                identities.push(SandboxIdentity {
                    user_name,
                    runtime: SandboxRuntime::Supervisor,
                    environment_id: None,
                    source: IdentitySource::JiuwenboxFile,
                });
            }
        }
    }
    unique_identity(peer_ip, identities)
}

fn unique_identity(
    peer_ip: IpAddr,
    mut identities: Vec<SandboxIdentity>,
) -> Result<Option<SandboxIdentity>> {
    match identities.len() {
        0 => Ok(None),
        1 => Ok(identities.pop()),
        _ => {
            eprintln!("cvproxyd: identity on-demand: ambiguous jiuwenbox sandboxes for {peer_ip}");
            Ok(None)
        }
    }
}

fn state_ip(value: &Value) -> Option<IpAddr> {
    value
        .get("ip_address")
        .and_then(Value::as_str)
        .or_else(|| value.get("ip").and_then(Value::as_str))
        .and_then(|s| s.parse::<IpAddr>().ok())
}

async fn load_from_api(
    socket_path: &Path,
    workers_dir: &Path,
) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    let value = uds_get_json(socket_path, SANDBOXES_API).await?;
    let list = value
        .as_array()
        .ok_or_else(|| anyhow!("jiuwenbox /api/v1/sandboxes returned non-array"))?;
    let workers = list_worker_dirs(workers_dir)?;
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
        let Some(user_name) = read_policy_user(workers_dir, &workers, id) else {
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

fn load_from_files(workers_dir: &Path) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    let workers = list_worker_dirs(workers_dir)?;
    let mut result = Vec::new();
    for (_, worker_dir) in &workers {
        let state_dir = worker_dir.join(SANDBOXES_DIR);
        let entries = match std::fs::read_dir(&state_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", state_dir.display())),
        };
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
            let Some(ip) = state_ip(&value) else {
                continue;
            };
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(user_name) = read_policy_user(workers_dir, &workers, stem) else {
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
    }
    Ok(result)
}

fn list_worker_dirs(workers_dir: &Path) -> Result<Vec<(usize, PathBuf)>> {
    let entries = match std::fs::read_dir(workers_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", workers_dir.display())),
    };
    let mut workers = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        let Ok(index) = name.parse::<usize>() else {
            continue;
        };
        workers.push((index, path));
    }
    workers.sort_by_key(|(index, _)| *index);
    Ok(workers)
}

fn parse_worker_prefix(sandbox_id: &str) -> Option<usize> {
    let rest = sandbox_id.strip_prefix('w')?;
    let (index, _) = rest.split_once('-')?;
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    index.parse::<usize>().ok()
}

/// Mirror jiuwenbox `worker_for_sandbox_id()` routing: a valid `w<index>-`
/// prefix wins; every other id (including ADX custom ids) uses the first
/// 8 bytes of SHA-256 modulo the worker count.
pub(super) fn worker_index_for_sandbox_id(sandbox_id: &str, worker_count: usize) -> Option<usize> {
    if worker_count == 0 {
        return None;
    }
    if worker_count == 1 {
        return Some(0);
    }
    if let Some(index) = parse_worker_prefix(sandbox_id) {
        if index < worker_count {
            return Some(index);
        }
    }
    let value = digest::digest(&digest::SHA256, sandbox_id.as_bytes());
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&value.as_ref()[..8]);
    Some((u64::from_be_bytes(prefix) % worker_count as u64) as usize)
}

fn policy_path_in_worker(workers_dir: &Path, worker_index: usize, sandbox_id: &str) -> PathBuf {
    workers_dir
        .join(worker_index.to_string())
        .join(POLICIES_DIR)
        .join(format!("{sandbox_id}{POLICY_SUFFIX}"))
}

fn read_policy_user(
    workers_dir: &Path,
    workers: &[(usize, PathBuf)],
    sandbox_id: &str,
) -> Option<String> {
    let Some(worker_index) = worker_index_for_sandbox_id(sandbox_id, workers.len()) else {
        eprintln!(
            "cvproxyd: identity refresh: no jiuwenbox worker directories under {}",
            workers_dir.display()
        );
        return None;
    };
    let direct = policy_path_in_worker(workers_dir, worker_index, sandbox_id);
    match std::fs::read_to_string(&direct) {
        Ok(text) => {
            let user = extract_user_from_text(&text);
            if user.is_none() {
                eprintln!(
                    "cvproxyd: identity refresh: policy {} has no usable /users/<name> path",
                    direct.display()
                );
            }
            return user;
        }
        Err(e) => {
            eprintln!(
                "cvproxyd: identity refresh: read policy {} failed: {e}; scanning worker policies",
                direct.display()
            );
        }
    }

    let mut matches = Vec::new();
    for (index, worker_dir) in workers {
        if *index == worker_index {
            continue;
        }
        let path = worker_dir
            .join(POLICIES_DIR)
            .join(format!("{sandbox_id}{POLICY_SUFFIX}"));
        match std::fs::read_to_string(&path) {
            Ok(text) => match extract_user_from_text(&text) {
                Some(user) => matches.push((*index, path, user)),
                None => eprintln!(
                    "cvproxyd: identity refresh: policy {} has no usable /users/<name> path",
                    path.display()
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!(
                    "cvproxyd: identity refresh: read policy {} failed: {e}",
                    path.display()
                );
            }
        }
    }

    match matches.len() {
        0 => {
            eprintln!(
                "cvproxyd: identity refresh: policy for sandbox {sandbox_id} not found in expected worker {worker_index} or fallback scan"
            );
            None
        }
        1 => {
            let (index, path, user) = matches.pop().expect("one match");
            eprintln!(
                "cvproxyd: identity refresh: policy for sandbox {sandbox_id} found in fallback worker {index} ({})",
                path.display()
            );
            Some(user)
        }
        _ => {
            eprintln!(
                "cvproxyd: identity refresh: ambiguous fallback policies for sandbox {sandbox_id} in workers {}",
                matches
                    .iter()
                    .map(|(index, _, _)| index.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            None
        }
    }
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

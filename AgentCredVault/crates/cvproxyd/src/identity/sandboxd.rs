//! Tool sandbox (sandboxd / runsc / gVisor) identity lookup.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::Value;

use super::{extract_user_from_text, IdentitySource, SandboxIdentity, SandboxRuntime};

const RESOURCE_INTERFACE_ANNOTATION: &str = "sandbox.akernel.dev/resource-interface";
const ENVIRONMENT_ID_ANNOTATION: &str = "adx.environment_id";

pub(super) fn load_identities(containers_root: &Path) -> Result<Vec<(IpAddr, SandboxIdentity)>> {
    let entries = match std::fs::read_dir(containers_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| format!("read {}", containers_root.display()));
        }
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("sbox-") {
            continue;
        }
        let Some((ip, identity)) = parse_bundle(&path.join("config.json")) else {
            continue;
        };
        result.push((ip, identity));
    }
    Ok(result)
}

pub(super) fn load_identity_for_ip(
    containers_root: &Path,
    peer_ip: IpAddr,
) -> Result<Option<SandboxIdentity>> {
    let entries = match std::fs::read_dir(containers_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("read {}", containers_root.display()));
        }
    };
    let mut identities = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("sbox-") {
            continue;
        }
        if let Some((ip, identity)) = parse_bundle(&path.join("config.json")) {
            if ip == peer_ip {
                identities.push(identity);
            }
        }
    }
    match identities.len() {
        0 => Ok(None),
        1 => Ok(identities.pop()),
        _ => {
            eprintln!("cvproxyd: identity on-demand: ambiguous sandboxd bundles for {peer_ip}");
            Ok(None)
        }
    }
}

fn parse_bundle(config_path: &Path) -> Option<(IpAddr, SandboxIdentity)> {
    let bytes = std::fs::read(config_path).ok()?;
    let config = serde_json::from_slice::<Value>(&bytes).ok()?;
    let annotations = config.get("annotations").and_then(Value::as_object)?;
    let resource_interface = annotations
        .get(RESOURCE_INTERFACE_ANNOTATION)
        .and_then(Value::as_str)?;
    let resource_interface = serde_json::from_str::<Value>(resource_interface).ok()?;
    let ip = resource_interface
        .get("ip")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())?;
    let environment_id = annotations
        .get(ENVIRONMENT_ID_ANNOTATION)
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut users = HashSet::new();
    if let Some(mounts) = config.get("mounts").and_then(Value::as_array) {
        for mount in mounts {
            let Some(source) = mount.get("source").and_then(Value::as_str) else {
                continue;
            };
            if let Some(user) = extract_user_from_text(source) {
                users.insert(user);
            }
        }
    }
    if users.len() != 1 {
        return None;
    }
    let user_name = users.into_iter().next().expect("one user");
    Some((
        ip,
        SandboxIdentity {
            user_name,
            runtime: SandboxRuntime::Runsc,
            environment_id,
            source: IdentitySource::SandboxdBundle,
        },
    ))
}

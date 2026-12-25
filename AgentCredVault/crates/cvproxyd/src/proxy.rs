//! Data plane: transparent TLS and plaintext HTTP capture.
//!
//! For TLS, SNI (or the original destination IP when SNI is absent) determines
//! the target. For HTTP, the Host header determines it. The inner Host must
//! agree with the target. Every header is scanned for a registered fakecred
//! bound to the target; bound fakecreds are replaced by their inline
//! `real_cred` (including inside an `Authorization: Basic` credential), and
//! everything else is forwarded unchanged. A fakecred the daemon substituted
//! never leaves it (headers only; body and query are not scanned by design).

use std::borrow::Cow;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, AUTHORIZATION, HOST};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::credential::{
    contains_anchor, matches_any, strip_one_trailing_dot, BoxError, CredentialType, Entry,
    HostPattern, ResBody, Runtime, Shared, DISCOVERY_ANCHORS,
};
use crate::identity::{SandboxIdentityLookup, SandboxIdentityState};
use crate::log::{self, Audit};
use crate::trust::Mitm;

const TLS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;
const TLS_HANDSHAKE: u8 = 0x16;
const DNS_VERIFY_TIMEOUT: Duration = Duration::from_secs(2);
const PROTOCOL_DETECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const ORIGIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ORIGIN_TLS_TIMEOUT: Duration = Duration::from_secs(10);
const ORIGIN_RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(30);

pub enum ProxyError {
    Reject(StatusCode, &'static str),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ProxyError {
    fn from(e: anyhow::Error) -> Self {
        ProxyError::Internal(e)
    }
}

// ---------------------------------------------------------------------------
// Target selection
// ---------------------------------------------------------------------------

/// Transport used for one captured connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Tls,
    Http,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Protocol::Tls => "tls",
            Protocol::Http => "http",
        }
    }
}

/// The credential scheme a connection protocol requires. A credential is
/// substituted only on the scheme it was registered for.
fn protocol_credential_type(protocol: Protocol) -> CredentialType {
    match protocol {
        Protocol::Tls => CredentialType::Https,
        Protocol::Http => CredentialType::Http,
    }
}

#[derive(Clone)]
enum TargetSource {
    /// TLS: the target is fixed by SNI for the whole connection.
    Fixed(Target),
    /// HTTP: each request carries its own Host.
    Request,
}

/// The origin identity for one captured connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// DNS SNI (no trailing dot, lowercased).
    Dns(String),
    /// IP literal from SNI or the original destination.
    Ip(IpAddr),
}

impl Target {
    /// SNI wins when present. An IP SNI must equal the original destination
    /// IP; no SNI falls back to the original destination IP.
    fn from_handshake(orig: SocketAddr, sni: Option<&str>) -> Result<Target, &'static str> {
        match sni.filter(|s| !s.is_empty()) {
            Some(sni) => {
                let trimmed = strip_one_trailing_dot(sni);
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if ip != orig.ip() {
                        return Err("IP SNI does not match the original destination");
                    }
                    Ok(Target::Ip(ip))
                } else {
                    let pattern = HostPattern::parse(sni).map_err(|_| "invalid SNI hostname")?;
                    Ok(Target::Dns(pattern.host))
                }
            }
            None => Ok(Target::Ip(orig.ip())),
        }
    }

    /// Host header target for plaintext HTTP. An IP Host must equal the
    /// original destination IP; a DNS Host is validated as a bare host.
    fn from_host(orig: SocketAddr, value: &str) -> Result<Target, &'static str> {
        let (host, port) = parse_host_header(value).ok_or("invalid Host header")?;
        if port.is_some_and(|port| port != orig.port()) {
            return Err("Host port does not match the original destination");
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ip != orig.ip() {
                return Err("IP Host does not match the original destination");
            }
            return Ok(Target::Ip(ip));
        }
        if host.is_empty() {
            return Err("empty Host header");
        }
        let pattern = HostPattern::parse(host).map_err(|_| "invalid Host header")?;
        Ok(Target::Dns(pattern.host))
    }

    fn host(&self) -> String {
        match self {
            Target::Dns(host) => host.clone(),
            Target::Ip(ip) => ip.to_string(),
        }
    }

    /// Host header / authority for the origin. The port is omitted at the
    /// default HTTP/HTTPS ports and IPv6 literals are bracketed.
    fn authority(&self, port: u16) -> String {
        match self {
            Target::Dns(host) => {
                if port == HTTP_PORT || port == TLS_PORT {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                }
            }
            Target::Ip(ip) if port == HTTP_PORT || port == TLS_PORT => {
                if ip.is_ipv6() {
                    format!("[{ip}]")
                } else {
                    ip.to_string()
                }
            }
            Target::Ip(ip) => {
                if ip.is_ipv6() {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                }
            }
        }
    }

    fn server_name(&self) -> anyhow::Result<ServerName<'static>> {
        match self {
            Target::Dns(host) => ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("bad DNS target for origin TLS: {host}")),
            Target::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
        }
    }
}

// ---------------------------------------------------------------------------
// Transparent capture
// ---------------------------------------------------------------------------

pub struct Transparent {
    /// Snapshot source consulted per connection, so credential changes reach
    /// new connections without rebinding.
    pub shared: Shared,
    /// Process-scoped MITM signer, supplied by the composition root because it
    /// is not part of the credential snapshot.
    pub mitm: Option<Arc<Mitm>>,
    pub ingress: &'static str,
    /// Optional local sandbox identity resolver. Lookup is deferred until a
    /// registered fakecred survives the cheap checks.
    pub identity_resolver: Option<Arc<dyn SandboxIdentityLookup>>,
    pub peer_ip: IpAddr,
}

#[derive(Clone)]
struct IdentityContext {
    resolver: Option<Arc<dyn SandboxIdentityLookup>>,
    peer_ip: IpAddr,
}

/// Per-connection data-plane context, assembled once by the composition root.
///
/// The ingress owns only transport concerns (accept, `SO_ORIGINAL_DST`); it
/// hands each accepted connection to this handler instead of knowing about the
/// credential runtime.
pub struct DataPlane {
    shared: Shared,
    mitm: Option<Arc<Mitm>>,
    ingress: &'static str,
    identity_resolver: Option<Arc<dyn SandboxIdentityLookup>>,
}

impl DataPlane {
    pub fn new(
        shared: Shared,
        mitm: Option<Arc<Mitm>>,
        ingress: &'static str,
        identity_resolver: Option<Arc<dyn SandboxIdentityLookup>>,
    ) -> DataPlane {
        DataPlane {
            shared,
            mitm,
            ingress,
            identity_resolver,
        }
    }

    pub fn ingress(&self) -> &'static str {
        self.ingress
    }

    pub async fn handle(self: Arc<Self>, stream: TcpStream, peer: SocketAddr, orig: SocketAddr) {
        let protocol = match select_protocol(&stream, orig, self.ingress).await {
            Some(protocol) => protocol,
            None => return,
        };
        handle_transparent_conn(
            stream,
            peer,
            orig,
            Transparent {
                shared: self.shared.clone(),
                mitm: self.mitm.clone(),
                ingress: self.ingress,
                identity_resolver: self.identity_resolver.clone(),
                peer_ip: peer.ip(),
            },
            protocol,
        )
        .await;
    }
}

/// Chooses the transport for one captured connection. Ports 443 and 80 are
/// unambiguous; any other port is classified by the first byte a TLS
/// ClientHello starts with 0x16, everything else is treated as HTTP.
async fn select_protocol(stream: &TcpStream, orig: SocketAddr, ingress: &str) -> Option<Protocol> {
    match orig.port() {
        TLS_PORT => Some(Protocol::Tls),
        HTTP_PORT => Some(Protocol::Http),
        _ => {
            let mut first = [0u8; 1];
            let peeked =
                tokio::time::timeout(PROTOCOL_DETECT_TIMEOUT, stream.peek(&mut first)).await;
            match peeked {
                Ok(Ok(1)) => Some(if first[0] == TLS_HANDSHAKE {
                    Protocol::Tls
                } else {
                    Protocol::Http
                }),
                Ok(Ok(_)) => {
                    eprintln!("{ingress}: protocol detection saw EOF before any byte; closing");
                    None
                }
                Ok(Err(e)) => {
                    eprintln!("{ingress}: protocol detection peek failed: {e}; closing");
                    None
                }
                Err(_) => {
                    eprintln!("{ingress}: protocol detection timed out; closing");
                    None
                }
            }
        }
    }
}

/// Handles one accepted TCP connection from the transparent listener.
///
/// `orig` is the `SO_ORIGINAL_DST` result resolved by the ingress; the ingress
/// also rejects direct connections to the listener before calling this. The
/// stream is generic so tests can drive the data plane over a socket pair.
pub(crate) async fn handle_transparent_conn<S>(
    stream: S,
    peer: SocketAddr,
    orig: SocketAddr,
    conn: Transparent,
    protocol: Protocol,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    eprintln!(
        "{}: peer={peer} original_dst={orig} protocol={protocol:?}",
        conn.ingress
    );
    match protocol {
        Protocol::Tls => serve_mitm(stream, orig, conn).await,
        Protocol::Http => serve_http(stream, orig, conn).await,
    }
}

/// Serves a plaintext HTTP/1.x connection. The target is derived from the Host
/// header of each request because HTTP has no connection-level SNI.
pub(crate) async fn serve_http<S>(stream: S, orig: SocketAddr, conn: Transparent)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Transparent {
        shared,
        mitm: _,
        ingress,
        identity_resolver,
        peer_ip,
    } = conn;
    let identity = IdentityContext {
        resolver: identity_resolver,
        peer_ip,
    };
    serve_h1(
        TokioIo::new(stream),
        orig,
        shared,
        ingress,
        Protocol::Http,
        TargetSource::Request,
        identity,
    )
    .await;
}

fn target_from_http_request(
    req: &Request<Incoming>,
    orig: SocketAddr,
) -> Result<Target, &'static str> {
    if req.method() == Method::CONNECT {
        return Err("CONNECT is not supported");
    }
    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        return Err("absolute-form request URI is not supported");
    }
    let mut hosts = req.headers().get_all(HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(value), None) => {
            let host = value.to_str().map_err(|_| "non-ascii Host header")?;
            Target::from_host(orig, host)
        }
        (None, None) if req.version() == hyper::Version::HTTP_10 => Ok(Target::Ip(orig.ip())),
        (None, None) => Err("missing Host header"),
        _ => Err("duplicate Host header"),
    }
}

/// Plaintext HTTP has no certificate to bind the Host to the destination IP.
/// Before substituting a real credential, require the Host to resolve to the
/// original destination; otherwise an agent could connect to an attacker IP
/// and send `Host: <allowed_host>` to receive the real secret.
async fn http_dns_matches(host: &str, orig: SocketAddr) -> bool {
    match tokio::time::timeout(
        DNS_VERIFY_TIMEOUT,
        tokio::net::lookup_host((host, orig.port())),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.into_iter().any(|addr| addr.ip() == orig.ip()),
        Ok(Err(_)) | Err(_) => false,
    }
}

async fn serve_h1<S>(
    io: TokioIo<S>,
    orig: SocketAddr,
    shared: Shared,
    ingress: &'static str,
    protocol: Protocol,
    source: TargetSource,
    identity: IdentityContext,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| {
        let shared = shared.clone();
        let source = source.clone();
        let identity = identity.clone();
        async move {
            let target = match source {
                TargetSource::Fixed(target) => Ok(target),
                TargetSource::Request => target_from_http_request(&req, orig),
            };
            let target = match target {
                Ok(target) => target,
                Err(message) => {
                    eprintln!("{ingress}: {message}; sending 400");
                    return Ok::<_, Infallible>(text_response(StatusCode::BAD_REQUEST, message));
                }
            };
            let rt = crate::credential::snapshot(&shared).await;
            handle_transparent_request(req, rt, target, orig, ingress, protocol, identity).await
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP_HEADER_TIMEOUT);
    if let Err(e) = builder.serve_connection(io, svc).await {
        eprintln!("{ingress}: inner HTTP connection error: {e}");
    }
}

pub(crate) async fn serve_mitm<S>(stream: S, orig: SocketAddr, conn: Transparent)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Transparent {
        shared,
        mitm,
        ingress,
        identity_resolver,
        peer_ip,
    } = conn;
    let identity = IdentityContext {
        resolver: identity_resolver,
        peer_ip,
    };
    let Some(mitm) = mitm else {
        eprintln!("{ingress}: no MITM CA; closing");
        return;
    };
    let acceptor = mitm.acceptor(Some(orig.ip()));
    let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            eprintln!("{ingress}: TLS handshake failed: {e}");
            return;
        }
        Err(_) => {
            eprintln!("{ingress}: TLS handshake timeout");
            return;
        }
    };

    if tls.get_ref().1.alpn_protocol() != Some(&b"http/1.1"[..]) {
        eprintln!("{ingress}: ALPN is not http/1.1; closing");
        return;
    }
    let target = match Target::from_handshake(orig, tls.get_ref().1.server_name()) {
        Ok(target) => target,
        Err(e) => {
            eprintln!("{ingress}: {e}; closing");
            return;
        }
    };
    eprintln!("{ingress}: target={} alpn=http/1.1", target.host());

    serve_h1(
        TokioIo::new(tls),
        orig,
        shared,
        ingress,
        Protocol::Tls,
        TargetSource::Fixed(target),
        identity,
    )
    .await;
}

async fn handle_transparent_request(
    req: Request<Incoming>,
    rt: Arc<Runtime>,
    target: Target,
    orig: SocketAddr,
    ingress: &'static str,
    protocol: Protocol,
    identity: IdentityContext,
) -> Result<Response<ResBody>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    match transparent_dispatch(
        req, &rt, &target, orig, method, path, ingress, protocol, identity,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(ProxyError::Reject(code, msg)) => Ok(text_response(code, msg)),
        Err(ProxyError::Internal(e)) => {
            eprintln!("{ingress}: internal error: {e:#}");
            Ok(text_response(StatusCode::BAD_GATEWAY, "upstream error"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn transparent_dispatch(
    req: Request<Incoming>,
    rt: &Runtime,
    target: &Target,
    orig: SocketAddr,
    method: Method,
    path: String,
    ingress: &'static str,
    protocol: Protocol,
    identity: IdentityContext,
) -> Result<Response<ResBody>, ProxyError> {
    // The inner Host must agree with the handshake target. HTTP/1.0 may omit
    // it. Exactly one Host is accepted; duplicates are a smuggling shape.
    let host_values: Vec<_> = req.headers().get_all(HOST).iter().collect();
    let host_ok = match host_values.as_slice() {
        [value] => {
            let s = value
                .to_str()
                .map_err(|_| ProxyError::Reject(StatusCode::FORBIDDEN, "non-ascii Host header"))?;
            host_header_matches(s, target, orig.port())
        }
        [] => req.version() == hyper::Version::HTTP_10,
        _ => false,
    };
    if !host_ok {
        eprintln!("{ingress}: reject inner Host != target ({})", target.host());
        return Err(ProxyError::Reject(
            StatusCode::FORBIDDEN,
            "inner Host does not match the target",
        ));
    }

    // Only registered fakecreds bound to this target are substituted.
    // Everything else is forwarded unchanged.
    let expected_kind = protocol_credential_type(protocol);
    let mut candidates: Vec<Arc<Entry>> = Vec::new();
    for (name, value) in req.headers() {
        if contains_anchor(name.as_str()) {
            eprintln!("{ingress}: reject discovery anchor in header name {name}");
            return Err(ProxyError::Reject(
                StatusCode::FORBIDDEN,
                "fakecred in header name",
            ));
        }
        let bytes = value.as_bytes();
        let raw_anchor = DISCOVERY_ANCHORS
            .iter()
            .any(|a| bytes_contain(bytes, a.as_bytes()));
        // Header values carrying an anchor must be ASCII so the token can be
        // compared exactly; anything else fails closed. A value without an
        // anchor is not a fakecred position and passes through.
        let s = match value.to_str() {
            Ok(s) => s,
            Err(_) if raw_anchor => {
                return Err(ProxyError::Reject(
                    StatusCode::FORBIDDEN,
                    "non-ascii fakecred header",
                ))
            }
            Err(_) => continue,
        };
        for view in discovery_views(name, s) {
            for (start, end) in token_runs(&view) {
                let token = &view[start..end];
                if !contains_anchor(token) {
                    continue;
                }
                let Some(entry) = rt.registry.get(token) else {
                    eprintln!("{ingress}: pass through unregistered fakecred in header {name}");
                    continue;
                };
                if !matches_any(&entry.hosts, &target.host()) {
                    eprintln!(
                        "{ingress}: pass through fakecred of credential {} not bound to {}",
                        entry.name,
                        target.host()
                    );
                    continue;
                }
                if entry.kind != expected_kind {
                    let host_label = format!("{}:{}", target.host(), orig.port());
                    eprintln!(
                        "{ingress}: reject credential {} type {} over {} to {}",
                        entry.name,
                        entry.kind.as_str(),
                        protocol.as_str(),
                        host_label
                    );
                    log::audit(&Audit {
                        ingress,
                        protocol: protocol.as_str(),
                        user_id: &entry.user_id,
                        user_name: &entry.user_name,
                        name: &entry.name,
                        fake_cred: &entry.fake_cred,
                        host: &host_label,
                        method: method.as_str(),
                        path: &path,
                        status: StatusCode::FORBIDDEN.as_u16(),
                        decision: "reject",
                        sandbox_user: "-",
                        sandbox_runtime: "-",
                        sandbox_environment: "-",
                        identity_source: "not-resolved",
                        reason: "credential_protocol_mismatch",
                    });
                    return Err(ProxyError::Reject(
                        StatusCode::FORBIDDEN,
                        "credential type does not match the request protocol",
                    ));
                }
                if candidates.iter().any(|e| e.fake_cred == entry.fake_cred) {
                    continue;
                }
                eprintln!(
                    "{ingress}: fakecred_hit credential={} host={}",
                    entry.name,
                    target.host()
                );
                candidates.push(entry.clone());
            }
        }
    }

    if protocol == Protocol::Http && !candidates.is_empty() {
        if let Target::Dns(host) = target {
            if !http_dns_matches(host, orig).await {
                eprintln!(
                    "{ingress}: HTTP Host {host} does not resolve to {}; skipping credential substitution",
                    orig.ip()
                );
                candidates.clear();
            }
        }
    }

    if protocol == Protocol::Http && !candidates.is_empty() {
        eprintln!("{ingress}: warning: substituting credentials over plaintext HTTP");
    }

    // Identity lookup is intentionally last: only requests that still have at
    // least one candidate after all cheap checks pay for it.
    let identity_state = match identity.resolver.as_deref() {
        None => Some(SandboxIdentityState::Disabled),
        Some(resolver) if !candidates.is_empty() => Some(SandboxIdentityState::from_lookup(
            Some(resolver),
            identity.peer_ip,
        )),
        Some(_) => None,
    };
    if let Some(identity) = identity_state.as_ref() {
        enforce_user_isolation(
            ingress,
            protocol,
            &method,
            &path,
            target,
            orig,
            identity,
            &candidates,
        )?;
    }

    let substitutions: Vec<Substitution> = candidates
        .into_iter()
        .map(|entry| Substitution {
            placeholder: entry.fake_cred.clone(),
            real: entry.real_cred.clone(),
            name: entry.name.clone(),
            user_id: entry.user_id.clone(),
            user_name: entry.user_name.clone(),
        })
        .collect();

    forward_transparent(
        req,
        rt,
        target,
        orig,
        method,
        &path,
        &substitutions,
        ingress,
        protocol,
        identity_state.as_ref(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn enforce_user_isolation(
    ingress: &'static str,
    protocol: Protocol,
    method: &Method,
    path: &str,
    target: &Target,
    orig: SocketAddr,
    identity: &SandboxIdentityState,
    candidates: &[Arc<Entry>],
) -> Result<(), ProxyError> {
    for entry in candidates {
        let (reason, message) = match identity {
            SandboxIdentityState::Disabled => return Ok(()),
            SandboxIdentityState::Unknown => ("identity_unknown", "sandbox identity is unknown"),
            SandboxIdentityState::Resolved(sandbox) => {
                if entry.user_name.is_empty() {
                    ("credential_user_missing", "credential owner is missing")
                } else if sandbox.user_name != entry.user_name {
                    ("sandbox_user_mismatch", "sandbox user mismatch")
                } else {
                    continue;
                }
            }
        };
        let host_label = format!("{}:{}", target.host(), orig.port());
        let (sandbox_user, sandbox_runtime, sandbox_environment, identity_source) =
            identity.audit_fields();
        eprintln!(
            "{ingress}: reject credential {} for {}: {reason}",
            entry.name, host_label
        );
        log::audit(&Audit {
            ingress,
            protocol: protocol.as_str(),
            user_id: &entry.user_id,
            user_name: &entry.user_name,
            name: &entry.name,
            fake_cred: &entry.fake_cred,
            host: &host_label,
            method: method.as_str(),
            path,
            status: StatusCode::FORBIDDEN.as_u16(),
            decision: "reject",
            sandbox_user,
            sandbox_runtime,
            sandbox_environment,
            identity_source,
            reason,
        });
        return Err(ProxyError::Reject(StatusCode::FORBIDDEN, message));
    }
    Ok(())
}

fn audit_identity_fields(identity: Option<&SandboxIdentityState>) -> (&str, &str, &str, &str) {
    match identity {
        Some(identity) => identity.audit_fields(),
        None => ("-", "-", "-", "not-resolved"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_transparent(
    req: Request<Incoming>,
    rt: &Runtime,
    target: &Target,
    orig: SocketAddr,
    method: Method,
    path: &str,
    rewrite: &[Substitution],
    ingress: &'static str,
    protocol: Protocol,
    identity: Option<&SandboxIdentityState>,
) -> Result<Response<ResBody>, ProxyError> {
    let headers = rewrite_headers(&req, rewrite)?;
    reject_anchor_left(ingress, &headers, rewrite)?;

    let host_value = target.authority(orig.port());

    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let uri: hyper::Uri = pq.parse().map_err(|_| anyhow!("bad inner URI {pq}"))?;
    let names = audit_names(rewrite);
    let fake_creds = audit_fake_creds(rewrite);
    let user_ids = audit_users(rewrite, |s| &s.user_id);
    let user_names = audit_users(rewrite, |s| &s.user_name);
    let body = req.into_body().map_err(BoxError::from).boxed();
    let host_label = format!("{}:{}", target.host(), orig.port());
    let (sandbox_user, sandbox_runtime, sandbox_environment, identity_source) =
        audit_identity_fields(identity);
    let upstream = match send_origin(
        rt,
        orig,
        target,
        &method,
        &headers,
        &host_value,
        uri,
        body,
        ingress,
        protocol,
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            log::audit(&Audit {
                ingress,
                protocol: protocol.as_str(),
                user_id: &user_ids,
                user_name: &user_names,
                name: &names,
                fake_cred: &fake_creds,
                host: &host_label,
                method: method.as_str(),
                path,
                status: StatusCode::BAD_GATEWAY.as_u16(),
                decision: "error",
                sandbox_user,
                sandbox_runtime,
                sandbox_environment,
                identity_source,
                reason: "upstream_error",
            });
            return Err(e.into());
        }
    };

    let response = relay_response(upstream)?;
    let status = response.status();

    if !rewrite.is_empty() {
        eprintln!(
            "{ingress}: substituted credentials={names} host={}",
            target.host()
        );
    }
    log::audit(&Audit {
        ingress,
        protocol: protocol.as_str(),
        user_id: &user_ids,
        user_name: &user_names,
        name: &names,
        fake_cred: &fake_creds,
        host: &host_label,
        method: method.as_str(),
        path,
        status: status.as_u16(),
        decision: if rewrite.is_empty() {
            "passthrough"
        } else {
            "substitute"
        },
        sandbox_user,
        sandbox_runtime,
        sandbox_environment,
        identity_source,
        reason: "-",
    });

    Ok(response)
}

/// One fakecred rewritten on the transparent path.
struct Substitution {
    placeholder: String,
    real: String,
    name: String,
    user_id: String,
    user_name: String,
}

/// Rewrites every header that carries a substituted fakecred; headers without
/// one are copied as they arrived. Hop-by-hop headers and the inbound `Host`
/// are dropped (rebuilt from the target).
fn rewrite_headers(
    req: &Request<Incoming>,
    rewrite: &[Substitution],
) -> Result<Vec<(HeaderName, HeaderValue)>, ProxyError> {
    let mut headers = Vec::new();
    for (name, value) in req.headers() {
        if is_hop_by_hop(name) || *name == HOST {
            continue;
        }
        let rewritten = match value.to_str() {
            Ok(s) => rewrite_value(name, s, rewrite)?,
            Err(_) => None,
        };
        headers.push((name.clone(), rewritten.unwrap_or_else(|| value.clone())));
    }
    Ok(headers)
}

/// Rewrites fakecred occurrences in one header value. A fakecred in the value
/// itself is replaced in place; one inside a `Basic` credential is replaced in
/// the decoded `user:password` pair and the result re-encoded, so the origin
/// receives `Basic base64(user:<real>)` and never the encoding of the
/// fakecred. Any other value is left as it arrived.
fn rewrite_value(
    name: &HeaderName,
    value: &str,
    rewrite: &[Substitution],
) -> Result<Option<HeaderValue>, ProxyError> {
    let hit = |text: &str| rewrite.iter().any(|sub| text.contains(&sub.placeholder));
    let replace = |text: &str| {
        let mut out = text.to_string();
        for sub in rewrite {
            out = out.replace(&sub.placeholder, &sub.real);
        }
        out
    };
    let invalid = || ProxyError::Reject(StatusCode::FORBIDDEN, "rewritten header is not valid");

    if hit(value) {
        return HeaderValue::from_str(&replace(value))
            .map(Some)
            .map_err(|_| invalid());
    }
    if *name == AUTHORIZATION {
        if let Some((user, password)) = basic_credentials(value) {
            if hit(&user) || hit(&password) {
                return basic_header(&replace(&user), &replace(&password))
                    .map(Some)
                    .ok_or_else(invalid);
            }
        }
    }
    Ok(None)
}

/// The views of one header value that fakecred discovery scans: the value as
/// sent, plus — for `Authorization` — the decoded user and password of a
/// `Basic` credential, because HTTP clients base64 the token there (RFC 7617).
fn discovery_views<'a>(name: &HeaderName, value: &'a str) -> Vec<Cow<'a, str>> {
    let mut views = vec![Cow::Borrowed(value)];
    if *name == AUTHORIZATION {
        if let Some((user, password)) = basic_credentials(value) {
            views.push(Cow::Owned(user));
            views.push(Cow::Owned(password));
        }
    }
    views
}

/// Decodes an `Authorization: Basic` value. The scheme matches
/// case-insensitively (RFC 9110); the remainder is base64 of UTF-8
/// `user:password`, split at the first colon. Anything else yields `None` and
/// the header is treated as ordinary material.
fn basic_credentials(value: &str) -> Option<(String, String)> {
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = encoded.trim();
    let engine = base64::engine::general_purpose::STANDARD;
    let raw = engine
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

/// The `Authorization: Basic` value for a decoded credential pair.
fn basic_header(user: &str, password: &str) -> Option<HeaderValue> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    HeaderValue::from_str(&format!("Basic {encoded}")).ok()
}

/// Invariant: a fakecred the daemon substituted never leaves it. Tokens
/// deliberately left untouched (unregistered / unbound) are the agent's own
/// material and pass through as they arrived.
fn reject_anchor_left(
    ingress: &str,
    headers: &[(HeaderName, HeaderValue)],
    rewrite: &[Substitution],
) -> Result<(), ProxyError> {
    for (name, value) in headers {
        let leaked = contains_anchor(name.as_str())
            || rewrite
                .iter()
                .any(|sub| bytes_contain(value.as_bytes(), sub.placeholder.as_bytes()));
        if leaked {
            eprintln!("{ingress}: reject rewrite left a discovery anchor in {name}");
            return Err(ProxyError::Reject(
                StatusCode::FORBIDDEN,
                "fakecred remained after rewrite",
            ));
        }
    }
    Ok(())
}

fn audit_join(rewrite: &[Substitution], pick: impl Fn(&Substitution) -> &str) -> String {
    if rewrite.is_empty() {
        return "-".to_string();
    }
    let mut values: Vec<&str> = rewrite.iter().map(pick).collect();
    values.sort_unstable();
    values.dedup();
    values.join(",")
}

fn audit_names(rewrite: &[Substitution]) -> String {
    audit_join(rewrite, |s| &s.name)
}

fn audit_fake_creds(rewrite: &[Substitution]) -> String {
    audit_join(rewrite, |s| &s.placeholder)
}

fn audit_users(rewrite: &[Substitution], pick: impl Fn(&Substitution) -> &str) -> String {
    audit_join(rewrite, pick)
}

/// Copies an upstream response to the agent, dropping hop-by-hop headers. The
/// body keeps streaming; nothing is collected.
fn relay_response(upstream: Response<Incoming>) -> Result<Response<ResBody>, ProxyError> {
    let mut rb = Response::builder().status(upstream.status());
    for (name, value) in upstream.headers() {
        if is_hop_by_hop(name) {
            continue;
        }
        rb = rb.header(name, value);
    }
    let body = upstream.into_body().map_err(BoxError::from).boxed();
    rb.body(body)
        .map_err(|e| anyhow!("build response: {e}").into())
}

/// Connects to the original destination over TLS or plaintext TCP and sends
/// the rewritten request. Errors are surfaced to the caller, which audits them.
#[allow(clippy::too_many_arguments)]
async fn send_origin(
    rt: &Runtime,
    orig: SocketAddr,
    target: &Target,
    method: &Method,
    headers: &[(HeaderName, HeaderValue)],
    host_value: &str,
    uri: hyper::Uri,
    body: ResBody,
    ingress: &'static str,
    protocol: Protocol,
) -> anyhow::Result<Response<Incoming>> {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder = builder.header(HOST, host_value);
    let outbound = builder
        .body(body)
        .map_err(|e| anyhow!("build outbound request: {e}"))?;

    let tcp = tokio::time::timeout(ORIGIN_CONNECT_TIMEOUT, TcpStream::connect(orig))
        .await
        .map_err(|_| anyhow!("origin connect timed out ({orig})"))?
        .map_err(|e| anyhow!("origin connect failed ({orig}): {e}"))?;

    match protocol {
        Protocol::Tls => {
            let tls = connect_origin_tls(rt, target, tcp, ORIGIN_TLS_TIMEOUT).await?;
            send_h1(TokioIo::new(tls), outbound, ingress).await
        }
        Protocol::Http => send_h1(TokioIo::new(tcp), outbound, ingress).await,
    }
}

async fn connect_origin_tls(
    rt: &Runtime,
    target: &Target,
    tcp: TcpStream,
    tls_timeout: Duration,
) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let server_name = target.server_name()?;
    let tls = tokio::time::timeout(
        tls_timeout,
        tokio_rustls::TlsConnector::from(rt.upstream_tls.clone()).connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("origin TLS handshake timed out ({})", target.host()))?
    .map_err(|e| anyhow!("origin TLS failed ({}): {e}", target.host()))?;
    Ok(tls)
}

async fn send_h1<S>(
    io: TokioIo<S>,
    outbound: Request<ResBody>,
    ingress: &'static str,
) -> anyhow::Result<Response<Incoming>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_h1_with_timeout(io, outbound, ingress, ORIGIN_RESPONSE_HEAD_TIMEOUT).await
}

async fn send_h1_with_timeout<S>(
    io: TokioIo<S>,
    outbound: Request<ResBody>,
    ingress: &'static str,
    response_header_timeout: Duration,
) -> anyhow::Result<Response<Incoming>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| anyhow!("origin h1 handshake failed: {e}"))?;
    let conn_task = tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("{ingress}: origin connection error: {e}");
        }
    });
    match tokio::time::timeout(response_header_timeout, sender.send_request(outbound)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(e)) => {
            conn_task.abort();
            Err(anyhow!("origin request failed: {e}"))
        }
        Err(_) => {
            conn_task.abort();
            Err(anyhow!("origin response header timed out"))
        }
    }
}

fn parse_host_header(value: &str) -> Option<(&str, Option<u16>)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        return Some((host, port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host, Some(port.parse::<u16>().ok()?))),
        _ => Some((value, None)),
    }
}

fn host_header_matches(value: &str, target: &Target, orig_port: u16) -> bool {
    let Some((host, port)) = parse_host_header(value) else {
        return false;
    };
    if port.is_some_and(|port| port != orig_port) {
        return false;
    }
    match target {
        Target::Dns(name) => strip_one_trailing_dot(host).eq_ignore_ascii_case(name),
        Target::Ip(ip) => host
            .parse::<IpAddr>()
            .is_ok_and(|candidate| candidate == *ip),
    }
}

/// Token runs are the maximal runs of characters that can be part of a
/// credential. `=` is deliberately excluded so `token=<fakecred>` still yields
/// the bare fakecred; quotes and commas split.
fn token_runs(s: &str) -> Vec<(usize, usize)> {
    fn is_token_char(c: char) -> bool {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | ':' | '~' | '+' | '/' | '%' | '@')
    }
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        if is_token_char(c) {
            start.get_or_insert(i);
        } else if let Some(st) = start.take() {
            out.push((st, i));
        }
    }
    if let Some(st) = start {
        out.push((st, s.len()));
    }
    out
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

fn text_response(code: StatusCode, msg: &'static str) -> Response<ResBody> {
    let body = Full::new(Bytes::from_static(msg.as_bytes()))
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .body(body)
        .expect("static response")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn orig(ip: &str, port: u16) -> SocketAddr {
        format!("{ip}:{port}").parse().expect("socket address")
    }

    #[test]
    fn host_target_accepts_dns_and_default_port() {
        assert_eq!(
            Target::from_host(orig("10.0.0.1", 80), "Example.COM.").unwrap(),
            Target::Dns("example.com".to_string())
        );
        assert_eq!(
            Target::from_host(orig("10.0.0.1", 80), "example.com:80").unwrap(),
            Target::Dns("example.com".to_string())
        );
    }

    #[test]
    fn host_target_rejects_wrong_port() {
        assert!(Target::from_host(orig("10.0.0.1", 80), "example.com:443").is_err());
    }

    #[test]
    fn host_target_checks_ip_literals() {
        assert_eq!(
            Target::from_host(orig("10.0.0.1", 80), "10.0.0.1").unwrap(),
            Target::Ip("10.0.0.1".parse().unwrap())
        );
        assert!(Target::from_host(orig("10.0.0.1", 80), "10.0.0.2").is_err());
        assert_eq!(
            Target::from_host(orig("[::1]", 80), "[::1]:80").unwrap(),
            Target::Ip("::1".parse().unwrap())
        );
    }

    #[test]
    fn host_target_rejects_invalid_hosts() {
        assert!(Target::from_host(orig("10.0.0.1", 80), "").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), "bad host").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), "*.example.com").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), "example.com:bad").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), ".example.com").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), "example.com..").is_err());
        assert!(Target::from_host(orig("10.0.0.1", 80), "example.com...").is_err());
    }

    #[test]
    fn sni_target_allows_one_trailing_dot_only() {
        let orig = orig("10.0.0.1", 443);
        assert_eq!(
            Target::from_handshake(orig, Some("Example.COM.")).unwrap(),
            Target::Dns("example.com".to_string())
        );
        assert!(Target::from_handshake(orig, Some("example.com..")).is_err());
        assert!(Target::from_handshake(orig, Some(".example.com")).is_err());
        assert_eq!(
            Target::from_handshake(orig, Some("example.com")).unwrap(),
            Target::Dns("example.com".to_string())
        );
    }

    #[test]
    fn host_header_match_allows_one_trailing_dot_only() {
        let target = Target::Dns("example.com".to_string());
        assert!(host_header_matches("example.com", &target, 443));
        assert!(host_header_matches("Example.COM.", &target, 443));
        assert!(!host_header_matches("example.com..", &target, 443));
        assert!(!host_header_matches(".example.com", &target, 443));
    }

    #[test]
    fn authority_omits_default_ports() {
        let dns = Target::Dns("example.com".to_string());
        assert_eq!(dns.authority(80), "example.com");
        assert_eq!(dns.authority(443), "example.com");
        assert_eq!(dns.authority(8080), "example.com:8080");
    }

    #[test]
    fn host_header_parser_handles_brackets_and_ports() {
        assert_eq!(
            parse_host_header("example.com"),
            Some(("example.com", None))
        );
        assert_eq!(
            parse_host_header("example.com:8080"),
            Some(("example.com", Some(8080)))
        );
        assert_eq!(parse_host_header("[::1]"), Some(("::1", None)));
        assert_eq!(parse_host_header("[::1]:443"), Some(("::1", Some(443))));
        assert_eq!(parse_host_header("example.com:bad"), None);
        assert_eq!(parse_host_header("[::1"), None);
    }

    #[tokio::test]
    async fn protocol_selection_honors_ports_and_first_byte() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = TcpStream::connect(addr).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            (client, server)
        }

        let (client, server) = pair().await;
        let addr = server.local_addr().unwrap();
        assert_eq!(
            select_protocol(&server, SocketAddr::new(addr.ip(), HTTP_PORT), "test").await,
            Some(Protocol::Http)
        );
        assert_eq!(
            select_protocol(&server, SocketAddr::new(addr.ip(), TLS_PORT), "test").await,
            Some(Protocol::Tls)
        );
        drop(client);

        let (mut client, server) = pair().await;
        let addr = server.local_addr().unwrap();
        client.write_all(&[TLS_HANDSHAKE]).await.unwrap();
        assert_eq!(
            select_protocol(&server, SocketAddr::new(addr.ip(), 8443), "test").await,
            Some(Protocol::Tls)
        );

        let (mut client, server) = pair().await;
        let addr = server.local_addr().unwrap();
        client.write_all(b"G").await.unwrap();
        assert_eq!(
            select_protocol(&server, SocketAddr::new(addr.ip(), 8443), "test").await,
            Some(Protocol::Http)
        );
    }

    #[tokio::test]
    async fn http_request_is_forwarded_to_origin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(request.starts_with("GET / HTTP/1.1\r\n"));
            assert!(
                request.contains(&format!("host: 127.0.0.1:{}\r\n", addr.port()))
                    || request.contains(&format!("Host: 127.0.0.1:{}\r\n", addr.port()))
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });

        let runtime =
            crate::credential::Runtime::build(crate::credential::CredentialSet::new(), None)
                .unwrap();
        let shared = crate::credential::shared(runtime);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = tokio::spawn(serve_http(
            server,
            addr,
            Transparent {
                shared,
                mitm: None,
                ingress: "test",
                identity_resolver: None,
                peer_ip: orig("127.0.0.1", 80).ip(),
            },
        ));

        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy response timed out")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("200 OK"), "{response}");
        assert!(response.ends_with("ok"), "{response}");

        proxy.await.unwrap();
        upstream.await.unwrap();
    }

    fn credential_set(
        kind: CredentialType,
        fake: &str,
        real: &str,
        hosts: &[&str],
    ) -> crate::credential::CredentialSet {
        let mut set = crate::credential::CredentialSet::new();
        set.insert(crate::credential::Credential {
            schema_version: crate::credential::SCHEMA_VERSION,
            name: "test-cred".to_string(),
            kind,
            user_id: "alice".to_string(),
            user_name: "alice".to_string(),
            fake_cred: fake.to_string(),
            real_cred: real.to_string(),
            allowed_hosts: hosts.iter().map(|h| h.to_string()).collect(),
            rules: None,
        });
        set
    }

    #[tokio::test]
    async fn http_credential_substitutes_over_plaintext_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let real = "real-http-secret";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            request
        });

        let runtime = crate::credential::Runtime::build(
            credential_set(CredentialType::Http, fake, real, &["127.0.0.1"]),
            None,
        )
        .unwrap();
        let shared = crate::credential::shared(runtime);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = tokio::spawn(serve_http(
            server,
            addr,
            Transparent {
                shared,
                mitm: None,
                ingress: "test",
                identity_resolver: None,
                peer_ip: orig("127.0.0.1", 80).ip(),
            },
        ));

        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {fake}\r\nConnection: close\r\n\r\n",
                    addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy response timed out")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("200 OK"), "{response}");

        let on_wire = upstream.await.unwrap();
        assert!(on_wire.contains(real), "{on_wire}");
        assert!(!on_wire.contains(fake), "{on_wire}");
        proxy.await.unwrap();
    }

    #[tokio::test]
    async fn https_credential_is_rejected_over_plaintext_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let runtime = crate::credential::Runtime::build(
            credential_set(
                CredentialType::Https,
                fake,
                "real-https-secret",
                &["127.0.0.1"],
            ),
            None,
        )
        .unwrap();
        let shared = crate::credential::shared(runtime);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = tokio::spawn(serve_http(
            server,
            orig("127.0.0.1", 80),
            Transparent {
                shared,
                mitm: None,
                ingress: "test",
                identity_resolver: None,
                peer_ip: orig("127.0.0.1", 80).ip(),
            },
        ));

        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\nAuthorization: Bearer {fake}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy response timed out")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("403"), "{response}");
        assert!(
            response.contains("credential type does not match the request protocol"),
            "{response}"
        );
        proxy.await.unwrap();
    }

    #[tokio::test]
    async fn origin_tls_handshake_times_out_when_peer_stalls() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _hold = stream;
            std::future::pending::<()>().await;
        });

        let runtime =
            crate::credential::Runtime::build(crate::credential::CredentialSet::new(), None)
                .unwrap();
        let target = Target::Dns("example.com".to_string());
        let tcp = TcpStream::connect(addr).await.unwrap();
        let err = connect_origin_tls(&runtime, &target, tcp, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("TLS handshake timed out"),
            "{err:#}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn origin_response_header_times_out_when_peer_stalls() {
        use http_body_util::BodyExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _hold = stream;
            std::future::pending::<()>().await;
        });

        let body: ResBody = Full::new(Bytes::new())
            .map_err(|never| -> BoxError { match never {} })
            .boxed();
        let request = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header(HOST, "example.com")
            .body(body)
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let err = send_h1_with_timeout(
            TokioIo::new(tcp),
            request,
            "test",
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("response header timed out"),
            "{err:#}"
        );
        server.abort();
    }

    struct StaticIdentityLookup(Option<crate::identity::SandboxIdentity>);

    impl SandboxIdentityLookup for StaticIdentityLookup {
        fn lookup(&self, _peer_ip: IpAddr) -> Option<crate::identity::SandboxIdentity> {
            self.0.clone()
        }
    }

    fn identity_resolver_for(
        identity: SandboxIdentityState,
    ) -> Option<Arc<dyn SandboxIdentityLookup>> {
        match identity {
            SandboxIdentityState::Disabled => None,
            SandboxIdentityState::Unknown => Some(Arc::new(StaticIdentityLookup(None))),
            SandboxIdentityState::Resolved(identity) => {
                Some(Arc::new(StaticIdentityLookup(Some(identity))))
            }
        }
    }

    fn resolved_identity(user: &str) -> SandboxIdentityState {
        SandboxIdentityState::Resolved(crate::identity::SandboxIdentity {
            user_name: user.to_string(),
            runtime: crate::identity::SandboxRuntime::Supervisor,
            environment_id: Some("adx-test".to_string()),
            source: crate::identity::IdentitySource::JiuwenboxApi,
        })
    }

    async fn send_plain_http_with_identity(fake: &str, identity: SandboxIdentityState) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = crate::credential::Runtime::build(
            credential_set(CredentialType::Http, fake, "real-secret", &["127.0.0.1"]),
            None,
        )
        .unwrap();
        let shared = crate::credential::shared(runtime);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = tokio::spawn(serve_http(
            server,
            orig("127.0.0.1", 80),
            Transparent {
                shared,
                mitm: None,
                ingress: "test",
                identity_resolver: identity_resolver_for(identity),
                peer_ip: orig("127.0.0.1", 80).ip(),
            },
        ));
        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\nAuthorization: Bearer {fake}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy response timed out")
            .unwrap();
        proxy.await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[tokio::test]
    async fn user_isolation_rejects_mismatched_sandbox_user() {
        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let response = send_plain_http_with_identity(fake, resolved_identity("bob")).await;
        assert!(response.contains("403"), "{response}");
        assert!(response.contains("sandbox user mismatch"), "{response}");
    }

    #[tokio::test]
    async fn user_isolation_rejects_unknown_sandbox_identity() {
        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let response = send_plain_http_with_identity(fake, SandboxIdentityState::Unknown).await;
        assert!(response.contains("403"), "{response}");
        assert!(
            response.contains("sandbox identity is unknown"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn user_isolation_allows_matching_sandbox_user() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let real = "real-http-secret";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            request
        });

        let runtime = crate::credential::Runtime::build(
            credential_set(CredentialType::Http, fake, real, &["127.0.0.1"]),
            None,
        )
        .unwrap();
        let shared = crate::credential::shared(runtime);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let proxy = tokio::spawn(serve_http(
            server,
            addr,
            Transparent {
                shared,
                mitm: None,
                ingress: "test",
                identity_resolver: identity_resolver_for(resolved_identity("alice")),
                peer_ip: orig("127.0.0.1", 80).ip(),
            },
        ));
        client
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {fake}\r\nConnection: close\r\n\r\n",
                    addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy response timed out")
            .unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("200 OK"), "{response}");
        let on_wire = upstream.await.unwrap();
        assert!(on_wire.contains(real), "{on_wire}");
        proxy.await.unwrap();
    }
}

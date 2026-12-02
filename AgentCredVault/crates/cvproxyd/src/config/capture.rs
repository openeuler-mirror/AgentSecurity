//! Capture deployment parameters: the raw bootstrap shape and the validated
//! form used by [`crate::capture`].
//!
//! Validation happens while the bootstrap configuration is resolved, so an
//! invalid interface/subnet/gateway/listen combination fails before any socket
//! is bound. The `capture` module consumes the validated type to build and
//! apply iptables rules; it does not validate deployment strings itself.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// Deployment parameters for capture, as they appear in the bootstrap file.
///
/// `subnet` is the address range seen on the bridge (the VM/sandbox side) and
/// `gateway` is the host address on that bridge. The DNAT target is
/// `gateway:<listen port>`: the transparent listener may bind `0.0.0.0` or the
/// gateway address itself.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureFileConfig {
    pub interface: String,
    pub subnet: String,
    pub gateway: String,
}

/// Validated capture configuration bound to one listen address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    interface: String,
    subnet: String,
    gateway: Ipv4Addr,
    listen: SocketAddr,
}

impl CaptureConfig {
    /// Validates the three deployment inputs parsed from the bootstrap file
    /// (`interface`, `subnet`, `gateway`) against the listen address. Called
    /// while the configuration is resolved; it is not part of the external
    /// module API.
    pub(crate) fn from_parts(
        interface: &str,
        subnet: &str,
        gateway: &str,
        listen: SocketAddr,
    ) -> Result<CaptureConfig> {
        let interface = interface.trim();
        validate_interface(interface)?;

        let (subnet_addr, prefix) = parse_subnet(subnet)?;
        let gateway: Ipv4Addr = gateway
            .trim()
            .parse()
            .with_context(|| format!("capture.gateway {gateway:?}: expected an IPv4 address"))?;
        if !in_subnet(subnet_addr, prefix, gateway) {
            bail!(
                "capture.gateway {gateway} is outside capture.subnet {}/{}",
                subnet_addr,
                prefix
            );
        }

        let listen_ip = match listen.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => bail!("capture requires an IPv4 listener, got {listen}"),
        };
        if listen.port() == 0 {
            bail!("capture requires a non-zero listener port, got {listen}");
        }
        if !listen_ip.is_unspecified() && listen_ip != gateway {
            bail!(
                "capture listener {listen} must bind 0.0.0.0 or the capture gateway {gateway} \
                 (DNAT sends captured traffic to {gateway})"
            );
        }

        Ok(CaptureConfig {
            interface: interface.to_string(),
            subnet: format!("{subnet_addr}/{prefix}"),
            gateway,
            listen,
        })
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn subnet(&self) -> &str {
        &self.subnet
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// DNAT destination: the gateway address and the transparent listener port.
    pub fn dnat_target(&self) -> String {
        format!("{}:{}", self.gateway, self.listen.port())
    }
}

fn validate_interface(interface: &str) -> Result<()> {
    if interface.is_empty() || interface.len() > 15 {
        bail!("capture.interface {interface:?}: expected 1-15 characters (Linux IFNAMSIZ)");
    }
    // Anything that could be read as an iptables option, a negation or a path
    // is rejected; iptables receives these values as separate argv entries,
    // but a leading '-' or a bare '!' would still change the rule's meaning.
    if interface.starts_with('-')
        || interface.contains('/')
        || interface.contains(char::is_whitespace)
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        bail!("capture.interface {interface:?}: not a valid interface name");
    }
    Ok(())
}

fn parse_subnet(value: &str) -> Result<(Ipv4Addr, u8)> {
    let (addr, prefix) = value
        .split_once('/')
        .with_context(|| format!("capture.subnet {value:?}: expected address/prefix"))?;
    let addr: Ipv4Addr = addr
        .parse()
        .with_context(|| format!("capture.subnet {value:?}: invalid IPv4 address"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("capture.subnet {value:?}: invalid prefix length"))?;
    if !(8..=32).contains(&prefix) {
        bail!("capture.subnet {value:?}: prefix length must be 8..=32");
    }
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    let bits = u32::from(addr);
    if bits & !mask != 0 {
        bail!(
            "capture.subnet {value:?}: host bits set; use {}/{prefix}",
            Ipv4Addr::from(bits & mask)
        );
    }
    Ok((addr, prefix))
}

fn in_subnet(network: Ipv4Addr, prefix: u8, ip: Ipv4Addr) -> bool {
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(network) & mask == u32::from(ip) & mask
}

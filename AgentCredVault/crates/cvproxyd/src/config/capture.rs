//! Capture deployment parameters: the raw bootstrap shape and the validated
//! form used by [`crate::capture`].
//!
//! Validation happens while the bootstrap configuration is resolved, so an
//! invalid interface/subnet/gateway/listen combination fails before any socket
//! is bound. The `capture` module consumes the validated type to build and
//! apply iptables rules; it does not validate deployment strings itself.
//!
//! The bootstrap shape is:
//!
//! * rules: `{ rules: [ { name, interface, subnet, mode, gateway?, ports?,
//!   skip_dest_cidrs? }, ... ] }`.
//!
//! `skip_dest_cidrs` lists IPv4 destinations that must keep their
//! original path instead of being redirected to the proxy. An empty list is
//! valid: every destination matching the rule is captured.
//!
//! The rules form is what bwrap (`redirect`) and gVisor (`dnat`) use. The
//! previous single-object form (`interface/subnet/gateway`) is not accepted;
//! a deployment upgrading to this build must move to `rules`.
//!
//! Interface names must be unique: capture chains are dispatched by
//! interface, and a shared chain would let one rule's `RETURN` skip another
//! rule's traffic.
//!
//! Proxy-path ACL exceptions are intentionally not part of cvproxyd anymore:
//! the formal deployment lets sandboxd's network policy allow the proxy
//! address/port, and cvproxyd only installs the NAT redirection rules.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// Deployment parameters for capture, as they appear in the bootstrap file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureFileConfig {
    #[serde(default)]
    pub rules: Vec<CaptureRuleConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureRuleConfig {
    pub name: String,
    pub interface: String,
    pub subnet: String,
    pub mode: CaptureModeFile,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default = "default_ports")]
    pub ports: Vec<u16>,
    /// Destinations that must not be captured.  An empty list means every
    /// destination matching this rule is captured.
    #[serde(default)]
    pub skip_dest_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CaptureModeFile {
    Redirect,
    Dnat,
}

fn default_ports() -> Vec<u16> {
    vec![443]
}

/// Validated capture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    Redirect,
    Dnat,
}

/// A validated capture rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRule {
    name: String,
    interface: String,
    subnet: String,
    network: Ipv4Cidr,
    mode: CaptureMode,
    gateway: Option<Ipv4Addr>,
    ports: Vec<u16>,
    skip_dest_cidrs: Vec<String>,
}

impl CaptureRule {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn subnet(&self) -> &str {
        &self.subnet
    }

    pub fn mode(&self) -> CaptureMode {
        self.mode
    }

    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn skip_dest_cidrs(&self) -> &[String] {
        &self.skip_dest_cidrs
    }
}

/// Validated capture configuration bound to one listen address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    listen: SocketAddr,
    rules: Vec<CaptureRule>,
}

impl CaptureConfig {
    /// Validate the bootstrap `capture` section against the transparent
    /// listener. Called while the configuration is resolved.
    pub(crate) fn from_file(file: CaptureFileConfig, listen: SocketAddr) -> Result<CaptureConfig> {
        if file.rules.is_empty() {
            bail!("capture.rules must not be empty");
        }
        let rules = file
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| CaptureRule::from_config(index, rule))
            .collect::<Result<Vec<_>>>()?;

        let mut names = HashSet::new();
        let mut interfaces = HashSet::new();
        let mut shapes = HashSet::new();
        for rule in &rules {
            if !names.insert(rule.name.clone()) {
                bail!("capture rule name {:?} is duplicated", rule.name);
            }
            // A single capture chain is dispatched by interface; two rules on
            // the same interface would share that chain and a RETURN in one
            // rule's skip set could bypass the other rule.
            if !interfaces.insert(rule.interface.clone()) {
                bail!(
                    "capture rule {:?} reuses interface {:?}",
                    rule.name,
                    rule.interface
                );
            }
            if !shapes.insert((
                rule.interface.clone(),
                rule.subnet.clone(),
                rule.ports.clone(),
            )) {
                bail!(
                    "capture rule {:?} duplicates another rule's interface/subnet/ports",
                    rule.name
                );
            }
        }

        validate_listen(listen, &rules)?;

        Ok(CaptureConfig { listen, rules })
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    pub fn rules(&self) -> &[CaptureRule] {
        &self.rules
    }
}

impl CaptureRule {
    fn from_config(index: usize, config: &CaptureRuleConfig) -> Result<CaptureRule> {
        let context = |field: &str, value: &str| {
            if config.name.trim().is_empty() {
                format!("capture.rules[{index}].{field} {value:?}")
            } else {
                format!(
                    "capture.rules[{index}] ({}): {field} {value:?}",
                    config.name
                )
            }
        };

        let name = validate_name(&config.name)
            .with_context(|| format!("capture.rules[{index}].name {:?}", config.name))?;
        let interface = validate_interface(&config.interface)
            .with_context(|| context("interface", &config.interface))?;
        let (subnet, network) =
            parse_subnet(&config.subnet, 8).with_context(|| context("subnet", &config.subnet))?;

        let (mode, gateway) = match config.mode {
            CaptureModeFile::Redirect => {
                if config.gateway.is_some() {
                    bail!(
                        "{}: gateway is not allowed for mode=redirect",
                        context("gateway", config.gateway.as_deref().unwrap_or(""))
                    );
                }
                (CaptureMode::Redirect, None)
            }
            CaptureModeFile::Dnat => {
                let raw = config.gateway.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "{}: gateway is required for mode=dnat",
                        context("gateway", "")
                    )
                })?;
                let gateway: Ipv4Addr = raw
                    .trim()
                    .parse()
                    .with_context(|| context("gateway", raw))?;
                if !network.contains(gateway) {
                    bail!(
                        "{}: gateway {gateway} is outside subnet {subnet}",
                        context("gateway", raw)
                    );
                }
                if network.prefix <= 30 {
                    if gateway == network.network() {
                        bail!(
                            "{}: gateway {gateway} is the subnet network address; use a usable host address",
                            context("gateway", raw)
                        );
                    }
                    if gateway == network.broadcast() {
                        bail!(
                            "{}: gateway {gateway} is the subnet broadcast address; use a usable host address",
                            context("gateway", raw)
                        );
                    }
                }
                (CaptureMode::Dnat, Some(gateway))
            }
        };

        let mut ports = config.ports.clone();
        if ports.is_empty() {
            bail!("{}: ports must not be empty", context("ports", ""));
        }
        ports.sort_unstable();
        ports.dedup();
        if ports.contains(&0) {
            bail!("{}: ports must be 1..=65535", context("ports", ""));
        }

        let mut skip_dest_cidrs = Vec::with_capacity(config.skip_dest_cidrs.len());
        for value in &config.skip_dest_cidrs {
            let (canonical, _) =
                parse_subnet(value, 1).with_context(|| context("skip_dest_cidrs", value))?;
            skip_dest_cidrs.push(canonical);
        }
        skip_dest_cidrs.sort();
        skip_dest_cidrs.dedup();

        Ok(CaptureRule {
            name,
            interface,
            subnet,
            network,
            mode,
            gateway,
            ports,
            skip_dest_cidrs,
        })
    }
}

fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        bail!("expected 1-64 characters");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("expected only ASCII letters, digits, '_' or '-'");
    }
    Ok(name.to_string())
}

fn validate_interface(interface: &str) -> Result<String> {
    let interface = interface.trim();
    if interface.is_empty() || interface.len() > 15 {
        bail!("expected 1-15 characters (Linux IFNAMSIZ)");
    }
    // iptables accepts a trailing '+' as an interface wildcard. Keep it only
    // as the final character; reject anything else that could be read as an
    // option, a negation or a path.
    let base = interface.strip_suffix('+').unwrap_or(interface);
    if base.is_empty() || base.contains('+') {
        bail!("'+' is only allowed once, as the final character");
    }
    if base.starts_with('-')
        || base.contains('/')
        || base.contains(char::is_whitespace)
        || !base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        bail!("not a valid interface name");
    }
    Ok(interface.to_string())
}

fn parse_subnet(value: &str, min_prefix: u8) -> Result<(String, Ipv4Cidr)> {
    let (addr, prefix) = value
        .split_once('/')
        .with_context(|| format!("{value:?}: expected address/prefix"))?;
    let addr: Ipv4Addr = addr
        .parse()
        .with_context(|| format!("{value:?}: invalid IPv4 address"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("{value:?}: invalid prefix length"))?;
    if !(min_prefix..=32).contains(&prefix) {
        bail!("{value:?}: prefix length must be {min_prefix}..=32");
    }
    let mask = prefix_mask(prefix);
    let bits = u32::from(addr);
    if bits & !mask != 0 {
        bail!(
            "{value:?}: host bits set; use {}/{prefix}",
            Ipv4Addr::from(bits & mask)
        );
    }
    let network = Ipv4Cidr { addr, prefix };
    Ok((
        format!("{}/{}", Ipv4Addr::from(bits & mask), prefix),
        network,
    ))
}

fn validate_listen(listen: SocketAddr, rules: &[CaptureRule]) -> Result<()> {
    let listen_ip = match listen.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => bail!("capture requires an IPv4 listener, got {listen}"),
    };
    if listen.port() == 0 {
        bail!("capture requires a non-zero listener port, got {listen}");
    }

    let has_redirect = rules.iter().any(|rule| rule.mode == CaptureMode::Redirect);
    if has_redirect {
        if !listen_ip.is_unspecified() {
            bail!(
                "capture listener {listen} must bind 0.0.0.0 when a redirect rule exists \
                 (REDIRECT targets each sandbox's veth gateway)"
            );
        }
        return Ok(());
    }

    let mut gateways: Vec<Ipv4Addr> = rules.iter().filter_map(|rule| rule.gateway).collect();
    gateways.sort_unstable();
    gateways.dedup();
    if !listen_ip.is_unspecified() && !gateways.contains(&listen_ip) {
        bail!("capture listener {listen} must bind 0.0.0.0 or a rule gateway");
    }
    if !listen_ip.is_unspecified() && gateways.len() > 1 {
        bail!("capture listener {listen} cannot serve multiple DNAT gateways; bind 0.0.0.0");
    }
    Ok(())
}

/// Minimal IPv4 CIDR used for validation. Keeping it local avoids a dependency
/// for the single `contains` operation the capture configuration needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv4Cidr {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix);
        u32::from(self.addr) & mask == u32::from(ip) & mask
    }

    fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & prefix_mask(self.prefix))
    }

    fn broadcast(self) -> Ipv4Addr {
        let mask = prefix_mask(self.prefix);
        Ipv4Addr::from((u32::from(self.addr) & mask) | !mask)
    }
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen() -> SocketAddr {
        "0.0.0.0:4100".parse().unwrap()
    }

    fn rules(json: &str) -> CaptureFileConfig {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn old_single_object_shape_is_rejected() {
        let err = serde_json::from_str::<CaptureFileConfig>(
            r#"{"interface":"cni-conch0","subnet":"10.12.0.0/20","gateway":"10.12.0.1"}"#,
        )
        .expect_err("the pre-rules shape must not be accepted");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn bwrap_and_gvisor_rules_validate() {
        let config = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"bwrap","interface":"jwbH+","subnet":"100.64.0.0/10","mode":"redirect","ports":[443]},
                    {"name":"gvisor","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","ports":[443]}
                ]}"#,
            ),
            listen(),
        )
        .unwrap();
        assert_eq!(config.rules().len(), 2);
        assert_eq!(config.rules()[0].interface(), "jwbH+");
        assert_eq!(
            config.rules()[1].gateway(),
            Some("10.88.0.1".parse().unwrap())
        );
    }

    #[test]
    fn redirect_rejects_gateway() {
        let err = CaptureConfig::from_file(
            rules(r#"{"rules":[{"name":"b","interface":"jwbH+","subnet":"100.64.0.0/10","mode":"redirect","gateway":"100.64.0.1"}]}"#),
            listen(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("gateway is not allowed"));
    }

    #[test]
    fn dnat_requires_gateway_inside_subnet() {
        let err = CaptureConfig::from_file(
            rules(r#"{"rules":[{"name":"g","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.99.0.1"}]}"#),
            listen(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("outside subnet"));
    }

    #[test]
    fn redirect_requires_unspecified_listen() {
        let err = CaptureConfig::from_file(
            rules(r#"{"rules":[{"name":"b","interface":"jwbH+","subnet":"100.64.0.0/10","mode":"redirect"}]}"#),
            "10.88.0.1:4100".parse().unwrap(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("must bind 0.0.0.0"));
    }

    #[test]
    fn empty_rules_are_rejected() {
        let err = CaptureConfig::from_file(rules(r#"{"rules":[]}"#), listen()).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let err = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"same","interface":"a","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1"},
                    {"name":"same","interface":"b","subnet":"10.89.0.0/22","mode":"dnat","gateway":"10.89.0.1"}
                ]}"#,
            ),
            listen(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicated"));
    }

    #[test]
    fn duplicate_interfaces_are_rejected() {
        let err = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"one","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","ports":[443]},
                    {"name":"two","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"redirect","ports":[443]}
                ]}"#,
            ),
            listen(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("reuses interface"));
    }

    #[test]
    fn skip_dest_cidrs_are_canonicalized_and_deduplicated() {
        let config = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"gvisor","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","skip_dest_cidrs":["192.168.0.0/16","10.0.0.0/8","10.0.0.0/8"]}
                ]}"#,
            ),
            listen(),
        )
        .unwrap();
        assert_eq!(
            config.rules()[0].skip_dest_cidrs(),
            &["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]
        );
    }

    #[test]
    fn skip_dest_cidrs_accept_short_prefixes() {
        // The ACL drops multicast/reserved destinations with /4 rules; the skip
        // list mirrors them so DNAT never hides those addresses from the ACL.
        let config = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"gvisor","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","skip_dest_cidrs":["224.0.0.0/4","240.0.0.0/4"]}
                ]}"#,
            ),
            listen(),
        )
        .unwrap();
        assert_eq!(
            config.rules()[0].skip_dest_cidrs(),
            &["224.0.0.0/4".to_string(), "240.0.0.0/4".to_string()]
        );
    }

    #[test]
    fn subnet_still_requires_a_prefix_of_at_least_eight() {
        let err = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"gvisor","interface":"sandbox0","subnet":"10.0.0.0/4","mode":"dnat","gateway":"10.0.0.1"}
                ]}"#,
            ),
            listen(),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("prefix length must be 8..=32"));
    }

    #[test]
    fn invalid_skip_destination_cidr_is_rejected() {
        let err = CaptureConfig::from_file(
            rules(
                r#"{"rules":[
                    {"name":"gvisor","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","skip_dest_cidrs":["10.1.2.3/8"]}
                ]}"#,
            ),
            listen(),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("host bits set"));
    }

    fn dnat_gateway(subnet: &str, gateway: &str) -> Result<CaptureConfig> {
        CaptureConfig::from_file(
            rules(&format!(
                r#"{{"rules":[{{"name":"g","interface":"sandbox0","subnet":"{subnet}","mode":"dnat","gateway":"{gateway}","ports":[443]}}]}}"#
            )),
            listen(),
        )
    }

    #[test]
    fn dnat_gateway_rejects_network_and_broadcast_addresses() {
        for (subnet, gateway, expected) in [
            ("10.88.0.0/22", "10.88.0.0", "subnet network address"),
            ("10.88.0.0/22", "10.88.3.255", "subnet broadcast address"),
            ("10.0.0.0/8", "10.0.0.0", "subnet network address"),
            ("10.0.0.0/8", "10.255.255.255", "subnet broadcast address"),
            ("10.88.0.0/30", "10.88.0.0", "subnet network address"),
            ("10.88.0.0/30", "10.88.0.3", "subnet broadcast address"),
        ] {
            let err = dnat_gateway(subnet, gateway).expect_err("reserved gateway must fail");
            assert!(err.to_string().contains(expected), "{err:#}");
        }

        // A host address in the same subnet is still accepted.
        for gateway in ["10.88.0.1", "10.88.1.1", "10.88.3.254"] {
            dnat_gateway("10.88.0.0/22", gateway).expect("usable gateway");
        }
        for gateway in ["10.88.0.1", "10.88.0.2"] {
            dnat_gateway("10.88.0.0/30", gateway).expect("usable gateway");
        }

        // Values outside the subnet still take the existing outside-subnet path.
        let err = dnat_gateway("10.88.0.0/22", "10.88.255.255").unwrap_err();
        assert!(err.to_string().contains("outside subnet"), "{err:#}");

        // RFC 3021 /31 endpoints remain usable host addresses.
        for gateway in ["10.88.0.0", "10.88.0.1"] {
            dnat_gateway("10.88.0.0/31", gateway).expect("/31 endpoint");
        }
    }
}

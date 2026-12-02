//! Netfilter capture rules owned by the daemon (design §4.2.1).
//!
//! The daemon installs exactly one rule: a DNAT in the dedicated
//! `CREDSVAULT_PREROUTING` chain, jumped to from the top of `nat PREROUTING`.
//! Forwarding, host input filtering and source NAT stay with whatever already
//! owns the bridge (libvirt, a CNI, or the operator); the daemon only redirects
//! the traffic it needs to see. A repeated install leaves the same rule and
//! does not flush a chain that already matches.
//!
//! Lifecycle: installation is part of daemon startup and an installation error
//! refuses startup. Rules are removed when the daemon exits: graceful
//! shutdown removes them itself, and the process reaper (`cvproxyd-supervisor`
//! or systemd `ExecStopPost`) removes them after a hard kill. `uninstall` is
//! therefore a safety net for leftover rules, not the only removal path.
//!
//! This is deliberately fail-open while the daemon is down: captured traffic
//! goes direct instead of being black-holed. Deployments should restart the
//! daemon promptly; a long outage means the capture scope is not proxied.
//!
//! Uninstall also removes the `CREDSVAULT_FORWARD` / `INPUT` / `POSTROUTING`
//! chains left by earlier full-profile builds.
//!
//! V1 covers IPv4 TCP/443 only, matching the design's capture boundary.
//!
//! The validated deployment parameters live in `config::capture`; this module
//! plans and applies the rules from them. It does not parse deployment strings.

use std::process::{Command, Output};

use anyhow::{bail, Context, Result};

use crate::config::CaptureConfig;

pub const CHAIN_PREROUTING: &str = "CREDSVAULT_PREROUTING";
pub const CHAIN_FORWARD: &str = "CREDSVAULT_FORWARD";
pub const CHAIN_INPUT: &str = "CREDSVAULT_INPUT";
pub const CHAIN_POSTROUTING: &str = "CREDSVAULT_POSTROUTING";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub table: &'static str,
    pub chain: &'static str,
    pub spec: Vec<String>,
}

impl Rule {
    fn new(table: &'static str, chain: &'static str, spec: Vec<&str>) -> Rule {
        Rule {
            table,
            chain,
            spec: spec.into_iter().map(str::to_string).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jump {
    pub table: &'static str,
    pub parent: &'static str,
    pub chain: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub chains: Vec<(&'static str, &'static str)>,
    pub rules: Vec<Rule>,
    pub jumps: Vec<Jump>,
}

/// The subset of `iptables` the capture lifecycle needs. A fake implementation
/// keeps the rule planning testable without root or a real netfilter.
pub trait Firewall {
    /// Confirms the tool is usable (present, privileged, table readable).
    fn probe(&self) -> Result<()>;
    /// Runs a mutating command and fails on a non-zero exit.
    fn exec(&self, table: &str, args: &[&str]) -> Result<()>;
    /// Whether the exact rule/chain named by `args` exists.
    fn has_rule(&self, table: &str, args: &[&str]) -> Result<bool>;
    fn has_chain(&self, table: &str, chain: &str) -> Result<bool>;
}

/// `iptables` with the xtables lock held for a bounded wait.
pub struct Iptables;

impl Iptables {
    fn output(&self, table: &str, args: &[&str]) -> Result<Output> {
        Command::new("iptables")
            .arg("-w")
            .arg("-t")
            .arg(table)
            .args(args)
            .output()
            .context("run iptables")
    }
}

impl Firewall for Iptables {
    fn probe(&self) -> Result<()> {
        let out = self.output("filter", &["-S"])?;
        if !out.status.success() {
            bail!(
                "iptables is not usable: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn exec(&self, table: &str, args: &[&str]) -> Result<()> {
        let out = self.output(table, args)?;
        if !out.status.success() {
            bail!(
                "iptables -t {table} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn has_rule(&self, table: &str, args: &[&str]) -> Result<bool> {
        let out = self.output(table, args)?;
        match out.status.code() {
            Some(0) => Ok(true),
            // iptables exits 1 for "no such rule/chain"; anything else
            // (permission, lock timeout, bad syntax) must not be mistaken for
            // "absent", or a failed install could look idempotent.
            Some(1) => Ok(false),
            _ => bail!(
                "iptables -t {table} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        }
    }

    fn has_chain(&self, table: &str, chain: &str) -> Result<bool> {
        self.has_rule(table, &["-S", chain])
    }
}

/// The single rule this deployment needs: redirect TCP/443 from the bridge to
/// the transparent listener. Everything else about the bridge (forwarding, host
/// access, source NAT) remains owned by libvirt, the CNI, or the operator.
fn plan(cfg: &CaptureConfig) -> Plan {
    let iface = cfg.interface().to_string();
    let subnet = cfg.subnet().to_string();
    let dnat = cfg.dnat_target();

    Plan {
        chains: vec![("nat", CHAIN_PREROUTING)],
        rules: vec![Rule::new(
            "nat",
            CHAIN_PREROUTING,
            vec![
                "-i",
                &iface,
                "-s",
                &subnet,
                "-p",
                "tcp",
                "--dport",
                "443",
                "-j",
                "DNAT",
                "--to-destination",
                &dnat,
            ],
        )],
        jumps: vec![Jump {
            table: "nat",
            parent: "PREROUTING",
            chain: CHAIN_PREROUTING,
        }],
    }
}

/// Installs or refreshes the capture rules. Idempotent: a second run leaves an
/// identical chain set and does not flush chains whose rules already match.
pub fn install(cfg: &CaptureConfig, fw: &dyn Firewall) -> Result<()> {
    let planned = plan(cfg);
    fw.probe()?;

    for (table, chain) in &planned.chains {
        if !fw.has_chain(table, chain)? {
            fw.exec(table, &["-N", chain])
                .with_context(|| format!("create chain {chain}"))?;
        }
    }

    for (table, chain) in &planned.chains {
        let wanted: Vec<&Rule> = planned
            .rules
            .iter()
            .filter(|r| r.table == *table && r.chain == *chain)
            .collect();
        let mut missing = false;
        for rule in &wanted {
            if !has_spec(fw, rule.table, rule.chain, &rule.spec)? {
                missing = true;
                break;
            }
        }
        if missing {
            fw.exec(table, &["-F", chain])
                .with_context(|| format!("flush chain {chain}"))?;
            for rule in &wanted {
                let mut args = vec!["-A", chain];
                args.extend(rule.spec.iter().map(String::as_str));
                fw.exec(table, &args)
                    .with_context(|| format!("append to {chain}"))?;
            }
        }
        // Verify the final state even when nothing had to change.
        for rule in &wanted {
            if !has_spec(fw, rule.table, rule.chain, &rule.spec)? {
                bail!("rule did not install in {chain}: {}", rule.spec.join(" "));
            }
        }
    }

    for jump in &planned.jumps {
        // Re-assert precedence: an earlier deployment or another tool may have
        // inserted a matching rule above ours. Deleting only the jump while
        // the chain keeps its rules leaves no window in which captured
        // traffic is handled by an empty chain.
        loop {
            if !fw.has_rule(jump.table, &["-C", jump.parent, "-j", jump.chain])? {
                break;
            }
            fw.exec(jump.table, &["-D", jump.parent, "-j", jump.chain])
                .with_context(|| format!("remove old jump {} -> {}", jump.parent, jump.chain))?;
        }
        fw.exec(jump.table, &["-I", jump.parent, "1", "-j", jump.chain])
            .with_context(|| format!("insert jump {} -> {}", jump.parent, jump.chain))?;
        if !fw.has_rule(jump.table, &["-C", jump.parent, "-j", jump.chain])? {
            bail!("jump did not install: {} -> {}", jump.parent, jump.chain);
        }
    }
    Ok(())
}

/// Removes every capture chain and jump, including the `CREDSVAULT_FORWARD` /
/// `INPUT` / `POSTROUTING` chains left by earlier full-profile builds.
/// Idempotent. Used by the daemon's exit path, by the process reaper after an
/// abnormal exit, and by the explicit `uninstall-capture` command.
pub fn uninstall(fw: &dyn Firewall) -> Result<()> {
    fw.probe()?;
    let jumps = [
        ("nat", "PREROUTING", CHAIN_PREROUTING),
        ("filter", "FORWARD", CHAIN_FORWARD),
        ("filter", "INPUT", CHAIN_INPUT),
        ("nat", "POSTROUTING", CHAIN_POSTROUTING),
    ];
    for (table, parent, chain) in jumps {
        loop {
            if !fw.has_rule(table, &["-C", parent, "-j", chain])? {
                break;
            }
            fw.exec(table, &["-D", parent, "-j", chain])
                .with_context(|| format!("remove jump {parent} -> {chain}"))?;
        }
    }
    let chains = [
        ("nat", CHAIN_PREROUTING),
        ("filter", CHAIN_FORWARD),
        ("filter", CHAIN_INPUT),
        ("nat", CHAIN_POSTROUTING),
    ];
    for (table, chain) in chains {
        if !fw.has_chain(table, chain)? {
            continue;
        }
        // A chain that still has references cannot be deleted; the jump
        // removal above covers ours. Flushing first makes the intent explicit.
        fw.exec(table, &["-F", chain])
            .with_context(|| format!("flush chain {chain}"))?;
        fw.exec(table, &["-X", chain])
            .with_context(|| format!("delete chain {chain}"))?;
    }
    Ok(())
}

fn has_spec(fw: &dyn Firewall, table: &str, chain: &str, spec: &[String]) -> Result<bool> {
    let mut args = vec!["-C", chain];
    args.extend(spec.iter().map(String::as_str));
    fw.has_rule(table, &args)
}

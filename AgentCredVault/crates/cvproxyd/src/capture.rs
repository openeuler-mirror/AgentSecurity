//! Netfilter capture rules owned by the daemon (design §4.2.1).
//!
//! The daemon installs its rules in the dedicated `CREDSVAULT_PREROUTING`
//! chain, jumped to from the top of `nat PREROUTING`. The validated
//! deployment parameters live in `config::capture`; this module plans and
//! applies the rules from them.
//!
//! Rules are built from the `capture.rules` entries:
//!
//! * bwrap/Conch-style `redirect`: `REDIRECT --to-ports <listen>` matching the
//!   incoming veth gateway;
//! * gVisor-style `dnat`: `DNAT --to-destination <gateway>:<listen>`.
//!
//! The sandbox ACL policy is responsible for allowing the proxy address/port;
//! cvproxyd does not install INPUT/OUTPUT exceptions.
//!
//! Install is clean-before-install: every run first removes the `CREDSVAULT_*`
//! chains and jumps (idempotent uninstall), then builds the desired state. This
//! is what makes a changed `capture.rules` take effect without trying to tell
//! old rules from new ones. A cleanup failure refuses startup.
//!
//! Lifecycle: installation is part of daemon startup and an installation error
//! refuses startup. Rules are removed when the daemon exits: graceful shutdown
//! removes them itself, and the process reaper (`cvproxyd-supervisor` or
//! systemd `ExecStopPost`) removes them after a hard kill. `uninstall` is
//! therefore a safety net for leftover rules, not the only removal path.
//!
//! This is deliberately fail-open while the daemon is down: captured traffic
//! goes direct instead of being black-holed. Deployments should restart the
//! daemon promptly; a long outage means the capture scope is not proxied.
//!
//! Uninstall removes exactly the chain and jump created by `install`.
//!
//! V1 covers IPv4 TCP only, matching the design's capture boundary; the port
//! set defaults to 443 and is configurable per rule.

use std::fs::{File, OpenOptions};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::{bail, Context, Result};

use crate::config::{CaptureConfig, CaptureMode, CaptureRule};

pub const CHAIN_PREROUTING: &str = "CREDSVAULT_PREROUTING";

/// `multiport` accepts at most 15 ports per match; larger lists are split
/// across rules in the same chain.
const MULTIPORT_MAX: usize = 15;

/// Serializes install/uninstall across processes (daemon, `uninstall-capture`,
/// and the reaper). The lock is released when the file is closed.
pub struct CaptureLock {
    _file: File,
}

pub fn lock() -> Result<CaptureLock> {
    const PATH: &str = "/run/credsvault/capture.lock";
    let path = Path::new(PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .with_context(|| format!("open {PATH}"))?;
    // Blocking lock: a starting daemon waits for a previous instance (or a
    // running uninstall) instead of racing it.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("flock {PATH}"));
    }
    Ok(CaptureLock { _file: file })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub table: &'static str,
    pub chain: &'static str,
    pub spec: Vec<String>,
}

impl Rule {
    fn new(table: &'static str, chain: &'static str, spec: Vec<String>) -> Rule {
        Rule {
            table,
            chain,
            spec,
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

fn plan(cfg: &CaptureConfig) -> Plan {
    let listen_port = cfg.listen().port().to_string();
    let mut rules = Vec::new();

    for rule in cfg.rules() {
        for chunk in rule.ports().chunks(MULTIPORT_MAX) {
            rules.push(Rule::new(
                "nat",
                CHAIN_PREROUTING,
                nat_spec(rule, chunk, &listen_port),
            ));
        }
    }

    Plan {
        chains: vec![("nat", CHAIN_PREROUTING)],
        rules,
        jumps: vec![Jump {
            table: "nat",
            parent: "PREROUTING",
            chain: CHAIN_PREROUTING,
        }],
    }
}

fn nat_spec(rule: &CaptureRule, ports: &[u16], listen_port: &str) -> Vec<String> {
    let mut spec = vec![
        "-i".to_string(),
        rule.interface().to_string(),
        "-s".to_string(),
        rule.subnet().to_string(),
        "-p".to_string(),
        "tcp".to_string(),
        "-m".to_string(),
        "multiport".to_string(),
        "--dports".to_string(),
        ports_arg(ports),
        "-m".to_string(),
        "comment".to_string(),
        "--comment".to_string(),
        format!("credsvault:{}", rule.name()),
    ];
    match rule.mode() {
        CaptureMode::Redirect => spec.extend(
            ["-j", "REDIRECT", "--to-ports", listen_port]
                .into_iter()
                .map(str::to_string),
        ),
        CaptureMode::Dnat => {
            let gateway: Ipv4Addr = rule
                .gateway()
                .expect("validated dnat rule has a gateway");
            spec.extend(
                [
                    "-j".to_string(),
                    "DNAT".to_string(),
                    "--to-destination".to_string(),
                    format!("{gateway}:{listen_port}"),
                ],
            );
        }
    }
    spec
}

fn ports_arg(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Installs or refreshes the capture rules. Clean-before-install: the owned
/// chains and jumps are removed first, so a changed rule set does not leave
/// stale rules behind. Idempotent for an unchanged rule set.
pub fn install(cfg: &CaptureConfig, fw: &dyn Firewall) -> Result<()> {
    let planned = plan(cfg);
    fw.probe()?;

    // CV-09: a failure here means we cannot establish a known-clean starting
    // point, so refuse startup rather than layer rules on unknown state.
    uninstall(fw).context("clean existing capture rules before install")?;

    for (table, chain) in &planned.chains {
        fw.exec(table, &["-N", chain])
            .with_context(|| format!("create chain {chain}"))?;
    }

    for rule in &planned.rules {
        let mut args = vec!["-A", rule.chain];
        args.extend(rule.spec.iter().map(String::as_str));
        fw.exec(rule.table, &args)
            .with_context(|| format!("append to {}", rule.chain))?;
        // Verify the final state even though we just appended it: a rule can
        // be normalized differently by the kernel and silently not match.
        if !has_spec(fw, rule.table, rule.chain, &rule.spec)? {
            bail!("rule did not install in {}: {}", rule.chain, rule.spec.join(" "));
        }
    }

    for jump in &planned.jumps {
        // The chain is freshly created and only we jump to it, so there is no
        // old jump to delete at this point. Insert at the top so no earlier
        // rule can handle captured traffic first.
        fw.exec(jump.table, &["-I", jump.parent, "1", "-j", jump.chain])
            .with_context(|| format!("insert jump {} -> {}", jump.parent, jump.chain))?;
        if !fw.has_rule(jump.table, &["-C", jump.parent, "-j", jump.chain])? {
            bail!("jump did not install: {} -> {}", jump.parent, jump.chain);
        }
    }
    Ok(())
}

/// Removes exactly the capture chain and jump created by [`install`].
/// Idempotent. Used by the daemon's exit path, by the process reaper after an
/// abnormal exit, and by the explicit `uninstall-capture` command.
pub fn uninstall(fw: &dyn Firewall) -> Result<()> {
    fw.probe()?;
    let jumps = [("nat", "PREROUTING", CHAIN_PREROUTING)];
    for (table, parent, chain) in jumps {
        // `iptables -C <parent> -j <missing-chain>` exits 2, not 1, so probing
        // the jump first would turn a harmless "already uninstalled" into an
        // error. A missing chain cannot have a jump; skip it.
        if !fw.has_chain(table, chain)? {
            continue;
        }
        loop {
            if !fw.has_rule(table, &["-C", parent, "-j", chain])? {
                break;
            }
            fw.exec(table, &["-D", parent, "-j", chain])
                .with_context(|| format!("remove jump {parent} -> {chain}"))?;
        }
    }
    let chains = [("nat", CHAIN_PREROUTING)];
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;

    use super::*;
    use crate::config::CaptureFileConfig;

    fn config(json: &str) -> CaptureConfig {
        let file: CaptureFileConfig = serde_json::from_str(json).unwrap();
        CaptureConfig::from_file(file, "0.0.0.0:4100".parse().unwrap()).unwrap()
    }

    fn bwrap_gvisor() -> CaptureConfig {
        config(
            r#"{"rules":[
                {"name":"bwrap","interface":"jwbH+","subnet":"100.64.0.0/10","mode":"redirect","ports":[443]},
                {"name":"gvisor","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","ports":[443]}
            ]}"#,
        )
    }

    #[derive(Default)]
    struct FakeState {
        chains: HashSet<(String, String)>,
        rules: HashSet<(String, String, String)>,
        log: Vec<String>,
    }

    #[derive(Default)]
    struct FakeFirewall {
        state: Mutex<FakeState>,
    }

    impl FakeFirewall {
        fn seed(&self, table: &str, chain: &str, spec: &[&str]) {
            let mut state = self.state.lock().unwrap();
            state.chains.insert((table.to_string(), chain.to_string()));
            state
                .rules
                .insert((table.to_string(), chain.to_string(), spec.join(" ")));
        }

        fn has(&self, table: &str, chain: &str, spec: &[&str]) -> bool {
            self.state
                .lock()
                .unwrap()
                .rules
                .contains(&(table.to_string(), chain.to_string(), spec.join(" ")))
        }
    }

    impl Firewall for FakeFirewall {
        fn probe(&self) -> Result<()> {
            Ok(())
        }

        fn exec(&self, table: &str, args: &[&str]) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            state.log.push(format!("{table} {}", args.join(" ")));
            match args.first().copied() {
                Some("-N") => {
                    state
                        .chains
                        .insert((table.to_string(), args[1].to_string()));
                }
                Some("-F") => {
                    let chain = args[1].to_string();
                    state
                        .rules
                        .retain(|(t, c, _)| !(t == table && c == &chain));
                }
                Some("-X") => {
                    let chain = args[1].to_string();
                    state
                        .chains
                        .remove(&(table.to_string(), chain.clone()));
                    state
                        .rules
                        .retain(|(t, c, _)| !(t == table && c == &chain));
                }
                Some("-A") => {
                    let chain = args[1].to_string();
                    state.chains.insert((table.to_string(), chain.clone()));
                    state.rules.insert((
                        table.to_string(),
                        chain,
                        args[2..].join(" "),
                    ));
                }
                Some("-I") => {
                    // `-I parent 1 -j chain`
                    let parent = args[1].to_string();
                    let chain = args[4].to_string();
                    state.chains.insert((table.to_string(), chain.clone()));
                    state.rules.insert((
                        table.to_string(),
                        parent,
                        format!("-j {chain}"),
                    ));
                }
                Some("-D") => {
                    let parent = args[1].to_string();
                    let spec = args[2..].join(" ");
                    state
                        .rules
                        .remove(&(table.to_string(), parent, spec));
                }
                _ => {}
            }
            Ok(())
        }

        fn has_rule(&self, table: &str, args: &[&str]) -> Result<bool> {
            let state = self.state.lock().unwrap();
            if args.first() == Some(&"-C") {
                let chain = args[1];
                let spec = args[2..].join(" ");
                return Ok(state
                    .rules
                    .contains(&(table.to_string(), chain.to_string(), spec)));
            }
            Ok(state
                .chains
                .contains(&(table.to_string(), args.get(1).copied().unwrap_or("").to_string())))
        }

        fn has_chain(&self, table: &str, chain: &str) -> Result<bool> {
            Ok(self
                .state
                .lock()
                .unwrap()
                .chains
                .contains(&(table.to_string(), chain.to_string())))
        }
    }

    #[test]
    fn plan_covers_redirect_and_dnat() {
        let planned = plan(&bwrap_gvisor());
        assert_eq!(planned.chains, vec![("nat", CHAIN_PREROUTING)]);
        assert_eq!(planned.rules.len(), 2);

        let bwrap = &planned.rules[0];
        assert_eq!(bwrap.table, "nat");
        assert_eq!(bwrap.chain, CHAIN_PREROUTING);
        assert_eq!(
            bwrap.spec.join(" "),
            "-i jwbH+ -s 100.64.0.0/10 -p tcp -m multiport --dports 443 \
             -m comment --comment credsvault:bwrap -j REDIRECT --to-ports 4100"
        );

        let gvisor = &planned.rules[1];
        assert!(gvisor
            .spec
            .join(" ")
            .ends_with("-j DNAT --to-destination 10.88.0.1:4100"));
    }

    #[test]
    fn plan_splits_large_port_lists() {
        let file: CaptureFileConfig = serde_json::from_str(
            r#"{"rules":[{"name":"many","interface":"sandbox0","subnet":"10.88.0.0/22","mode":"dnat","gateway":"10.88.0.1","ports":[443,8443,9443,10443,11443,12443,13443,14443,15443,16443,17443,18443,19443,20443,21443,22443,23443]}]}"#,
        )
        .unwrap();
        // The config type owns the validated rules; planning sees the sorted,
        // deduplicated list.
        let planned = plan(&CaptureConfig::from_file(
            file,
            "0.0.0.0:4100".parse().unwrap(),
        )
        .unwrap());
        assert_eq!(planned.rules.len(), 2);
        let first = planned.rules[0].spec.join(" ");
        let second = planned.rules[1].spec.join(" ");
        assert_eq!(first.matches(',').count() + 1, 15);
        assert_eq!(second.matches(',').count() + 1, 2);
    }

    #[test]
    fn install_is_clean_then_install_and_idempotent() {
        let fw = FakeFirewall::default();
        fw.seed(
            "nat",
            CHAIN_PREROUTING,
            &["-i", "stale0", "-j", "REDIRECT", "--to-ports", "9999"],
        );
        fw.seed("nat", "PREROUTING", &["-j", CHAIN_PREROUTING]);

        install(&bwrap_gvisor(), &fw).unwrap();
        assert!(!fw.has(
            "nat",
            CHAIN_PREROUTING,
            &["-i", "stale0", "-j", "REDIRECT", "--to-ports", "9999"]
        ));
        assert!(fw.has(
            "nat",
            CHAIN_PREROUTING,
            &[
                "-i", "jwbH+", "-s", "100.64.0.0/10", "-p", "tcp", "-m",
                "multiport", "--dports", "443", "-m", "comment", "--comment",
                "credsvault:bwrap", "-j", "REDIRECT", "--to-ports", "4100"
            ]
        ));
        assert!(fw.has("nat", "PREROUTING", &["-j", CHAIN_PREROUTING]));

        // A second install starts from clean state and converges to the same
        // rules.
        install(&bwrap_gvisor(), &fw).unwrap();
        assert!(fw.has("nat", "PREROUTING", &["-j", CHAIN_PREROUTING]));
    }

    #[test]
    fn uninstall_is_idempotent_on_empty_and_repeated_state() {
        let fw = FakeFirewall::default();
        uninstall(&fw).unwrap();
        uninstall(&fw).unwrap();

        install(&bwrap_gvisor(), &fw).unwrap();
        uninstall(&fw).unwrap();
        uninstall(&fw).unwrap();
        assert!(!fw.has("nat", "PREROUTING", &["-j", CHAIN_PREROUTING]));
    }

    #[test]
    fn install_failure_after_cleanup_leaves_no_jump() {
        // A fake whose append fails after the chain/jump cleanup: startup must
        // fail, and the fail-open property comes from having no jump.
        struct Failing(FakeFirewall);
        impl Firewall for Failing {
            fn probe(&self) -> Result<()> {
                self.0.probe()
            }
            fn exec(&self, table: &str, args: &[&str]) -> Result<()> {
                if args.first() == Some(&"-A") {
                    bail!("injected append failure");
                }
                self.0.exec(table, args)
            }
            fn has_rule(&self, table: &str, args: &[&str]) -> Result<bool> {
                self.0.has_rule(table, args)
            }
            fn has_chain(&self, table: &str, chain: &str) -> Result<bool> {
                self.0.has_chain(table, chain)
            }
        }
        let fw = Failing(FakeFirewall::default());
        assert!(install(&bwrap_gvisor(), &fw).is_err());
        assert!(!fw.has_chain("nat", "PREROUTING").unwrap());
        assert!(!fw.has_rule("nat", &["-C", "PREROUTING", "-j", CHAIN_PREROUTING]).unwrap());
    }
}

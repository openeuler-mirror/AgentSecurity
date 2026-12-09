//! `cvctl`: the management-plane CLI plus offline CA generation.
//!
//! Management commands contain no proxy logic and never touch persistent
//! state: each is one or more HTTP/1.1 requests with a JSON body sent to
//! `cvproxyd` over `mgmt.sock`. `credential import` issues one add request per
//! missing seed entry; every other management command is a single request.
//!
//! `cvctl ca` is an offline operation: if `ca.key` does not exist it generates
//! the CA key pair and certificate in memory; if it exists it re-wraps that key
//! under fresh shards. It never contacts the daemon.
//!
//! No environment variable and no configuration file decide anything:
//! `--mgmt-socket` comes from the command line or its built-in default.

mod wire;

use std::collections::HashSet;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use ca_key::{CaOutcome, Curve, GenerateOptions};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{json, Map, Value};

const DEFAULT_MGMT_SOCKET: &str = "/run/credsvault/mgmt.sock";

#[derive(Parser)]
#[command(name = "cvctl", version, about = "credential-isolation management CLI")]
struct Cli {
    /// cvproxyd management socket.
    #[arg(long, global = true, default_value = DEFAULT_MGMT_SOCKET)]
    mgmt_socket: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show daemon health, including the bound transparent-capture listener
    Health,
    /// Manage credential objects (`data/<fake_cred>`)
    Credential {
        #[command(subcommand)]
        command: CredentialCmd,
    },
    /// Reload the daemon configuration and every credential, report violations
    Validate,
    /// Print a structural snapshot of the daemon configuration and credentials
    Dump(DumpArgs),
    /// Generate the MITM CA if absent, or re-wrap an existing one (offline)
    Ca(CaArgs),
}

#[derive(Args)]
struct CaArgs {
    /// Directory for ca.key, ca.crt, ca.pem and 1.bin
    #[arg(long, default_value = "/etc/credsvault/tls")]
    out_dir: PathBuf,
    /// Common name for a newly generated CA (ignored when re-wrapping)
    #[arg(long)]
    cn: Option<String>,
    /// Validity in days for a newly generated CA (ignored when re-wrapping)
    #[arg(long)]
    days: Option<u32>,
    /// Curve for a newly generated CA (ignored when re-wrapping)
    #[arg(long, value_parser = ["P-256", "P-384"])]
    curve: Option<String>,
    /// Reuse the existing CA private key and refresh its shards (required when
    /// ca.key exists); also allows replacing partial output
    #[arg(long = "oldkey", conflicts_with = "new_key")]
    old_key: bool,
    /// Force a new CA key pair and certificate, replacing the existing CA
    /// (agents must be given the new ca.pem); conflicts with --oldkey
    #[arg(long = "newkey")]
    new_key: bool,
}

#[derive(Subcommand)]
enum CredentialCmd {
    Add(CredentialAddArgs),
    Update(CredentialUpdateArgs),
    Remove {
        #[arg(long)]
        fake_cred: String,
    },
    /// Import credentials from a seed file, adding only names that do not exist
    Import(ImportArgs),
}

#[derive(Args)]
struct CredentialAddArgs {
    #[arg(long)]
    name: String,
    /// Only `https` is accepted in V1.
    #[arg(long = "type", default_value = "https", value_parser = ["https"])]
    kind: String,
    #[arg(long)]
    user_id: String,
    #[arg(long)]
    user_name: String,
    /// Repeatable target host (domain or IP, no port).
    #[arg(long = "allow-host")]
    allow_host: Vec<String>,
    /// Explicit fakecred; the daemon allocates one when omitted.
    #[arg(long)]
    fake_cred: Option<String>,
    /// File holding the real value; not passed through argv.
    #[arg(long)]
    value_file: Option<PathBuf>,
    /// Read the real value from stdin (the default when neither value flag is
    /// given).
    #[arg(long)]
    value_stdin: bool,
    /// Repeatable policy rule as JSON.
    #[arg(long)]
    rule: Vec<String>,
}

#[derive(Args)]
struct CredentialUpdateArgs {
    #[arg(long)]
    fake_cred: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    user_id: Option<String>,
    #[arg(long)]
    user_name: Option<String>,
    /// Repeatable target host (domain or IP, no port).
    #[arg(long = "allow-host")]
    allow_host: Vec<String>,
    /// Repeatable policy rule as JSON.
    #[arg(long)]
    rule: Vec<String>,
}

#[derive(Args)]
struct ImportArgs {
    /// Seed JSON file (`schema_version` 1, `credentials` array).
    #[arg(long)]
    file: PathBuf,
    /// Ignore any fake_cred in the seed; the daemon allocates new keys.
    #[arg(long)]
    ignore_fake_cred: bool,
}

#[derive(Args)]
struct DumpArgs {
    /// Include real secret values (the CA private key stays redacted; operator only).
    #[arg(long)]
    secrets: bool,
    /// Drop sensitive fields entirely (CA material, credential definitions).
    #[arg(long)]
    redacted: bool,
    #[arg(long, value_parser = ["json"], default_value = "json")]
    format: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cvctl: {e:#}");
            ExitCode::from(1)
        }
    }
}

struct Client {
    socket: PathBuf,
}

impl Client {
    async fn get(&self, target: &str) -> Result<Value> {
        wire::call(&self.socket, "GET", target, None).await
    }

    async fn post(&self, target: &str, body: Value) -> Result<Value> {
        wire::call(&self.socket, "POST", target, Some(&body)).await
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let client = Client {
        socket: cli.mgmt_socket,
    };
    match cli.command {
        Command::Health => print_result(client.get("/v1/health").await?),
        Command::Credential { command } => credential(&client, command).await,
        Command::Validate => validate(&client).await,
        Command::Dump(args) => dump(&client, args).await,
        Command::Ca(args) => run_ca(args),
    }
}

fn run_ca(args: CaArgs) -> Result<ExitCode> {
    let cn = args
        .cn
        .unwrap_or_else(|| "AgentCredsVault MITM CA".to_string());
    let days = args.days.unwrap_or(3650);
    let curve = match args.curve.as_deref().unwrap_or("P-256") {
        "P-256" => Curve::P256,
        "P-384" => Curve::P384,
        other => bail!("unsupported curve {other:?}"),
    };
    let outcome = ca_key::ensure_ca(&GenerateOptions {
        out_dir: &args.out_dir,
        s2_path: Path::new(ca_key::S2_PATH),
        common_name: &cn,
        days,
        curve,
        force: args.old_key,
        new_key: args.new_key,
    })?;
    let operation = match outcome {
        CaOutcome::Generated => "generated",
        CaOutcome::Rewrapped => "rewrapped",
        CaOutcome::Regenerated => "regenerated",
    };
    print_result(json!({
        "operation": operation,
        "ca_cert": args.out_dir.join("ca.crt").display().to_string(),
        "ca_pem": args.out_dir.join("ca.pem").display().to_string(),
        "ca_key": args.out_dir.join("ca.key").display().to_string(),
        "s1": args.out_dir.join(ca_key::S1_NAME).display().to_string(),
        "s2": ca_key::S2_PATH,
    }))
}

async fn credential(client: &Client, command: CredentialCmd) -> Result<ExitCode> {
    match command {
        CredentialCmd::Add(a) => {
            print_result(client.post("/v1/credential/add", add_args(a)?).await?)
        }
        CredentialCmd::Update(a) => {
            let fake_cred = a.fake_cred.clone();
            let body = update_args(a)?;
            print_result(
                client
                    .post(
                        &format!("/v1/credential/update?fake_cred={fake_cred}"),
                        body,
                    )
                    .await?,
            )
        }
        CredentialCmd::Remove { fake_cred } => print_result(
            client
                .post(
                    &format!("/v1/credential/remove?fake_cred={fake_cred}"),
                    json!({}),
                )
                .await?,
        ),
        CredentialCmd::Import(a) => import(client, a).await,
    }
}

const SEED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    schema_version: u32,
    credentials: Vec<SeedCredential>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedCredential {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default = "default_actor")]
    user_id: String,
    #[serde(default = "default_actor")]
    user_name: String,
    real_cred: String,
    allowed_hosts: Vec<String>,
    #[serde(default)]
    fake_cred: Option<String>,
    #[serde(default)]
    rules: Option<Value>,
}

fn default_actor() -> String {
    "bootstrap".to_string()
}

#[derive(Debug)]
struct SeedPlan {
    to_import: Vec<SeedCredential>,
    skipped: Vec<String>,
}

/// `credential import`: add-missing semantics implemented on top of the
/// existing `credential add` API. Nothing here mutates the daemon directly;
/// every entry becomes one POST.
async fn import(client: &Client, args: ImportArgs) -> Result<ExitCode> {
    let bytes = read_seed_file(&args.file)?;
    let seed: SeedFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse seed file {}", args.file.display()))?;
    let existing = existing_names(client).await?;
    let plan = plan_seed(seed, &existing, args.ignore_fake_cred)
        .with_context(|| format!("seed file {}", args.file.display()))?;

    let mut imported = Vec::new();
    let mut skipped = plan.skipped;
    let mut failed = Vec::new();

    for entry in plan.to_import {
        match client.post("/v1/credential/add", add_body(&entry)).await {
            Ok(view) => imported.push(json!({
                "name": entry.name,
                "fake_cred": view.get("fake_cred").cloned().unwrap_or(Value::Null),
            })),
            Err(e) => match e.downcast_ref::<wire::ApiError>() {
                // Lost a race with another admin: the name now exists.
                Some(api) if api.code == "already_exists" => skipped.push(entry.name),
                Some(api) => failed.push(json!({
                    "name": entry.name,
                    "error": api.to_string(),
                })),
                None => {
                    return Err(e).with_context(|| format!("import credential {:?}", entry.name));
                }
            },
        }
    }

    let summary = json!({
        "imported": imported,
        "skipped": skipped,
        "failed": failed,
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    if summary["failed"].as_array().is_some_and(|f| !f.is_empty()) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

async fn existing_names(client: &Client) -> Result<HashSet<String>> {
    let reply = client.get("/v1/credentials/list").await?;
    let list = reply
        .get("credentials")
        .and_then(Value::as_array)
        .context("credentials list reply has no credentials array")?;
    Ok(list
        .iter()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .collect())
}

/// Validates the seed and decides what to add. A name that already exists is
/// skipped, matching the daemon's startup seed semantics.
fn plan_seed(
    seed: SeedFile,
    existing: &HashSet<String>,
    ignore_fake_cred: bool,
) -> Result<SeedPlan> {
    if seed.schema_version != SEED_SCHEMA_VERSION {
        bail!(
            "unsupported schema_version {} (want {})",
            seed.schema_version,
            SEED_SCHEMA_VERSION
        );
    }

    let mut seen_names = HashSet::new();
    let mut to_import = Vec::new();
    let mut skipped = Vec::new();
    for (index, mut entry) in seed.credentials.into_iter().enumerate() {
        let label = format!("credential #{} ({:?})", index + 1, entry.name);
        if !seen_names.insert(entry.name.clone()) {
            bail!("{label}: duplicate name in the seed file");
        }
        if existing.contains(&entry.name) {
            skipped.push(entry.name);
            continue;
        }
        if ignore_fake_cred {
            if let Some(fake) = entry.fake_cred.take() {
                eprintln!(
                    "cvctl: warning: {label}: ignoring fake_cred {fake:?}; the daemon will \
                     allocate a new one"
                );
            }
        }
        to_import.push(entry);
    }
    Ok(SeedPlan { to_import, skipped })
}

fn add_body(entry: &SeedCredential) -> Value {
    let mut body = Map::new();
    body.insert("name".into(), Value::String(entry.name.clone()));
    body.insert("type".into(), Value::String(entry.kind.clone()));
    body.insert("user_id".into(), Value::String(entry.user_id.clone()));
    body.insert("user_name".into(), Value::String(entry.user_name.clone()));
    body.insert("allowed_hosts".into(), json!(entry.allowed_hosts));
    body.insert("real_cred".into(), Value::String(entry.real_cred.clone()));
    if let Some(fake_cred) = &entry.fake_cred {
        body.insert("fake_cred".into(), Value::String(fake_cred.clone()));
    }
    if let Some(rules) = &entry.rules {
        if !rules.is_null() {
            body.insert("rules".into(), rules.clone());
        }
    }
    Value::Object(body)
}

/// Reads the seed file after enforcing the same rules as the daemon's startup
/// seed: regular file (no symlinks), owned by the effective uid, no group or
/// other permission bits.
fn read_seed_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open seed file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat seed file {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("seed file {} is not a regular file", path.display());
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!(
            "seed file {} has mode {:o}; expected no group/other permission bits (0600)",
            path.display(),
            mode
        );
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        bail!(
            "seed file {} is owned by uid {}, expected {}",
            path.display(),
            meta.uid(),
            euid
        );
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("read seed file {}", path.display()))?;
    Ok(bytes)
}

fn add_args(a: CredentialAddArgs) -> Result<Value> {
    if a.allow_host.is_empty() {
        bail!("credential add needs at least one --allow-host");
    }
    let mut args = Map::new();
    args.insert("name".into(), Value::String(a.name));
    args.insert("type".into(), Value::String(a.kind));
    args.insert("user_id".into(), Value::String(a.user_id));
    args.insert("user_name".into(), Value::String(a.user_name));
    args.insert("allowed_hosts".into(), json!(a.allow_host));
    if !a.rule.is_empty() {
        args.insert("rules".into(), Value::Array(parse_rules(&a.rule)?));
    }
    if let Some(fake_cred) = a.fake_cred {
        args.insert("fake_cred".into(), Value::String(fake_cred));
    }
    args.insert(
        "real_cred".into(),
        Value::String(read_secret(a.value_file, a.value_stdin)?),
    );
    Ok(Value::Object(args))
}

fn update_args(a: CredentialUpdateArgs) -> Result<Value> {
    let mut args = Map::new();
    if let Some(name) = a.name {
        args.insert("name".into(), Value::String(name));
    }
    if let Some(user_id) = a.user_id {
        args.insert("user_id".into(), Value::String(user_id));
    }
    if let Some(user_name) = a.user_name {
        args.insert("user_name".into(), Value::String(user_name));
    }
    if !a.allow_host.is_empty() {
        args.insert("allowed_hosts".into(), json!(a.allow_host));
    }
    if !a.rule.is_empty() {
        args.insert("rules".into(), Value::Array(parse_rules(&a.rule)?));
    }
    if args.is_empty() {
        bail!("credential update needs at least one field to change");
    }
    Ok(Value::Object(args))
}

fn parse_rules(raw: &[String]) -> Result<Vec<Value>> {
    raw.iter()
        .map(|r| serde_json::from_str::<Value>(r).with_context(|| format!("rule is not JSON: {r}")))
        .collect()
}

async fn validate(client: &Client) -> Result<ExitCode> {
    let result = client.get("/v1/validate").await?;
    print_result(result.clone())?;
    let violations = result
        .get("violations")
        .and_then(Value::as_array)
        .context("validate returned no violations array")?;
    if violations.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    for v in violations {
        eprintln!("violation: {}", v.as_str().unwrap_or("<non-string>"));
    }
    eprintln!("cvctl: {} invariant violation(s)", violations.len());
    Ok(ExitCode::from(3))
}

async fn dump(client: &Client, args: DumpArgs) -> Result<ExitCode> {
    if args.secrets && args.redacted {
        bail!("--secrets and --redacted are mutually exclusive");
    }
    let _ = args.format;
    let mut query = Vec::new();
    if args.secrets {
        query.push("secrets=true");
    }
    if args.redacted {
        query.push("redacted=true");
    }
    let target = if query.is_empty() {
        "/v1/dump".to_string()
    } else {
        format!("/v1/dump?{}", query.join("&"))
    };
    print_result(client.get(&target).await?)
}

fn print_result(result: Value) -> Result<ExitCode> {
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(ExitCode::SUCCESS)
}

/// Reads a secret from `file` or stdin and removes exactly one trailing line
/// terminator. Nothing else is trimmed, and the value never appears in an
/// error message.
fn read_secret(file: Option<PathBuf>, stdin_flag: bool) -> Result<String> {
    if file.is_some() && stdin_flag {
        bail!("--value-file and --value-stdin are mutually exclusive");
    }
    let mut text = match file {
        Some(path) => {
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?
        }
        None => {
            use std::io::Read;
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .context("read secret from stdin")?;
            text
        }
    };
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        bail!("secret is empty (expected stdin or --value-file)");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(json: &str) -> SeedFile {
        serde_json::from_str(json).expect("valid seed json")
    }

    #[test]
    fn rejects_duplicate_names() {
        let seed = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "x", "allowed_hosts": ["a.com"]},
                    {"name": "a", "type": "https", "real_cred": "y", "allowed_hosts": ["b.com"]}
                ]
            }"#,
        );
        let err = plan_seed(seed, &HashSet::new(), false).unwrap_err();
        assert!(err.to_string().contains("duplicate name"));
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let seed = seed(
            r#"{"schema_version": 2, "credentials": [
                {"name": "a", "type": "https", "real_cred": "x", "allowed_hosts": ["a.com"]}
            ]}"#,
        );
        let err = plan_seed(seed, &HashSet::new(), false).unwrap_err();
        assert!(err.to_string().contains("schema_version"));
    }

    #[test]
    fn skips_existing_names_and_applies_defaults() {
        let seed = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "existing", "type": "https", "real_cred": "x",
                     "allowed_hosts": ["a.com"],
                     "fake_cred": "fcred-0123456789abcdef0123456789abcdef"},
                    {"name": "fresh", "type": "https", "real_cred": "y",
                     "allowed_hosts": ["b.com"]}
                ]
            }"#,
        );
        let existing = HashSet::from(["existing".to_string()]);
        let plan = plan_seed(seed, &existing, false).expect("plan");
        assert_eq!(plan.skipped, ["existing"]);
        assert_eq!(plan.to_import.len(), 1);
        assert_eq!(plan.to_import[0].name, "fresh");
        assert_eq!(plan.to_import[0].user_id, "bootstrap");
        assert_eq!(plan.to_import[0].user_name, "bootstrap");
    }

    #[test]
    fn explicit_fake_cred_is_kept_unless_ignored() {
        let fake = "fcred-0123456789abcdef0123456789abcdef";
        let json = format!(
            r#"{{
                "schema_version": 1,
                "credentials": [
                    {{"name": "a", "type": "https", "real_cred": "x",
                      "allowed_hosts": ["a.com"], "fake_cred": "{fake}"}}
                ]
            }}"#
        );
        let plan = plan_seed(seed(&json), &HashSet::new(), false).expect("kept");
        assert_eq!(plan.to_import[0].fake_cred.as_deref(), Some(fake));

        let plan = plan_seed(seed(&json), &HashSet::new(), true).expect("ignored");
        assert!(plan.to_import[0].fake_cred.is_none());
    }

    #[test]
    fn skipped_entries_are_not_checked_for_fake_cred() {
        let seed = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "existing", "type": "https", "real_cred": "x",
                     "allowed_hosts": ["a.com"],
                     "fake_cred": "fcred-0123456789abcdef0123456789abcdef"}
                ]
            }"#,
        );
        let existing = HashSet::from(["existing".to_string()]);
        let plan = plan_seed(seed, &existing, false).expect("skipped");
        assert!(plan.to_import.is_empty());
        assert_eq!(plan.skipped, ["existing"]);
    }

    #[test]
    fn add_body_forwards_fake_cred_and_omits_null_rules() {
        let seed = seed(
            r#"{
                "schema_version": 1,
                "credentials": [
                    {"name": "a", "type": "https", "real_cred": "x",
                     "allowed_hosts": ["a.com"], "rules": null,
                     "fake_cred": "fcred-0123456789abcdef0123456789abcdef"}
                ]
            }"#,
        );
        let entry = &plan_seed(seed, &HashSet::new(), false)
            .expect("plan")
            .to_import[0];
        let body = add_body(entry);
        assert!(body.get("rules").is_none());
        assert_eq!(body["name"], "a");
        assert_eq!(body["fake_cred"], "fcred-0123456789abcdef0123456789abcdef");
    }
}

//! Embed a build-time sync token into cvstore.
//!
//! The token replaces the deployment-time ``/etc/credsvault/cluster-token``
//! file: every node running the same build shares the same 32-byte token,
//! which ``trust-bootstrap.py`` reads through ``cvstore sync-token``.
//!
//! If ``CREDSVAULT_SYNC_TOKEN`` is set it must contain exactly 64 hex
//! characters.  Release pipelines can use it to make the token identical
//! across architecture builds; otherwise a fresh random token is generated
//! for this build.

use std::env;
use std::fs::File;
use std::io::Read;

const ENV_NAME: &str = "CREDSVAULT_SYNC_TOKEN";

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    let mut file = File::open("/dev/urandom")
        .expect("cvstore build: cannot open /dev/urandom to generate sync token");
    file.read_exact(&mut bytes)
        .expect("cvstore build: cannot read /dev/urandom to generate sync token");
    bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
}

fn main() {
    println!("cargo:rerun-if-env-changed={ENV_NAME}");
    println!("cargo:rerun-if-changed=build.rs");

    let token = match env::var(ENV_NAME) {
        Ok(value) if !value.trim().is_empty() => {
            let value = value.trim().to_ascii_lowercase();
            assert!(
                value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
                "{ENV_NAME} must contain exactly 64 hex characters (32 bytes)"
            );
            value
        }
        _ => random_token(),
    };

    println!("cargo:rustc-env={ENV_NAME}={token}");
}

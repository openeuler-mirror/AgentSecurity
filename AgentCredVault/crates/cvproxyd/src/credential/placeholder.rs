//! fakecred shape.
//!
//! A fakecred is `fcred-` followed by 32 lowercase hex characters (38 bytes),
//! generated from a UUIDv7. It is used in its raw form everywhere: as the
//! stored object key (`data/<fake_cred>`), the API identifier, the audit
//! field and the agent-side value.

use uuid::Uuid;

/// Fixed prefix of every fakecred.
pub const PREFIX: &str = "fcred-";
/// Random part: 32 lowercase hex characters.
pub const RANDOM_LEN: usize = 32;
/// Full fakecred: prefix plus random part.
pub const KEY_LEN: usize = PREFIX.len() + RANDOM_LEN;

/// Anchors used for header discovery and leak scanning.
pub const DISCOVERY_ANCHORS: [&str; 1] = ["fcred-"];

/// `fcred-` followed by exactly 32 lowercase hex characters.
pub fn valid_key(s: &str) -> bool {
    s.len() == KEY_LEN
        && s.starts_with(PREFIX)
        && s[PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `fcred-` plus the 32 lowercase hex characters of a UUIDv7.
///
/// UUIDv7 carries a millisecond timestamp in its first 48 bits, so keys
/// generated in different milliseconds are always distinct; same-millisecond
/// keys are separated by the remaining random bits (and, within one process,
/// by the crate's monotonic counter).
pub fn generate_key() -> String {
    let mut out = String::with_capacity(KEY_LEN);
    out.push_str(PREFIX);
    out.push_str(&Uuid::now_v7().simple().to_string());
    out
}

pub fn contains_anchor(value: &str) -> bool {
    DISCOVERY_ANCHORS.iter().any(|a| value.contains(a))
}

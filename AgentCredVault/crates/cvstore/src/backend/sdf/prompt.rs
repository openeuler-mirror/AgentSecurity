//! Temporary interactive credential source via `systemd-ask-password`.

use std::io;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use super::ffi::MAX_KEYS;

const ASK: &str = "/usr/bin/systemd-ask-password";

pub(crate) fn ask_kek_index() -> io::Result<u32> {
    let raw = ask("cvstore-sdf-index", "SDF KEK index (1-2048)", true)?;
    let text = String::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "KEK index is not UTF-8"))?;
    let index = text
        .trim()
        .parse::<u32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "KEK index is not a number"))?;
    if !(1..=MAX_KEYS).contains(&index) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("KEK index out of range: {index}"),
        ));
    }
    Ok(index)
}

pub(crate) fn ask_password() -> io::Result<Zeroizing<Vec<u8>>> {
    let mut password = Zeroizing::new(ask("cvstore-sdf-password", "SDF KEK password", false)?);
    while matches!(password.last(), Some(b'\n' | b'\r')) {
        password.pop();
    }
    if !(8..=128).contains(&password.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SDF KEK password must be 8..=128 bytes",
        ));
    }
    Ok(password)
}

fn ask(id: &str, prompt: &str, echo: bool) -> io::Result<Vec<u8>> {
    let output = Command::new(ASK)
        .arg("--timeout=60")
        .arg("--no-tty")
        .arg(if echo { "--echo=yes" } else { "--echo=no" })
        .arg(format!("--id={id}"))
        .arg(prompt)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("run {ASK}: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "systemd-ask-password failed: {}",
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}

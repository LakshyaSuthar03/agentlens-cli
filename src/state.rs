//! Local collector state: a stable random device id and the install key used for HMACs.
//! The install key never leaves the machine.

use std::path::Path;

use anyhow::Context;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const STATE_FILE: &str = "state.json";

#[derive(Clone)]
pub struct Keys {
    install_key: [u8; 32],
    pub device_id: String,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keys")
            .field("install_key", &"<redacted>")
            .field("device_id", &self.device_id)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    device_id: String,
    install_key: String,
}

impl Keys {
    /// Load the state from `dir`, creating it (mode 0600 on Unix) on first run.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Keys> {
        let path = dir.join(STATE_FILE);
        if let Ok(text) = std::fs::read_to_string(&path) {
            let s: StateFile = serde_json::from_str(&text)
                .with_context(|| format!("corrupt state file {}", path.display()))?;
            let raw = hex::decode(&s.install_key).context("corrupt install key")?;
            let install_key: [u8; 32] =
                raw.try_into().map_err(|_| anyhow::anyhow!("install key has wrong length"))?;
            return Ok(Keys { install_key, device_id: s.device_id });
        }

        let mut install_key = [0u8; 32];
        getrandom::fill(&mut install_key).map_err(|e| anyhow::anyhow!("cannot read OS randomness: {e}"))?;
        let keys = Keys { install_key, device_id: uuid::Uuid::new_v4().to_string() };
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let body = serde_json::to_string_pretty(&StateFile {
            device_id: keys.device_id.clone(),
            install_key: hex::encode(keys.install_key),
        })?;
        write_private(&path, body.as_bytes())?;
        Ok(keys)
    }

    /// Deterministic keys for tests.
    pub fn for_tests() -> Keys {
        Keys { install_key: [7u8; 32], device_id: "00000000-0000-4000-8000-000000000000".into() }
    }

    fn hmac_hex(&self, data: &[u8], hex_len: usize) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.install_key).expect("HMAC accepts any key length");
        mac.update(data);
        let out = hex::encode(mac.finalize().into_bytes());
        out[..hex_len].to_string()
    }

    /// `HMAC-SHA256(install_key, secret)` truncated to 12 hex chars.
    pub fn fingerprint(&self, secret: &str) -> String {
        self.hmac_hex(secret.as_bytes(), 12)
    }

    /// Hash of a project directory path (domain-separated from secret fingerprints).
    pub fn path_hash(&self, path: &str) -> String {
        self.hmac_hex(format!("path:{path}").as_bytes(), 12)
    }

    pub fn hostname_hash(&self, hostname: &str) -> String {
        self.hmac_hex(format!("host:{}", hostname.to_lowercase()).as_bytes(), 16)
    }
}

/// File written by `agentlens login` once the device is enrolled in an organization.
pub const ENROLLMENT_FILE: &str = "enrollment.json";

/// Whether this device is enrolled: `<state_dir>/enrollment.json` exists with a non-empty
/// `token`. Personal data such as the git email is only collected for enrolled devices.
pub fn is_enrolled(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(ENROLLMENT_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("token").and_then(|t| t.as_str()).map(|t| !t.trim().is_empty()))
        .unwrap_or(false)
}

#[cfg(unix)]
fn write_private(path: &Path, body: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(body)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, body: &[u8]) -> anyhow::Result<()> {
    // The file lives under the user's own %APPDATA% profile directory.
    std::fs::write(path, body).with_context(|| format!("cannot create {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_is_created_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let a = Keys::load_or_create(dir.path()).unwrap();
        let b = Keys::load_or_create(dir.path()).unwrap();
        assert_eq!(a.device_id, b.device_id);
        assert_eq!(a.fingerprint("x"), b.fingerprint("x"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(STATE_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn fingerprints_are_12_hex_and_domain_separated() {
        let k = Keys::for_tests();
        let f = k.fingerprint("sk-ant-secret");
        assert_eq!(f.len(), 12);
        assert!(f.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(k.fingerprint("/a"), k.path_hash("/a"));
    }

    #[test]
    fn enrollment_requires_a_token() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_enrolled(dir.path()));
        std::fs::write(dir.path().join(ENROLLMENT_FILE), r#"{"token": ""}"#).unwrap();
        assert!(!is_enrolled(dir.path()));
        std::fs::write(dir.path().join(ENROLLMENT_FILE), "not json").unwrap();
        assert!(!is_enrolled(dir.path()));
        std::fs::write(dir.path().join(ENROLLMENT_FILE), r#"{"token": "al_enroll_x"}"#).unwrap();
        assert!(is_enrolled(dir.path()));
    }

    #[test]
    fn debug_does_not_print_key() {
        assert!(!format!("{:?}", Keys::for_tests()).contains("7, 7"));
    }
}

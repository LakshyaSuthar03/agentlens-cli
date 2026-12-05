//! HTTP client for the AgentLens API. This is the only networking code in the collector. It runs
//! only for commands that talk to your organization: `login`, `scan --upload`, `telemetry enable`,
//! `attribution enable`, `usage --me`, and the Claude Code hook sending queued attribution events.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Placeholder until the production domain exists. Override with `agentlens login --server`.
pub const DEFAULT_SERVER: &str = "https://api.agentlens.example";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Bad server URL (not https, except http for localhost).
    BadServer(String),
    /// Connection refused, DNS failure, TLS error, timeout.
    Unreachable(String),
    /// 401/403: token unknown or revoked.
    Unauthorized,
    /// 400/422: the server rejected the snapshot (schema or version).
    Rejected(String),
    TooLarge,
    RateLimited,
    Server(u16, String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::BadServer(m) => write!(f, "{m}"),
            ApiError::Unreachable(m) => write!(f, "could not reach the AgentLens server: {m}"),
            ApiError::Unauthorized => write!(
                f,
                "the enrollment token is invalid or has been revoked. Ask an owner for a new token \
                 (Settings → Enrollment tokens) and run `agentlens login --token <token>` again"
            ),
            ApiError::Rejected(m) => write!(f, "the server rejected the snapshot: {m}"),
            ApiError::TooLarge => write!(f, "the snapshot is larger than the server accepts"),
            ApiError::RateLimited => write!(f, "too many uploads from this token; try again in a minute"),
            ApiError::Server(code, m) => write!(f, "server error ({code}): {m}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct WhoAmI {
    pub org_id: String,
    pub org_name: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct UploadResult {
    pub org_name: String,
    pub snapshot_id: String,
    /// The same (device_id, scanned_at) was uploaded before; nothing new was stored.
    #[serde(default)]
    pub duplicate: bool,
}

/// Organization settings the collector caches locally (`org-config.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrgConfig {
    #[serde(default)]
    pub attribution: AttributionConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttributionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Company code locations, e.g. `github.com/acme/*`.
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OtlpToken {
    pub token: String,
    pub metrics_endpoint: String,
    pub logs_endpoint: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AttributionResult {
    #[serde(default)]
    pub accepted: u64,
    /// The organization has work attribution turned off; events were discarded.
    #[serde(default)]
    pub disabled: bool,
}

/// Normalize and check a server URL: https everywhere, plain http only for loopback (dev).
pub fn normalize_server(url: &str) -> Result<String, ApiError> {
    let url = url.trim().trim_end_matches('/');
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(url.to_string());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', '?']).next().unwrap_or_default();
        let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
        if matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Ok(url.to_string());
        }
        return Err(ApiError::BadServer(format!(
            "refusing to send the token over plain http to {url}; use https (http is allowed only for localhost)"
        )));
    }
    Err(ApiError::BadServer(format!("server must be an http(s) URL, got {url:?}")))
}

pub struct Client {
    server: String,
    token: String,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    message: serde_json::Value,
}

fn error_message(body: &str) -> String {
    match serde_json::from_str::<ErrorBody>(body).map(|b| b.message) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; "),
        _ => body.chars().take(300).collect(),
    }
}

impl Client {
    pub fn new(server: &str, token: &str) -> Result<Client, ApiError> {
        let server = normalize_server(server)?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(60)))
            .max_redirects(0)
            .user_agent(format!("agentlens-collector/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(Client { server, token: token.to_string(), agent })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    fn map_status(status: u16, body: &str) -> ApiError {
        match status {
            401 | 403 => ApiError::Unauthorized,
            400 | 422 => ApiError::Rejected(error_message(body)),
            413 => ApiError::TooLarge,
            429 => ApiError::RateLimited,
            _ => ApiError::Server(status, error_message(body)),
        }
    }

    fn unreachable(&self, e: ureq::Error) -> ApiError {
        ApiError::Unreachable(format!("{} ({e})", self.server))
    }

    /// Check the token and return the organization it belongs to.
    pub fn whoami(&self) -> Result<WhoAmI, ApiError> {
        let mut resp = self
            .agent
            .get(&format!("{}/api/v1/ingest/whoami", self.server))
            .header("Authorization", &format!("Bearer {}", self.token))
            .call()
            .map_err(|e| self.unreachable(e))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status != 200 {
            return Err(Self::map_status(status, &body));
        }
        serde_json::from_str(&body).map_err(|e| ApiError::Server(status, format!("unexpected response: {e}")))
    }

    fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let mut resp = self
            .agent
            .get(&format!("{}{path}", self.server))
            .header("Authorization", &format!("Bearer {}", self.token))
            .call()
            .map_err(|e| self.unreachable(e))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(Self::map_status(status, &body));
        }
        serde_json::from_str(&body).map_err(|e| ApiError::Server(status, format!("unexpected response: {e}")))
    }

    fn post_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T, ApiError> {
        let mut resp = self
            .agent
            .post(&format!("{}{path}", self.server))
            .header("Authorization", &format!("Bearer {}", self.token))
            .send_json(body)
            .map_err(|e| self.unreachable(e))?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(Self::map_status(status, &text));
        }
        serde_json::from_str(&text).map_err(|e| ApiError::Server(status, format!("unexpected response: {e}")))
    }

    /// Organization settings the collector needs locally (work attribution patterns).
    pub fn org_config(&self) -> Result<OrgConfig, ApiError> {
        self.get_json("/api/v1/ingest/config")
    }

    /// Create a telemetry (OTLP) ingest token for this device. Returned once.
    pub fn otlp_token(&self, device_id: &str) -> Result<OtlpToken, ApiError> {
        self.post_json("/api/v1/ingest/otlp-token", &serde_json::json!({ "device_id": device_id }))
    }

    /// Send queued work-attribution events (idempotent per session id on the server).
    pub fn attribution(
        &self,
        device_id: &str,
        events: &[serde_json::Value],
    ) -> Result<AttributionResult, ApiError> {
        self.post_json(
            "/api/v1/ingest/attribution",
            &serde_json::json!({ "device_id": device_id, "events": events }),
        )
    }

    /// This device's person's own usage numbers (self-service transparency).
    pub fn usage_me(&self, device_id: &str) -> Result<serde_json::Value, ApiError> {
        self.get_json(&format!("/api/v1/ingest/usage/me?device_id={device_id}"))
    }

    /// Short timeouts for the Claude Code hook: never hang around when the server is away.
    pub fn with_short_timeouts(mut self) -> Client {
        self.agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(2)))
            .timeout_global(Some(Duration::from_secs(4)))
            .max_redirects(0)
            .user_agent(format!("agentlens-collector/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        self
    }

    /// Upload a redacted snapshot.
    pub fn upload(&self, snapshot: &serde_json::Value) -> Result<UploadResult, ApiError> {
        let mut resp = self
            .agent
            .post(&format!("{}/api/v1/ingest/snapshot", self.server))
            .header("Authorization", &format!("Bearer {}", self.token))
            .send_json(snapshot)
            .map_err(|e| self.unreachable(e))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(Self::map_status(status, &body));
        }
        serde_json::from_str(&body).map_err(|e| ApiError::Server(status, format!("unexpected response: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        assert_eq!(normalize_server("https://api.example.com/").unwrap(), "https://api.example.com");
        assert_eq!(normalize_server("http://localhost:4000").unwrap(), "http://localhost:4000");
        assert_eq!(normalize_server("http://127.0.0.1:4000/").unwrap(), "http://127.0.0.1:4000");
        assert!(matches!(normalize_server("http://api.example.com"), Err(ApiError::BadServer(_))));
        assert!(matches!(normalize_server("http://localhost.evil.com"), Err(ApiError::BadServer(_))));
        assert!(matches!(normalize_server("ftp://x"), Err(ApiError::BadServer(_))));
    }

    #[test]
    fn error_messages() {
        assert_eq!(
            error_message(r#"{"message":"unsupported schema_version 2"}"#),
            "unsupported schema_version 2"
        );
        assert_eq!(error_message(r#"{"message":["a","b"]}"#), "a; b");
        assert_eq!(error_message("plain"), "plain");
        assert!(matches!(Client::map_status(401, ""), ApiError::Unauthorized));
        assert!(matches!(Client::map_status(422, "{}"), ApiError::Rejected(_)));
        assert!(matches!(Client::map_status(429, ""), ApiError::RateLimited));
    }
}

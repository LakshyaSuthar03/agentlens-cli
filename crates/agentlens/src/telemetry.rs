//! `agentlens telemetry`: point Claude Code's OpenTelemetry export at your organization.
//!
//! Names come from code.claude.com/docs/en/monitoring-usage and /settings (see PROGRESS.md).
//! The OTLP token is NOT written to the Claude Code settings file: `otelHeadersHelper` runs
//! `agentlens telemetry headers`, which reads it from AgentLens's own 0600 state file.
//! Prompt, response and tool-content logging are explicitly switched off.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::claude_settings::{SettingsFile, self_command};

pub const STATE_FILE: &str = "telemetry.json";

/// Content-logging switches, all documented as default-disabled. Pinned to "0" so an inherited
/// shell variable can't turn them on for sessions using these settings.
pub const CONTENT_SWITCHES: [&str; 5] = [
    "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOG_ASSISTANT_RESPONSES",
    "OTEL_LOG_TOOL_DETAILS",
    "OTEL_LOG_TOOL_CONTENT",
    "OTEL_LOG_RAW_API_BODIES",
];

/// The `env` entries AgentLens sets in the user settings file.
pub fn env_values(metrics_endpoint: &str, logs_endpoint: &str) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1".to_string()),
        ("OTEL_METRICS_EXPORTER", "otlp".to_string()),
        ("OTEL_LOGS_EXPORTER", "otlp".to_string()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf".to_string()),
        ("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", metrics_endpoint.to_string()),
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", logs_endpoint.to_string()),
        // Per-export increments; the server sums them.
        ("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "delta".to_string()),
    ];
    v.extend(CONTENT_SWITCHES.iter().map(|k| (*k, "0".to_string())));
    v
}

pub const HEADERS_HELPER_KEY: &str = "otelHeadersHelper";

#[derive(Serialize, Deserialize)]
pub struct TelemetryState {
    pub token: String,
    pub metrics_endpoint: String,
    pub logs_endpoint: String,
    pub enabled_at: String,
    pub settings_path: String,
    /// Values before AgentLens changed them (None: the key was absent), restored by `disable`.
    pub previous_env: BTreeMap<String, Option<String>>,
    pub previous_headers_helper: Option<String>,
}

impl TelemetryState {
    pub fn load(dir: &Path) -> Option<TelemetryState> {
        serde_json::from_str(&std::fs::read_to_string(dir.join(STATE_FILE)).ok()?).ok()
    }

    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        agentlens_core::state::write_private_replace(
            &dir.join(STATE_FILE),
            serde_json::to_string_pretty(self)?.as_bytes(),
        )
    }
}

pub struct EnableOutcome {
    pub changed: Vec<String>,
    pub backup: Option<std::path::PathBuf>,
    pub was_enabled: bool,
}

/// Apply the settings. Keeps the original `previous_*` values when re-enabling.
pub fn apply(
    settings: &mut SettingsFile,
    state_dir: &Path,
    token: crate::client::OtlpToken,
) -> anyhow::Result<EnableOutcome> {
    let old = TelemetryState::load(state_dir);
    let was_enabled = old.is_some();
    let values = env_values(&token.metrics_endpoint, &token.logs_endpoint);
    let helper = self_command("telemetry headers")?;

    let (previous_env, previous_headers_helper) = match old {
        Some(o) => (o.previous_env, o.previous_headers_helper),
        None => (
            values.iter().map(|(k, _)| (k.to_string(), settings.env_value(k))).collect(),
            settings.str_value(HEADERS_HELPER_KEY),
        ),
    };
    let mut changed = Vec::new();
    for (k, v) in &values {
        if settings.env_value(k).as_deref() != Some(v.as_str()) {
            changed.push(format!("env.{k} = {v}"));
        }
        settings.set_env(k, Some(v))?;
    }
    if settings.str_value(HEADERS_HELPER_KEY).as_deref() != Some(helper.as_str()) {
        changed.push(format!("{HEADERS_HELPER_KEY} = {helper}"));
    }
    settings.set_str(HEADERS_HELPER_KEY, Some(&helper));
    let backup = if changed.is_empty() { None } else { settings.save()? };
    TelemetryState {
        token: token.token,
        metrics_endpoint: token.metrics_endpoint,
        logs_endpoint: token.logs_endpoint,
        enabled_at: now_rfc3339(),
        settings_path: settings.path.display().to_string(),
        previous_env,
        previous_headers_helper,
    }
    .save(state_dir)?;
    Ok(EnableOutcome { changed, backup, was_enabled })
}

/// Restore the values recorded at enable time and forget the token.
pub fn restore(settings: &mut SettingsFile, state_dir: &Path) -> anyhow::Result<Option<Vec<String>>> {
    let Some(st) = TelemetryState::load(state_dir) else { return Ok(None) };
    let mut restored = Vec::new();
    for (k, prev) in &st.previous_env {
        settings.set_env(k, prev.as_deref())?;
        restored.push(match prev {
            Some(v) => format!("env.{k} restored to {v}"),
            None => format!("env.{k} removed"),
        });
    }
    settings.set_str(HEADERS_HELPER_KEY, st.previous_headers_helper.as_deref());
    restored.push(match &st.previous_headers_helper {
        Some(v) => format!("{HEADERS_HELPER_KEY} restored to {v}"),
        None => format!("{HEADERS_HELPER_KEY} removed"),
    });
    settings.save()?;
    std::fs::remove_file(state_dir.join(STATE_FILE)).context("cannot remove telemetry state")?;
    Ok(Some(restored))
}

/// Whether the settings file currently has exactly AgentLens's telemetry values.
pub fn settings_match(settings: &SettingsFile, st: &TelemetryState) -> bool {
    env_values(&st.metrics_endpoint, &st.logs_endpoint)
        .iter()
        .all(|(k, v)| settings.env_value(k).as_deref() == Some(v.as_str()))
        && settings.str_value(HEADERS_HELPER_KEY).is_some_and(|h| h.contains("telemetry headers"))
}

/// The JSON object `otelHeadersHelper` must print (string header values).
pub fn headers_json(state_dir: &Path) -> String {
    match TelemetryState::load(state_dir) {
        Some(st) => serde_json::json!({ "Authorization": format!("Bearer {}", st.token) }).to_string(),
        None => "{}".to_string(),
    }
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// What `telemetry enable` tells the user will be sent.
pub const DATA_NOTICE: &str = "\
What Claude Code will send to your organization (every minute while you use it):
  - token counts and cost per model, session id, active time, lines of code changed,
    tool names and accept/reject decisions, your Claude account email
What is NOT sent (switched off above, and dropped by the server even if switched on):
  - prompts, Claude's responses, tool inputs/outputs, commands, file paths, file contents";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::OtlpToken;

    #[test]
    fn enable_then_disable_restores_previous_values() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let p = t.path().join("settings.json");
        std::fs::write(&p, r#"{"env":{"OTEL_LOGS_EXPORTER":"console","KEEP":"x"},"theme":"dark"}"#).unwrap();
        let tok = OtlpToken {
            token: "al_otlp_test".into(),
            metrics_endpoint: "http://localhost:4000/otlp/v1/metrics".into(),
            logs_endpoint: "http://localhost:4000/otlp/v1/logs".into(),
        };
        let mut s = SettingsFile::load(&p).unwrap();
        let out = apply(&mut s, &state, tok).unwrap();
        assert!(!out.was_enabled);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("al_otlp_test"), "the token never goes into the Claude settings file");
        let s = SettingsFile::load(&p).unwrap();
        assert_eq!(s.env_value("OTEL_LOGS_EXPORTER").as_deref(), Some("otlp"));
        for k in CONTENT_SWITCHES {
            assert_eq!(s.env_value(k).as_deref(), Some("0"), "{k}");
        }
        assert!(settings_match(&s, &TelemetryState::load(&state).unwrap()));
        assert!(headers_json(&state).contains("Bearer al_otlp_test"));

        let mut s = SettingsFile::load(&p).unwrap();
        restore(&mut s, &state).unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"env":{"OTEL_LOGS_EXPORTER":"console","KEEP":"x"},"theme":"dark"}));
        assert_eq!(headers_json(&state), "{}");
    }
}

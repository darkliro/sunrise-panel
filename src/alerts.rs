//! Config-file-only Discord/ntfy alert delivery with dedupe, rate limits, backoff and redaction.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertPayload {
    pub title: String,
    pub body: String,
    pub severity: String,
    pub source: String,
    pub ts_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Replace configured secrets (webhook URLs/tokens) anywhere they appear.
pub fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        if secret.len() >= 6 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

pub fn sanitize_alert_text(input: &str, max_chars: usize) -> String {
    crate::wire::clean_text(input, max_chars)
}

pub fn format_discord_payload(alert: &AlertPayload) -> serde_json::Value {
    let content = format!(
        "[{}] {} — {}",
        alert.severity.to_ascii_uppercase(),
        sanitize_alert_text(&alert.title, 120),
        sanitize_alert_text(&alert.body, 1200)
    );
    json!({
        "content": content,
        "allowed_mentions": { "parse": [] }
    })
}

pub fn format_ntfy_request(
    alert: &AlertPayload,
    token: Option<&str>,
) -> (Vec<(String, String)>, String) {
    let priority = match alert.severity.as_str() {
        "crit" => "5",
        "warn" => "3",
        _ => "2",
    };
    let mut headers = vec![
        ("Title".to_string(), sanitize_alert_text(&alert.title, 120)),
        ("Priority".to_string(), priority.to_string()),
        ("Tags".to_string(), "sunrise,warning".to_string()),
    ];
    if let Some(t) = token {
        headers.push(("Authorization".to_string(), format!("Bearer {t}")));
    }
    (
        headers,
        format!(
            "{}\n{}",
            sanitize_alert_text(&alert.body, 1200),
            sanitize_alert_text(&alert.source, 120)
        ),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryState {
    pub destination: String,
    pub health: String,
    pub consecutive_failures: u32,
    pub next_attempt_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Default)]
pub struct AlertDispatcher {
    seen: HashMap<String, u64>,
    sent_window: VecDeque<u64>,
    states: HashMap<String, DeliveryState>,
}

pub const DEDUPE_WINDOW_MS: u64 = 120_000;
pub const MAX_SENDS_PER_MIN: usize = 20;

impl AlertDispatcher {
    pub fn dedupe_key(alert: &AlertPayload) -> String {
        crate::store::sha256_hex(format!("{}|{}", alert.title, alert.body).as_bytes())
    }

    pub fn should_send(&mut self, alert: &AlertPayload, now: u64) -> Result<(), String> {
        let key = Self::dedupe_key(alert);
        if let Some(ts) = self.seen.get(&key)
            && now.saturating_sub(*ts) < DEDUPE_WINDOW_MS
        {
            return Err("deduped".into());
        }
        while let Some(front) = self.sent_window.front() {
            if now.saturating_sub(*front) >= 60_000 {
                self.sent_window.pop_front();
            } else {
                break;
            }
        }
        if self.sent_window.len() >= MAX_SENDS_PER_MIN {
            return Err("rate_limited".into());
        }
        self.seen
            .retain(|_, ts| now.saturating_sub(*ts) < DEDUPE_WINDOW_MS);
        self.seen.insert(key, now);
        self.sent_window.push_back(now);
        Ok(())
    }

    pub fn record_result(&mut self, destination: &str, ok: bool, error: Option<String>, now: u64) {
        let entry = self
            .states
            .entry(destination.to_string())
            .or_insert_with(|| DeliveryState {
                destination: destination.to_string(),
                health: "healthy".into(),
                consecutive_failures: 0,
                next_attempt_ms: 0,
                last_error: None,
            });
        if ok {
            entry.health = "healthy".into();
            entry.consecutive_failures = 0;
            entry.next_attempt_ms = 0;
            entry.last_error = None;
        } else {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            let backoff_secs = 30u64.saturating_mul(1u64 << entry.consecutive_failures.min(5));
            entry.next_attempt_ms = now + backoff_secs * 1000;
            entry.health = if entry.consecutive_failures >= 3 {
                "degraded"
            } else {
                "retrying"
            }
            .into();
            entry.last_error = error.map(|e| sanitize_alert_text(&e, 200));
        }
    }

    pub fn can_attempt(&self, destination: &str, now: u64) -> bool {
        self.states
            .get(destination)
            .map(|s| now >= s.next_attempt_ms)
            .unwrap_or(true)
    }

    pub fn states(&self) -> Vec<DeliveryState> {
        self.states.values().cloned().collect()
    }
}

/// Send an alert to all configured destinations. Secrets are redacted from errors.
pub fn deliver_all(cfg: &Config, alert: &AlertPayload) -> Vec<DeliveryState> {
    let mut out = Vec::new();
    if let Some(url) = &cfg.alert_discord_webhook {
        let body = format_discord_payload(alert).to_string();
        let res = post_json(url, &body);
        out.push(state_from("discord", &res, vec![url.as_str()]));
    }
    if let Some(url) = &cfg.alert_ntfy_url {
        let token = std::env::var("SUNRISE_NTFY_TOKEN").ok();
        let (headers, body) = format_ntfy_request(alert, token.as_deref());
        let res = post_text(url, &headers, &body);
        let mut secrets = vec![url.as_str()];
        if let Some(t) = &token {
            secrets.push(t.as_str());
        }
        out.push(state_from("ntfy", &res, secrets));
    }
    out
}

fn state_from(destination: &str, res: &Result<(), String>, secrets: Vec<&str>) -> DeliveryState {
    match res {
        Ok(()) => DeliveryState {
            destination: destination.into(),
            health: "healthy".into(),
            consecutive_failures: 0,
            next_attempt_ms: 0,
            last_error: None,
        },
        Err(e) => DeliveryState {
            destination: destination.into(),
            health: "retrying".into(),
            consecutive_failures: 1,
            next_attempt_ms: now_ms() + 30_000,
            last_error: Some(redact_secrets(e, &secrets)),
        },
    }
}

fn post_json(url: &str, body: &str) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "sunrise-panel/read-only")
        .send_string(body)
        .map(|_| ())
        .map_err(|e| format!("discord delivery failed: {e}"))
}

fn post_text(url: &str, headers: &[(String, String)], body: &str) -> Result<(), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let mut req = agent.post(url).set("User-Agent", "sunrise-panel/read-only");
    for (k, v) in headers {
        req = req.set(k, v);
    }
    req.send_string(body)
        .map(|_| ())
        .map_err(|e| format!("ntfy delivery failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> AlertPayload {
        AlertPayload {
            title: "TPS drop \u{1b}[31m".into(),
            body: "smp-main TPS 11.2".into(),
            severity: "crit".into(),
            source: "sunrise-panel".into(),
            ts_ms: 1_800_000_000_000,
        }
    }

    #[test]
    fn redacts_secrets_and_sanitizes_payload() {
        let out = redact_secrets(
            "failed posting to https://discord.com/api/webhooks/abc/secret",
            &["discord.com/api/webhooks/abc/secret"],
        );
        assert!(!out.contains("secret"));
        assert!(out.contains("[REDACTED]"));
        let d = format_discord_payload(&payload()).to_string();
        assert!(d.contains("allowed_mentions"));
        assert!(!d.contains("<script>"));
        let (headers, body) = format_ntfy_request(&payload(), Some("tk_secret"));
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer tk_secret")
        );
        assert!(body.contains("smp-main"));
        assert!(!body.contains("<script>"));
    }

    #[test]
    fn dedupe_rate_limit_and_backoff() {
        let mut d = AlertDispatcher::default();
        let a = payload();
        assert!(d.should_send(&a, 1_000).is_ok());
        assert_eq!(d.should_send(&a, 2_000).unwrap_err(), "deduped");
        let mut distinct = a.clone();
        for i in 0..25 {
            distinct.body = format!("event {i}");
            let _ = d.should_send(&distinct, 2_000 + i);
        }
        let mut extra = payload();
        extra.body = "new unique alert".into();
        assert_eq!(d.should_send(&extra, 3_000).unwrap_err(), "rate_limited");
        d.record_result("discord", false, Some("timeout".into()), 10_000);
        assert!(!d.can_attempt("discord", 10_001));
        assert!(d.can_attempt("discord", 10_000 + 61_000));
        d.record_result("discord", true, None, 80_000);
        assert!(d.can_attempt("discord", 80_000));
        assert_eq!(d.states()[0].health, "healthy");
    }
}

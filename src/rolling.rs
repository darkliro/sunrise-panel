//! Persisted rolling restart state machine (maxUnavailable=1).

use serde::{Deserialize, Serialize};

pub const ROLLING_STEPS: [&str; 5] = ["drain", "save", "stop", "start", "health_probe"];
pub const MAX_ROLLING_SERVERS: usize = 32;
pub const DEFAULT_HEALTH_TIMEOUT_SECS: u16 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollingTransition {
    pub server_id: String,
    pub step: String,
    pub status: String,
    pub ts_ms: u64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollingRestartRun {
    pub run_id: String,
    pub group_id: String,
    pub server_ids: Vec<String>,
    pub current_index: usize,
    pub current_step: String,
    pub status: String,
    pub revision: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub step_started_ms: u64,
    pub drain_countdown_secs: u16,
    pub health_timeout_secs: u16,
    pub down_server: Option<String>,
    pub failed_server: Option<String>,
    pub last_error: Option<String>,
    pub transitions: Vec<RollingTransition>,
}

impl RollingRestartRun {
    pub fn current_server(&self) -> Option<&str> {
        self.server_ids.get(self.current_index).map(String::as_str)
    }

    pub fn next_server(&self) -> Option<&str> {
        self.server_ids
            .get(self.current_index + 1)
            .map(String::as_str)
    }

    pub fn active(&self) -> bool {
        self.status == "running" || self.status == "paused"
    }
}

pub fn default_health_timeout() -> u16 {
    DEFAULT_HEALTH_TIMEOUT_SECS
}

//! LAW-14 — system health gauge port for service ↔ desktop/tray.
//!
//! Schema: `mkpe.system_health/v1`

use crate::{MkpeError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const HEALTH_SCHEMA: &str = "mkpe.system_health/v1";

/// Running / stopped / degraded — written by the integrity service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Running,
    Stopped,
    Degraded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHealth {
    pub schema: String,
    pub service: String,
    pub state: HealthState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_scan_utc: Option<DateTime<Utc>>,
    pub files_checked: u64,
    pub errors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub written_utc: DateTime<Utc>,
}

impl SystemHealth {
    pub fn running(service: impl Into<String>) -> Self {
        Self {
            schema: HEALTH_SCHEMA.into(),
            service: service.into(),
            state: HealthState::Running,
            pid: Some(std::process::id()),
            last_scan_utc: None,
            files_checked: 0,
            errors: 0,
            config_path: None,
            written_utc: Utc::now(),
        }
    }

    pub fn with_scan(mut self, checked: u64, errors: u64) -> Self {
        self.last_scan_utc = Some(Utc::now());
        self.files_checked = checked;
        self.errors = errors;
        self.written_utc = Utc::now();
        if errors > 0 {
            self.state = HealthState::Degraded;
        } else {
            self.state = HealthState::Running;
        }
        self
    }

    pub fn stopped(service: impl Into<String>) -> Self {
        Self {
            schema: HEALTH_SCHEMA.into(),
            service: service.into(),
            state: HealthState::Stopped,
            pid: None,
            last_scan_utc: None,
            files_checked: 0,
            errors: 0,
            config_path: None,
            written_utc: Utc::now(),
        }
    }

    /// Fresh if written within `max_age_secs` and state is Running or Degraded.
    pub fn is_alive(&self, max_age_secs: i64) -> bool {
        matches!(self.state, HealthState::Running | HealthState::Degraded)
            && (Utc::now() - self.written_utc).num_seconds() <= max_age_secs
    }
}

/// Path order: `MKPE_DATA_DIR` (tests/portable) → ProgramData (service) → LOCALAPPDATA.
pub fn default_health_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(override_dir) = std::env::var("MKPE_DATA_DIR") {
        paths.push(PathBuf::from(override_dir).join("health.json"));
    }
    paths.push(PathBuf::from(r"C:\ProgramData\MKPE\health.json"));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        paths.push(PathBuf::from(local).join("MKPE").join("health.json"));
    }
    paths
}

pub fn write_health(path: &Path, health: &SystemHealth) -> Result<()> {
    if health.schema != HEALTH_SCHEMA {
        return Err(MkpeError::BundleError(format!(
            "unknown health schema: {}",
            health.schema
        )));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(MkpeError::IoError)?;
    }
    let json = serde_json::to_string_pretty(health)
        .map_err(|e| MkpeError::BundleError(format!("health serialize: {e}")))?;
    std::fs::write(path, json).map_err(MkpeError::IoError)?;
    Ok(())
}

pub fn read_health(path: &Path) -> Result<SystemHealth> {
    let text = std::fs::read_to_string(path).map_err(MkpeError::IoError)?;
    let health: SystemHealth = serde_json::from_str(&text)
        .map_err(|e| MkpeError::BundleError(format!("health parse: {e}")))?;
    if health.schema != HEALTH_SCHEMA {
        return Err(MkpeError::BundleError(format!(
            "unknown health schema: {}",
            health.schema
        )));
    }
    Ok(health)
}

/// First readable health file among default paths.
pub fn read_best_health() -> Option<SystemHealth> {
    for path in default_health_paths() {
        if let Ok(h) = read_health(&path) {
            return Some(h);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn health_01_roundtrip_and_alive() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("health.json");
        let h = SystemHealth::running("MKPEIntegrityService").with_scan(3, 0);
        write_health(&path, &h).unwrap();
        let loaded = read_health(&path).unwrap();
        assert_eq!(loaded.schema, HEALTH_SCHEMA);
        assert_eq!(loaded.files_checked, 3);
        assert!(loaded.is_alive(900));
    }

    #[test]
    fn health_01_unknown_schema_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("health.json");
        std::fs::write(
            &path,
            r#"{"schema":"nope","service":"x","state":"running","files_checked":0,"errors":0,"written_utc":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(read_health(&path).is_err());
    }

    #[test]
    fn health_01_stale_not_alive() {
        let mut h = SystemHealth::running("MKPEIntegrityService");
        h.written_utc = Utc::now() - chrono::Duration::seconds(10_000);
        assert!(!h.is_alive(900));
    }
}

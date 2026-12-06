//! Security, encryption, authentication, auditing, backup retention, and integrity-check posture facts.
//!
//! Unobserved fields remain `None` (never `false` or `0`) so checks lock cleanly as `Insufficient`
//! rather than claiming an unverified database has zero posture risks.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const POSTURE_SOURCE: &str = "posture";

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostureSnapshot {
    /// `true` when public network access / `PubliclyAccessible` is enabled on the server or instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub public_network_access: Option<bool>,
    /// `true` when private endpoints / VPC-only connectivity are confirmed active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub private_endpoint_only: Option<bool>,
    /// `true` when transport encryption (TLS/SSL) is strictly enforced for client connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tls_enforced: Option<bool>,
    /// Configured minimum TLS version string when reported (e.g. `"1.2"`, `"1.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub min_tls_version: Option<String>,
    /// Active unencrypted client sessions observed during the snapshot, if inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unencrypted_sessions: Option<u64>,
    /// `true` when SQL / local password authentication is enabled (as opposed to Entra/IAM-only auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub password_auth_enabled: Option<bool>,
    /// `true` when server or database security auditing is confirmed enabled in the engine or server policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub auditing_enabled: Option<bool>,
    /// Cloud-exported database log streams observed on the control plane (e.g. RDS `EnabledCloudwatchLogsExports`).
    /// Kept separate from `auditing_enabled`: exporting general engine logs is not security auditing, and in-engine
    /// extensions such as `pgaudit` may audit locally when CloudWatch log export is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub exported_log_types: Option<Vec<String>>,
    /// Configured point-in-time / automated backup retention window in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub backup_retention_days: Option<u32>,
    /// Age in days since the most recent completed full database backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_full_backup_days: Option<f64>,
    /// Age in days since the last known-good physical integrity check (`DBCC CHECKDB` / `dbccLastKnownGood`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_integrity_check_days: Option<f64>,
    /// Non-secret coverage notes describing partial control-plane or catalog visibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_notes: Vec<String>,
}

/// Worst-case positive local-to-UTC timezone offset on Earth (UTC+14, Line Islands).
/// Subtracting 14 hours when comparing an offset-free local engine timestamp against a UTC observation clock
/// guarantees unknown server timezones never exaggerate backup or `DBCC CHECKDB` age across check thresholds.
const MAX_LOCAL_AHEAD_OF_UTC_SECS: i64 = 14 * 3_600;

impl PostureSnapshot {
    pub fn has_any_observation(&self) -> bool {
        self.public_network_access.is_some()
            || self.private_endpoint_only.is_some()
            || self.tls_enforced.is_some()
            || self.min_tls_version.is_some()
            || self.unencrypted_sessions.is_some()
            || self.password_auth_enabled.is_some()
            || self.auditing_enabled.is_some()
            || self.exported_log_types.is_some()
            || self.backup_retention_days.is_some()
            || self.last_full_backup_days.is_some()
            || self.last_integrity_check_days.is_some()
            || !self.coverage_notes.is_empty()
    }

    /// Merge complementary posture sources (e.g. database catalog/DMV facts + cloud control-plane settings)
    /// without overwriting already-established fields.
    pub fn merge(&mut self, other: Self) {
        if self.public_network_access.is_none() {
            self.public_network_access = other.public_network_access;
        }
        if self.private_endpoint_only.is_none() {
            self.private_endpoint_only = other.private_endpoint_only;
        }
        if self.tls_enforced.is_none() {
            self.tls_enforced = other.tls_enforced;
        }
        if self.min_tls_version.is_none() {
            self.min_tls_version = other.min_tls_version;
        }
        if self.unencrypted_sessions.is_none() {
            self.unencrypted_sessions = other.unencrypted_sessions;
        }
        if self.password_auth_enabled.is_none() {
            self.password_auth_enabled = other.password_auth_enabled;
        }
        if self.auditing_enabled.is_none() {
            self.auditing_enabled = other.auditing_enabled;
        }
        if self.exported_log_types.is_none() {
            self.exported_log_types = other.exported_log_types;
        }
        if self.backup_retention_days.is_none() {
            self.backup_retention_days = other.backup_retention_days;
        }
        if self.last_full_backup_days.is_none() {
            self.last_full_backup_days = other.last_full_backup_days;
        }
        if self.last_integrity_check_days.is_none() {
            self.last_integrity_check_days = other.last_integrity_check_days;
        }
        for note in other.coverage_notes {
            if !self.coverage_notes.contains(&note) {
                self.coverage_notes.push(note);
            }
        }
    }
}

/// Conservative lower-bound age in days for an offset-free SQL Server timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]`)
/// relative to a canonical RFC3339 UTC observation timestamp. Sentinel dates (`1900-01-01`, `1753-01-01`,
/// `0001-01-01`) return `None`.
pub fn conservative_offset_free_age_days(without_offset: &str, observed_utc: &str) -> Option<f64> {
    let trimmed = without_offset.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("1900-01-01")
        || trimmed.starts_with("1753-01-01")
        || trimmed.starts_with("0001-01-01")
    {
        return None;
    }
    let observed = chrono::DateTime::parse_from_rfc3339(observed_utc).ok()?.with_timezone(&chrono::Utc);
    let naive = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f"))
        .ok()?;
    let raw_secs = observed.naive_utc().signed_duration_since(naive).num_seconds();
    if raw_secs < -MAX_LOCAL_AHEAD_OF_UTC_SECS {
        return None;
    }
    let conservative_secs = (raw_secs - MAX_LOCAL_AHEAD_OF_UTC_SECS).max(0);
    Some((conservative_secs as f64) / 86_400.0)
}

#[cfg(test)]
mod tests {
    use super::{
        Deserialize, MAX_LOCAL_AHEAD_OF_UTC_SECS, PostureSnapshot, Serialize, TS, conservative_offset_free_age_days,
    };

    #[test]
    fn conservative_age_subtracts_max_positive_timezone_and_rejects_sentinels() {
        assert_eq!(conservative_offset_free_age_days("1900-01-01T00:00:00", "2026-03-20T12:00:00Z"), None);
        // 15 days 0h nominal minus 14h conservative timezone allowance = 14.4166... days (> 14.0).
        let age = conservative_offset_free_age_days("2026-03-05T12:00:00", "2026-03-20T12:00:00Z").unwrap();
        assert!((age - (15.0 - 14.0 / 24.0)).abs() < 1e-6);
    }

    #[test]
    fn merge_combines_db_and_cloud_posture_without_overwriting_existing_observations() {
        let mut db = PostureSnapshot {
            unencrypted_sessions: Some(2),
            last_integrity_check_days: Some(21.0),
            coverage_notes: vec!["db-note".into()],
            ..Default::default()
        };
        db.merge(PostureSnapshot {
            public_network_access: Some(true),
            unencrypted_sessions: Some(0),
            backup_retention_days: Some(3),
            coverage_notes: vec!["db-note".into(), "cloud-note".into()],
            ..Default::default()
        });
        assert_eq!(db.unencrypted_sessions, Some(2));
        assert_eq!(db.public_network_access, Some(true));
        assert_eq!(db.backup_retention_days, Some(3));
        assert_eq!(db.last_integrity_check_days, Some(21.0));
        assert_eq!(db.coverage_notes, vec!["db-note", "cloud-note"]);
    }
}

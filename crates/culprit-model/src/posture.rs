//! Security, encryption, authentication, auditing, backup retention, and integrity-check posture facts.
//!
//! Unobserved fields remain `None` (never `false` or `0`) so checks lock cleanly as `Insufficient`
//! rather than claiming an unverified database has zero posture risks.

use crate::LocalizedText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const POSTURE_SOURCE: &str = "posture";
/// The read of an engine that says whether its server keeps an audit trail. It records which right is missing.
pub const AUDIT_TRAIL_SOURCE: &str = "audit-trail";

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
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
    /// Age in days of a database whose backup history was read in full and holds no usable full backup. The history
    /// may have been cleaned up or be kept on another replica, so this isn't the age of a backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub days_without_full_backup: Option<f64>,
    /// Age in days since the last known-good physical integrity check (`DBCC CHECKDB` / `dbccLastKnownGood`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_integrity_check_days: Option<f64>,
    /// Age in days of a database for which the server has no successful integrity check on record. A check of a
    /// restored copy or of another replica isn't recorded here, so this isn't the age of a check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub days_without_integrity_check: Option<f64>,
    /// Whether the server writes a checksum with each page, so that it notices when the disk gives a damaged one back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_checksums: Option<bool>,
    /// Non-secret coverage notes describing partial control-plane or catalog visibility.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_notes: Vec<LocalizedText>,
}

/// What a read says about the upkeep of a database. Without a backup or a check on record, only the age of the database
/// is known. That must never pass for the age of one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UpkeepReading {
    LastFullBackup { days: f64 },
    NoFullBackup { database_days: f64 },
    LastIntegrityCheck { days: f64 },
    NoIntegrityCheck { database_days: f64 },
}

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
            || self.days_without_full_backup.is_some()
            || self.last_integrity_check_days.is_some()
            || self.days_without_integrity_check.is_some()
            || self.page_checksums.is_some()
            || !self.coverage_notes.is_empty()
    }

    /// Compare the recorded source independently of the reader language and any cached rendering.
    pub fn record_coverage_note(&mut self, note: LocalizedText) {
        let known = self.coverage_notes.iter().any(|existing| match note.source() {
            Some(source) => existing.source() == Some(source),
            None => existing == &note,
        });
        if !known {
            self.coverage_notes.push(note);
        }
    }

    pub fn record(&mut self, reading: UpkeepReading) {
        match reading {
            UpkeepReading::LastFullBackup { days } => self.last_full_backup_days = Some(days),
            UpkeepReading::NoFullBackup { database_days } => self.days_without_full_backup = Some(database_days),
            UpkeepReading::LastIntegrityCheck { days } => self.last_integrity_check_days = Some(days),
            UpkeepReading::NoIntegrityCheck { database_days } => {
                self.days_without_integrity_check = Some(database_days)
            }
        }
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
        if self.days_without_full_backup.is_none() {
            self.days_without_full_backup = other.days_without_full_backup;
        }
        if self.last_integrity_check_days.is_none() {
            self.last_integrity_check_days = other.last_integrity_check_days;
        }
        if self.days_without_integrity_check.is_none() {
            self.days_without_integrity_check = other.days_without_integrity_check;
        }
        if self.page_checksums.is_none() {
            self.page_checksums = other.page_checksums;
        }
        for note in other.coverage_notes {
            self.record_coverage_note(note);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PostureSnapshot;

    /// The server and the provider's own interface each know a part. What the one said doesn't change because of the other.
    #[test]
    fn a_second_source_only_adds_what_the_first_one_did_not_know() {
        let known = |yes: bool, name: &str, number: u32| PostureSnapshot {
            public_network_access: Some(yes),
            private_endpoint_only: Some(yes),
            tls_enforced: Some(yes),
            min_tls_version: Some(name.into()),
            unencrypted_sessions: Some(number.into()),
            password_auth_enabled: Some(yes),
            auditing_enabled: Some(yes),
            exported_log_types: Some(vec![name.into()]),
            backup_retention_days: Some(number),
            last_full_backup_days: Some(number.into()),
            days_without_full_backup: Some(number.into()),
            last_integrity_check_days: Some(number.into()),
            days_without_integrity_check: Some(number.into()),
            page_checksums: Some(yes),
            coverage_notes: vec![],
        };
        let (first, second) = (known(true, "1.2", 7), known(false, "1.0", 30));
        let merged = |mut posture: PostureSnapshot| {
            posture.merge(second.clone());
            posture
        };
        assert_eq!(merged(PostureSnapshot::default()), second);
        assert_eq!(merged(first.clone()), first);
    }

    #[test]
    fn coverage_deduplicates_by_recipe_after_storage_and_preserves_distinct_raw_notes() {
        let recipe = crate::message!("common.error.database.timeout");
        let mut stored = crate::LocalizedText::new(recipe.clone());
        stored.clear_rendered();
        let mut posture = PostureSnapshot { coverage_notes: vec![stored], ..Default::default() };
        posture.record_coverage_note(recipe.clone().into());
        posture.record_coverage_note(crate::LocalizedText::engine(recipe.render()));
        assert_eq!(posture.coverage_notes.len(), 2);
        assert_eq!(posture.coverage_notes[0].source(), Some(&recipe));
        assert!(posture.coverage_notes[1].source().is_none());
    }

    #[test]
    fn each_value_alone_is_an_observation() {
        let empty = PostureSnapshot::default;
        assert!(!empty().has_any_observation());
        for (field, alone) in [
            ("public_network_access", PostureSnapshot { public_network_access: Some(false), ..empty() }),
            ("private_endpoint_only", PostureSnapshot { private_endpoint_only: Some(false), ..empty() }),
            ("tls_enforced", PostureSnapshot { tls_enforced: Some(false), ..empty() }),
            ("min_tls_version", PostureSnapshot { min_tls_version: Some("1.2".into()), ..empty() }),
            ("unencrypted_sessions", PostureSnapshot { unencrypted_sessions: Some(0), ..empty() }),
            ("password_auth_enabled", PostureSnapshot { password_auth_enabled: Some(false), ..empty() }),
            ("auditing_enabled", PostureSnapshot { auditing_enabled: Some(false), ..empty() }),
            ("exported_log_types", PostureSnapshot { exported_log_types: Some(Vec::new()), ..empty() }),
            ("backup_retention_days", PostureSnapshot { backup_retention_days: Some(0), ..empty() }),
            ("last_full_backup_days", PostureSnapshot { last_full_backup_days: Some(0.0), ..empty() }),
            ("days_without_full_backup", PostureSnapshot { days_without_full_backup: Some(0.0), ..empty() }),
            ("last_integrity_check_days", PostureSnapshot { last_integrity_check_days: Some(0.0), ..empty() }),
            ("page_checksums", PostureSnapshot { page_checksums: Some(true), ..empty() }),
            (
                "coverage_notes",
                PostureSnapshot { coverage_notes: vec![crate::LocalizedText::engine("note")], ..empty() },
            ),
        ] {
            assert!(alone.has_any_observation(), "{field}");
        }
    }

    #[test]
    fn merge_combines_db_and_cloud_posture_without_overwriting_existing_observations() {
        let mut db = PostureSnapshot {
            unencrypted_sessions: Some(2),
            days_without_full_backup: Some(40.0),
            last_integrity_check_days: Some(21.0),
            coverage_notes: vec![crate::LocalizedText::engine("db-note")],
            ..Default::default()
        };
        db.merge(PostureSnapshot {
            public_network_access: Some(true),
            unencrypted_sessions: Some(0),
            backup_retention_days: Some(3),
            days_without_full_backup: Some(1.0),
            coverage_notes: vec![crate::LocalizedText::engine("db-note"), crate::LocalizedText::engine("cloud-note")],
            ..Default::default()
        });
        assert_eq!(db.unencrypted_sessions, Some(2));
        assert_eq!(db.public_network_access, Some(true));
        assert_eq!(db.backup_retention_days, Some(3));
        assert_eq!(db.days_without_full_backup, Some(40.0));
        assert_eq!(db.last_integrity_check_days, Some(21.0));
        assert_eq!(
            db.coverage_notes.iter().map(crate::LocalizedText::text).collect::<Vec<_>>(),
            ["db-note", "cloud-note"]
        );
    }

    /// That the server has no check on record was observed too, and another source doesn't replace it.
    #[test]
    fn a_missing_record_of_an_integrity_check_is_an_observation_that_a_merge_keeps() {
        let unrecorded = |days| PostureSnapshot { days_without_integrity_check: Some(days), ..Default::default() };
        assert!(unrecorded(400.0).has_any_observation());
        let mut merged = PostureSnapshot::default();
        merged.merge(unrecorded(400.0));
        merged.merge(unrecorded(3.0));
        assert_eq!(merged, unrecorded(400.0));
    }
}

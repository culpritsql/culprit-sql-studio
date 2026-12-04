//! Authority for selected-only native backup metadata. Media, restore and recovery operations are outside the read.

use std::collections::BTreeSet;

use culprit_model::{Error, ErrorCode, ObservationBounds, Result, UtcInstant};
use culprit_mssql_portable::ID;
use culprit_protocol::{CollectionStop, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion,
    authority::{changed, invalid, native_clock, native_datetime, native_guid, native_id, ordered},
    declared_read::{ReadRoute, ScanPolicy},
};

pub const SOURCE: &str = "database backup history";
pub const MAX_ROWS: u32 = 64;
pub const SCAN: ScanPolicy = ScanPolicy::Never;

pub const fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    SCAN.allows(route) && (version.is_azure_database() || version.is_local_instance())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "layout", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum BackupAuthority {
    Msdb {
        database: LocalDatabaseAuthority,
    },
    Azure {
        database: AzureDatabaseAuthority,
        database_id: u32,
        /// Some(false) is the conventional layout. Unknown and Hyperscale cannot establish an empty roster.
        hyperscale: Option<bool>,
    },
}

impl BackupAuthority {
    fn database_id(&self) -> Option<u32> {
        match self {
            Self::Msdb { database } => database.database_id(),
            Self::Azure { database_id, .. } => native_id(*database_id).then_some(*database_id),
        }
    }

    fn matches(&self, version: SqlServerVersion, context: &NativeReadContext) -> bool {
        context.database_writable.is_some()
            && self.database_id().is_some()
            && match self {
                Self::Msdb { database } => version.is_local_instance() && database.matches(context),
                Self::Azure { database, .. } => {
                    version.is_azure_database() && context.database_writable == Some(true) && database.matches(context)
                }
            }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct BackupLayout {
    pub version: SqlServerVersion,
    pub authority: BackupAuthority,
    /// Result of comparing the catalog projection to the expected column types/scale/precision.
    pub columns_match: bool,
    pub observed_at: UtcInstant,
}

pub struct BackupWitness {
    context: NativeReadContext,
    layout: BackupLayout,
}

impl BackupWitness {
    /// Bind the native scope and the observed layout. A bound unavailable layout may explain coverage.
    pub fn bind(context: NativeReadContext, layout: BackupLayout) -> Result<Self> {
        if !layout.authority.matches(layout.version, &context)
            || !ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(layout.observed_at.as_str()))
        {
            return changed();
        }
        Ok(Self { context, layout })
    }

    /// The host calls this before reading history. No history probe is authorized by an unknown layout.
    pub fn require_layout(&self) -> Result<()> {
        if let BackupAuthority::Azure { hyperscale, .. } = &self.layout.authority {
            match hyperscale {
                Some(true) => {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        culprit_model::t!("view.backup_history.limit.hyperscale"),
                    ));
                }
                None => return Err(CollectionStop::SourceUnavailable.error()),
                Some(false) => {}
            }
        }
        if !self.layout.columns_match {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok(())
    }

    /// Check a successful same-session re-probe. The host verifies session generation and fences a failed read.
    pub fn recheck(&self, after: &Self) -> Result<()> {
        if self.context.target != after.context.target
            || self.context.partition != after.context.partition
            || self.context.database_writable != after.context.database_writable
            || self.layout.version != after.layout.version
            || self.layout.authority != after.layout.authority
            || self.layout.columns_match != after.layout.columns_match
            || ObservationBounds::new(&self.context.observed_until, &after.context.observed_from).is_none()
            || !ordered(&self.layout.observed_at, &after.layout.observed_at)
        {
            return changed();
        }
        Ok(())
    }

    /// Validate every returned row including lookahead. Return only the prefix the caller budget admitted.
    pub fn retained_prefix<'a>(&self, rows: &'a [BackupRow], limit: u32) -> Result<&'a [BackupRow]> {
        self.require_layout()?;
        if !(1..=MAX_ROWS).contains(&limit) || rows.len() > limit as usize + 1 {
            return Err(CollectionStop::RowLimit.error());
        }
        let mut native_keys = BTreeSet::new();
        let mut msdb_keys = BTreeSet::new();
        for row in rows {
            self.check_row(row)?;
            let unique = native_keys.insert(row.record.native_id().to_ascii_lowercase())
                && match &row.record {
                    MssqlBackupRecord::Msdb(row) => msdb_keys.insert(row.backup_set_id),
                    MssqlBackupRecord::AzureSqlDatabase(_) => true,
                };
            if !unique {
                return invalid();
            }
        }
        Ok(&rows[..rows.len().min(limit as usize)])
    }

    fn check_row(&self, row: &BackupRow) -> Result<()> {
        let native = self.context.target.database().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if self.layout.authority.database_id() != Some(row.database_id)
            || row.database != native.database
            || Some(row.writable) != self.context.database_writable
            || !ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(row.observed_at.as_str()))
        {
            return changed();
        }
        match (&self.layout.authority, &row.identity, &row.record) {
            (
                BackupAuthority::Msdb { database },
                BackupRowAuthority::Msdb { database_guid, recovery_fork_guid },
                MssqlBackupRecord::Msdb(record),
            ) if database.qualifier("database_guid").is_some_and(|guid| guid.eq_ignore_ascii_case(database_guid))
                && database
                    .qualifier("recovery_fork_guid")
                    .is_some_and(|guid| guid.eq_ignore_ascii_case(recovery_fork_guid))
                && record.database_guid.eq_ignore_ascii_case(database_guid)
                && record.database_name == native.database =>
            {
                if record.is_valid() {
                    Ok(())
                } else {
                    invalid()
                }
            }
            (
                BackupAuthority::Azure { database, .. },
                BackupRowAuthority::Azure(actual),
                MssqlBackupRecord::AzureSqlDatabase(record),
            ) if database.logical_guid.eq_ignore_ascii_case(&actual.logical_guid)
                && database.physical_guid.eq_ignore_ascii_case(&actual.physical_guid)
                && record.logical_database_id.eq_ignore_ascii_case(&database.logical_guid) =>
            {
                if record.is_valid() {
                    Ok(())
                } else {
                    invalid()
                }
            }
            _ => changed(),
        }
    }
}

/// Selector values from the same statement as a history row. Historical forks in the record are independent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum BackupRowAuthority {
    Msdb { database_guid: String, recovery_fork_guid: String },
    Azure(AzureDatabaseAuthority),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct BackupRow {
    pub database: String,
    pub database_id: u32,
    pub writable: bool,
    pub observed_at: UtcInstant,
    pub identity: BackupRowAuthority,
    pub record: MssqlBackupRecord,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum MssqlBackupType {
    Database,
    DifferentialDatabase,
    Log,
    File,
    DifferentialFile,
    Partial,
    DifferentialPartial,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlAzureSqlBackup {
    pub backup_file_id: String,
    pub logical_database_id: String,
    pub physical_database_name: String,
    pub logical_server_name: String,
    pub logical_database_name: String,
    /// Native datetime2(7), without a documented offset. The UTC observation point is separate.
    pub started_without_offset: String,
    pub finished_without_offset: String,
    pub backup_type: MssqlBackupType,
    pub in_retention: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlBackupLsns {
    #[serde(deserialize_with = "Option::deserialize")]
    pub first: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub checkpoint: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_backup: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub differential_base: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub fork_point: Option<String>,
}
impl MssqlBackupLsns {
    fn is_valid(&self) -> bool {
        [&self.first, &self.last, &self.checkpoint, &self.database_backup, &self.differential_base, &self.fork_point]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| native_decimal(value, 25)))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlBackupFlags {
    #[serde(deserialize_with = "Option::deserialize")]
    pub copy_only: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub snapshot: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub checksums: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub damaged: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub begins_log_chain: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub incomplete_metadata: Option<bool>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlBackupSoftware {
    #[serde(deserialize_with = "Option::deserialize")]
    pub vendor_id: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub major: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub minor: Option<u8>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub build: Option<i16>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlMsdbBackup {
    pub backup_set_id: u32,
    pub backup_set_uuid: String,
    pub database_guid: String,
    pub database_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub family_guid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub first_recovery_fork_guid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub last_recovery_fork_guid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub started_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub finished_without_offset: Option<String>,
    /// Native quarter-hour offset at backup start. NULL and127 remain distinct unknown representations.
    #[serde(deserialize_with = "Option::deserialize")]
    pub time_zone_quarter_hours: Option<i16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub backup_type: Option<MssqlBackupType>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub size_bytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub compressed_size_bytes: Option<String>,
    /// Historical database-derived context; none identifies a current session, application or service owner.
    #[serde(deserialize_with = "Option::deserialize")]
    pub initiator_user_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub server_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub machine_name: Option<String>,
    pub software: MssqlBackupSoftware,
    pub lsns: MssqlBackupLsns,
    pub flags: MssqlBackupFlags,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum MssqlBackupRecord {
    AzureSqlDatabase(Box<MssqlAzureSqlBackup>),
    Msdb(Box<MssqlMsdbBackup>),
}
impl MssqlBackupRecord {
    pub fn native_id(&self) -> &str {
        match self {
            Self::AzureSqlDatabase(row) => &row.backup_file_id,
            Self::Msdb(row) => &row.backup_set_uuid,
        }
    }

    pub fn backup_type(&self) -> Option<MssqlBackupType> {
        match self {
            Self::AzureSqlDatabase(row) => Some(row.backup_type),
            Self::Msdb(row) => row.backup_type,
        }
    }
}

impl MssqlAzureSqlBackup {
    fn is_valid(&self) -> bool {
        native_guid(&self.backup_file_id)
            && [&self.physical_database_name, &self.logical_server_name, &self.logical_database_name]
                .iter()
                .all(|label| native_label(label))
            && matches!(
                self.backup_type,
                MssqlBackupType::Database | MssqlBackupType::DifferentialDatabase | MssqlBackupType::Log
            )
            && native_datetime(&self.started_without_offset, "0001", 7)
            && native_datetime(&self.finished_without_offset, "0001", 7)
    }
}

impl MssqlMsdbBackup {
    fn is_valid(&self) -> bool {
        native_id(self.backup_set_id)
            && native_guid(&self.backup_set_uuid)
            && native_label(&self.database_name)
            && [&self.family_guid, &self.first_recovery_fork_guid, &self.last_recovery_fork_guid]
                .into_iter()
                .all(|id| id.as_deref().is_none_or(native_guid))
            && [&self.started_without_offset, &self.finished_without_offset]
                .into_iter()
                .all(|time| time.as_deref().is_none_or(native_clock))
            && self.time_zone_quarter_hours.is_none_or(|zone| (-48..=48).contains(&zone) || zone == 127)
            && [&self.size_bytes, &self.compressed_size_bytes]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(|value| native_decimal(value, 20)))
            && [&self.initiator_user_name, &self.server_name, &self.machine_name]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(native_label))
            && self.lsns.is_valid()
    }
}

fn native_label(value: &str) -> bool {
    value.encode_utf16().count() <= 128
}

fn native_decimal(value: &str, max_digits: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_digits
        && (value.len() == 1 || !value.starts_with('0'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests;

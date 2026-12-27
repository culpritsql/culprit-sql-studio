//! SQL Server backup records shared by interpretation and presentation.
use culprit_model::NativeIdentity;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlBackupHistoryProfile {
    AzureSqlDatabase,
    SqlServerMsdb,
    ManagedInstanceMsdb,
}

/// Original read authority, independent of the historical names, initiator and recovery forks in each record.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlBackupHistoryScope {
    pub profile: MssqlBackupHistoryProfile,
    pub database_id: u32,
    pub native_database: NativeIdentity,
    /// Native deployment evidence. Unknown cannot establish an available empty Azure backup population.
    #[serde(deserialize_with = "Option::deserialize")]
    pub hyperscale: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
#[ts(export)]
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
#[ts(export)]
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
#[ts(export)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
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
#[ts(export)]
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
#[ts(export)]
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
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlBackupRecord {
    AzureSqlDatabase(Box<MssqlAzureSqlBackup>),
    Msdb(Box<MssqlMsdbBackup>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct BackupHistoryEntry {
    pub observation_key: String,
    pub observed_at: String,
    pub native: MssqlBackupRecord,
    pub title: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct BackupHistoryReport<NativeContext> {
    pub context: NativeContext,
    pub scope: MssqlBackupHistoryScope,
    pub source: StateSourceCoverage,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<BackupHistoryEntry>,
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

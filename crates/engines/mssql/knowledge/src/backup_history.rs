//! Authority for selected-only native backup metadata. Media, restore and recovery operations are outside the read.

pub mod reads;
use std::collections::BTreeSet;

use culprit_model::{
    EngineId, Error, ErrorCode, NativeIdentity, ObservationBounds, OwnerVisitor, OwnerWalkResult, Result,
    SharedResourceKind, SourceState, StateSourceCoverage, UtcInstant,
};
use culprit_mssql_portable::ID;
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion,
    authority::{changed, invalid, native_datetime, native_guid, native_id, ordered},
    declared_read::{ReadRoute, ScanPolicy},
};

mod decode;
mod render;
pub use render::explain;

mod sql;
pub use sql::{history_sql, metadata_sql};

pub const SOURCE: &str = crate::read_sources::resources::BACKUP_HISTORY.id;
pub const MAX_ROWS: u32 = 64;
pub const SCAN: ScanPolicy = ScanPolicy::Never;

pub const fn available(version: SqlServerVersion, route: ReadRoute) -> bool {
    SCAN.allows(route) && (version.is_azure_database() || version.is_local_instance())
}

pub fn valid_coverage(coverage: &StateSourceCoverage, records: u32) -> bool {
    records <= MAX_ROWS
        && coverage.source == SOURCE
        && coverage.records == records
        && !coverage.complete_scope
        && matches!(coverage.state, SourceState::Partial | SourceState::Unavailable)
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

/// One bounded native read, including the scope and coverage of an empty or unavailable row set.
pub struct BackupHistoryFrame {
    pub context: NativeReadContext,
    pub scope: MssqlBackupHistoryScope,
    pub coverage: StateSourceCoverage,
    pub records: Vec<MssqlBackupHistoryObservation>,
}

pub struct BackupWitness {
    context: NativeReadContext,
    layout: BackupLayout,
}

impl BackupWitness {
    pub fn observed_until(&self) -> &str {
        &self.context.observed_until
    }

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
        let mut keys = BackupKeys::default();
        for row in rows {
            self.check_row(row)?;
            if !keys.insert(&row.record) {
                return invalid();
            }
        }
        Ok(&rows[..rows.len().min(limit as usize)])
    }

    pub fn into_original(
        &self,
        row: BackupRow,
        scope: &MssqlBackupHistoryScope,
        position: u32,
    ) -> Result<MssqlBackupHistoryObservation> {
        self.require_layout()?;
        self.check_row(&row)?;
        if !scope.matches_layout(&self.layout) {
            return changed();
        }
        let point = MssqlBackupHistoryObservation {
            context: self.context.clone(),
            scope: scope.clone(),
            observed_at: row.observed_at.to_string(),
            position,
            record: row.record,
        };
        if !point.is_valid() {
            return invalid();
        }
        Ok(point)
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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum MssqlBackupHistoryProfile {
    AzureSqlDatabase,
    SqlServerMsdb,
    ManagedInstanceMsdb,
}

/// Original read authority, independent of the historical names, initiator and recovery forks in each record.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct MssqlBackupHistoryScope {
    pub profile: MssqlBackupHistoryProfile,
    pub database_id: u32,
    pub native_database: NativeIdentity,
    /// Native deployment evidence. Unknown cannot establish an available empty Azure backup population.
    #[serde(deserialize_with = "Option::deserialize")]
    pub hyperscale: Option<bool>,
}
impl MssqlBackupHistoryScope {
    fn matches_layout(&self, layout: &BackupLayout) -> bool {
        if layout.authority.database_id() != Some(self.database_id) {
            return false;
        }
        match (&layout.authority, self.profile) {
            (BackupAuthority::Azure { database, hyperscale, .. }, MssqlBackupHistoryProfile::AzureSqlDatabase) => {
                self.hyperscale == *hyperscale
                    && self.native_database.id.eq_ignore_ascii_case(&database.logical_guid)
                    && self
                        .native_database
                        .qualifiers
                        .get("physical_database_guid")
                        .is_some_and(|id| id.eq_ignore_ascii_case(&database.physical_guid))
            }
            (BackupAuthority::Msdb { database }, profile) => {
                let observed_profile = if layout.version.edition == 8 {
                    MssqlBackupHistoryProfile::ManagedInstanceMsdb
                } else {
                    MssqlBackupHistoryProfile::SqlServerMsdb
                };
                profile == observed_profile && self.native_database == database.identity
            }
            _ => false,
        }
    }

    pub fn accepts_coverage(&self, coverage: &StateSourceCoverage, records: u32) -> bool {
        valid_coverage(coverage, records)
            && (self.profile != MssqlBackupHistoryProfile::AzureSqlDatabase
                || self.hyperscale == Some(false)
                || (coverage.state == SourceState::Unavailable && records == 0))
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        if !context.is_valid()
            || context.database_writable.is_none()
            || !(1..=i32::MAX as u32).contains(&self.database_id)
            || !self.native_database.is_valid()
        {
            return false;
        }
        let CollectionTarget::Database(database) = &context.target else { return false };
        if database.engine != ID {
            return false;
        }
        let qualifiers = &self.native_database.qualifiers;
        match self.profile {
            MssqlBackupHistoryProfile::AzureSqlDatabase => {
                context.partition == SourcePartition::Target
                    && context.database_writable == Some(true)
                    && database.incarnation.as_ref().is_some_and(|id| id == &self.native_database.id)
                    && qualifiers.get("kind").is_some_and(|kind| kind == "azure-sql-logical-database")
                    && qualifiers.contains_key("physical_database_guid")
            }
            MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb => {
                self.hyperscale.is_none()
                    && context.has_qualified_local_owner()
                    && matches!(&context.partition,SourcePartition::InstanceLocal{member:Some(member),..} if member.kind==SharedResourceKind::Instance)
                    && self.native_database.id == self.database_id.to_string()
                    && qualifiers.get("kind").is_some_and(|kind| kind == "sql-server-local-database-recovery-epoch")
                    && [
                        "database_created_without_offset",
                        "database_file_guid",
                        "database_guid",
                        "recovery_fork_guid",
                        "instance_epoch",
                    ]
                    .iter()
                    .all(|key| qualifiers.contains_key(*key))
                    && serde_json::to_vec(&self.native_database).ok().is_some_and(|raw| {
                        context.partition.native_epoch() == Some(culprit_model::plan::digest(&raw).as_str())
                    })
            }
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID, validate = Self::validate_admission)]
pub struct MssqlBackupHistoryObservation {
    pub context: NativeReadContext,
    pub scope: MssqlBackupHistoryScope,
    pub observed_at: String,
    pub position: u32,
    pub record: MssqlBackupRecord,
}
impl MssqlBackupHistoryObservation {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        self.scope.matches_context(&self.context)
            && (1..=MAX_ROWS).contains(&self.position)
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && self.record.is_valid_for(&self.scope, &self.context)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return invalid();
        }
        serde_json::to_vec(&(&self.scope, self.record.native_id()))
            .map(|raw| culprit_model::plan::digest(&raw))
            .map_err(|_| CollectionStop::InvalidPage.error())
    }
    pub fn fits_original(&self, context: &NativeReadContext, scope: &MssqlBackupHistoryScope, records: u32) -> bool {
        self.is_valid() && &self.context == context && &self.scope == scope && self.position <= records
    }
}

/// Native UUIDs and MSDB primary keys are independently unique in one returned source roster.
pub fn backup_history_roster_is_unique<'a>(records: impl IntoIterator<Item = &'a MssqlBackupRecord>) -> bool {
    let mut keys = BackupKeys::default();
    records.into_iter().all(|record| keys.insert(record))
}

#[derive(Default)]
struct BackupKeys {
    ids: BTreeSet<String>,
    msdb_sets: BTreeSet<u32>,
}

impl BackupKeys {
    fn insert(&mut self, record: &MssqlBackupRecord) -> bool {
        self.ids.insert(record.native_id().to_ascii_lowercase())
            && match record {
                MssqlBackupRecord::AzureSqlDatabase(_) => true,
                MssqlBackupRecord::Msdb(row) => self.msdb_sets.insert(row.backup_set_id),
            }
    }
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

    fn is_valid_for(&self, scope: &MssqlBackupHistoryScope, context: &NativeReadContext) -> bool {
        match (scope.profile, self) {
            (MssqlBackupHistoryProfile::AzureSqlDatabase, Self::AzureSqlDatabase(row)) => {
                scope.hyperscale == Some(false)
                    && row.logical_database_id.eq_ignore_ascii_case(&scope.native_database.id)
                    && row.is_valid()
            }
            (
                MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb,
                Self::Msdb(row),
            ) => {
                scope
                    .native_database
                    .qualifiers
                    .get("database_guid")
                    .is_some_and(|guid| row.database_guid.eq_ignore_ascii_case(guid))
                    && context.target.database().is_some_and(|database| row.database_name == database.database)
                    && row.is_valid()
            }
            _ => false,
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
            && backup_clock(&self.started_without_offset, "0001")
            && backup_clock(&self.finished_without_offset, "0001")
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
                .all(|time| time.as_deref().is_none_or(|value| backup_clock(value, "1753")))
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

fn backup_clock(value: &str, minimum_year: &str) -> bool {
    value.len() == 27 && native_datetime(value, minimum_year, 7)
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct BackupHistoryEntry {
    pub observation_key: String,
    pub observed_at: String,
    pub native: MssqlBackupRecord,
    pub title: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct BackupHistoryReport {
    pub context: NativeReadContext,
    pub scope: MssqlBackupHistoryScope,
    pub source: StateSourceCoverage,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<BackupHistoryEntry>,
}

impl BackupHistoryReport {
    pub fn last_full_backup_days(&self) -> Option<f64> {
        if !self.read_complete
            || self.source_state == SourceState::Unavailable
            || self.source.error_code.is_some()
            || matches!(self.source.stopped, Some(CollectionStop::TimedOut | CollectionStop::Cancelled))
            || (self.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase
                && self.scope.hyperscale != Some(false))
        {
            return None;
        }
        let youngest_full_age = self
            .entries
            .iter()
            .filter(|entry| {
                entry.native.backup_type() == Some(MssqlBackupType::Database)
                    && !matches!(&entry.native, MssqlBackupRecord::Msdb(b) if b.flags.damaged == Some(true))
            })
            .filter_map(|entry| match &entry.native {
                MssqlBackupRecord::AzureSqlDatabase(b) => Some(b.finished_without_offset.as_str()),
                MssqlBackupRecord::Msdb(b) => b.finished_without_offset.as_deref(),
            })
            .filter_map(|finished| {
                crate::native_time::conservative_offset_free_age_days(finished, &self.context.observed_until)
            })
            .min_by(|a, b| a.total_cmp(b));

        youngest_full_age.or_else(|| {
            if self.source.stopped.is_some() {
                return None;
            }
            let created = self.scope.native_database.qualifiers.get("database_created_without_offset")?;
            let created_age =
                crate::native_time::conservative_offset_free_age_days(created, &self.context.observed_until)?;
            (created_age > 7.0).then_some(created_age)
        })
    }
}

#[cfg(test)]
mod tests;

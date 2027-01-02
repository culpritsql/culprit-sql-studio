//! Authority for selected-only native backup metadata. Media, restore and recovery operations are outside the read.

pub mod reads;
use std::collections::BTreeSet;

use culprit_model::{
    EngineId, Error, ErrorCode, ObservationBounds, OwnerVisitor, OwnerWalkResult, Result, SharedResourceKind,
    SourceState, StateSourceCoverage, UtcInstant, coverage::ChosenBy, posture::UpkeepReading,
};
use culprit_mssql_portable::ID;
use culprit_protocol::{
    CollectionStop, CollectionTarget, NativeReadContext, SourcePartition, own_rows::HostRow, saved_report::OwnRead,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    AzureDatabaseAuthority, LocalDatabaseAuthority, SqlServerVersion,
    authority::{changed, invalid, native_datetime, native_guid, native_id, ordered},
    declared_read::{ReadRoute, ScanPolicy},
    facts::{
        MssqlFact,
        selected::{SelectedRead, lent_read, selected_read},
        snapshot::{FactIn, OwnSource},
    },
};

mod decode;
mod render;
pub use render::BackupHistoryRead;

mod sql;
pub use sql::{history_sql, metadata_sql, newest_of_each_kind_sql};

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
                    version.is_azure_database()
                        && crate::operations::is_of_one_database(context)
                        && database.names_database_of(context)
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
        if !scope_matches_layout(scope, &self.layout) {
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
                if valid_msdb_backup(record) {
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
                if valid_azure_backup(record) { Ok(()) } else { invalid() }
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

pub use culprit_mssql_portable::reports::backup::{
    BackupHistoryEntry, MssqlAzureSqlBackup, MssqlBackupFlags, MssqlBackupHistoryProfile, MssqlBackupHistoryScope,
    MssqlBackupLsns, MssqlBackupRecord, MssqlBackupSoftware, MssqlBackupType, MssqlMsdbBackup,
};

pub trait BackupHistoryCoverage {
    fn accepts_coverage(&self, coverage: &StateSourceCoverage, records: u32) -> bool;

    fn matches_context(&self, context: &NativeReadContext) -> bool;
}

impl BackupHistoryCoverage for MssqlBackupHistoryScope {
    fn accepts_coverage(&self, coverage: &StateSourceCoverage, records: u32) -> bool {
        valid_coverage(coverage, records)
            && (self.profile != MssqlBackupHistoryProfile::AzureSqlDatabase
                || self.hyperscale == Some(false)
                || (coverage.state == SourceState::Unavailable && records == 0))
    }
    fn matches_context(&self, context: &NativeReadContext) -> bool {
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
                // A readable copy is a node of its database. Azure shows no instance.
                crate::operations::is_of_one_database(context)
                    && context.partition.member().is_none_or(|member| member.kind == SharedResourceKind::Node)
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

fn scope_matches_layout(scope: &MssqlBackupHistoryScope, layout: &BackupLayout) -> bool {
    if layout.authority.database_id() != Some(scope.database_id) {
        return false;
    }
    match (&layout.authority, scope.profile) {
        (BackupAuthority::Azure { database, hyperscale, .. }, MssqlBackupHistoryProfile::AzureSqlDatabase) => {
            scope.hyperscale == *hyperscale
                && scope.native_database.id.eq_ignore_ascii_case(&database.logical_guid)
                && scope
                    .native_database
                    .qualifiers
                    .get("physical_database_guid")
                    .is_some_and(|id| id.eq_ignore_ascii_case(&database.physical_guid))
        }
        (BackupAuthority::Msdb { database }, profile) => {
            let observed_profile = if layout.version.engine_edition().is_managed_instance() {
                MssqlBackupHistoryProfile::ManagedInstanceMsdb
            } else {
                MssqlBackupHistoryProfile::SqlServerMsdb
            };
            profile == observed_profile && scope.native_database == database.identity
        }
        _ => false,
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
            && valid_backup_record(&self.record, &self.scope, &self.context)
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

/// The order in which a capture shows the backups.
pub fn newest_first(a: &MssqlBackupRecord, b: &MssqlBackupRecord) -> std::cmp::Ordering {
    use MssqlBackupRecord::{AzureSqlDatabase, Msdb};
    match (a, b) {
        (Msdb(a), Msdb(b)) => b.backup_set_id.cmp(&a.backup_set_id),
        (AzureSqlDatabase(a), AzureSqlDatabase(b)) => b
            .finished_without_offset
            .cmp(&a.finished_without_offset)
            .then_with(|| a.backup_file_id.cmp(&b.backup_file_id)),
        (Msdb(_), AzureSqlDatabase(_)) => std::cmp::Ordering::Less,
        (AzureSqlDatabase(_), Msdb(_)) => std::cmp::Ordering::Greater,
    }
}

#[derive(Default)]
pub(crate) struct BackupKeys {
    ids: BTreeSet<String>,
    msdb_sets: BTreeSet<u32>,
}

impl BackupKeys {
    pub(crate) fn insert(&mut self, record: &MssqlBackupRecord) -> bool {
        self.ids.insert(record.native_id().to_ascii_lowercase())
            && match record {
                MssqlBackupRecord::AzureSqlDatabase(_) => true,
                MssqlBackupRecord::Msdb(row) => self.msdb_sets.insert(row.backup_set_id),
            }
    }
}

fn valid_lsns(values: &MssqlBackupLsns) -> bool {
    [
        &values.first,
        &values.last,
        &values.checkpoint,
        &values.database_backup,
        &values.differential_base,
        &values.fork_point,
    ]
    .into_iter()
    .all(|value| value.as_deref().is_none_or(|value| native_decimal(value, 25)))
}

fn valid_backup_record(
    record: &MssqlBackupRecord,
    scope: &MssqlBackupHistoryScope,
    context: &NativeReadContext,
) -> bool {
    match (scope.profile, record) {
        (MssqlBackupHistoryProfile::AzureSqlDatabase, MssqlBackupRecord::AzureSqlDatabase(row)) => {
            scope.hyperscale == Some(false)
                && row.logical_database_id.eq_ignore_ascii_case(&scope.native_database.id)
                && valid_azure_backup(row)
        }
        (
            MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb,
            MssqlBackupRecord::Msdb(row),
        ) => {
            scope
                .native_database
                .qualifiers
                .get("database_guid")
                .is_some_and(|guid| row.database_guid.eq_ignore_ascii_case(guid))
                && context.target.database().is_some_and(|database| row.database_name == database.database)
                && valid_msdb_backup(row)
        }
        _ => false,
    }
}

fn valid_azure_backup(record: &MssqlAzureSqlBackup) -> bool {
    native_guid(&record.backup_file_id)
        && [&record.physical_database_name, &record.logical_server_name, &record.logical_database_name]
            .iter()
            .all(|label| native_label(label))
        && matches!(
            record.backup_type,
            MssqlBackupType::Database | MssqlBackupType::DifferentialDatabase | MssqlBackupType::Log
        )
        && backup_clock(&record.started_without_offset, "0001")
        && backup_clock(&record.finished_without_offset, "0001")
}

fn valid_msdb_backup(record: &MssqlMsdbBackup) -> bool {
    native_id(record.backup_set_id)
        && native_guid(&record.backup_set_uuid)
        && native_label(&record.database_name)
        && [&record.family_guid, &record.first_recovery_fork_guid, &record.last_recovery_fork_guid]
            .into_iter()
            .all(|id| id.as_deref().is_none_or(native_guid))
        && [&record.started_without_offset, &record.finished_without_offset]
            .into_iter()
            .all(|time| time.as_deref().is_none_or(|value| backup_clock(value, "1753")))
        && record.time_zone_quarter_hours.is_none_or(|zone| (-48..=48).contains(&zone) || zone == 127)
        && [&record.size_bytes, &record.compressed_size_bytes]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| native_decimal(value, 20)))
        && [&record.initiator_user_name, &record.server_name, &record.machine_name]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(native_label))
        && valid_lsns(&record.lsns)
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

pub type BackupHistoryReport =
    culprit_mssql_portable::reports::backup::BackupHistoryReport<culprit_protocol::NativeReadContext>;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.backup_history.title"));

pub fn explain<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<BackupHistoryReport> {
    lent_read(read, |original| {
        let SelectedRead::BackupHistory(original) = original else { return invalid() };
        let points = read.rows.iter().map(|row| match row.own()? {
            MssqlFact::MssqlBackupHistory(point) => Ok((row.sample.key, point.as_ref())),
            _ => invalid(),
        });
        original.explain(points, read.is_complete())
    })
}

/// A complete read of retained backup metadata is still a bounded history.
pub fn source_outcome(report: &BackupHistoryReport) -> Result<culprit_model::SourceOutcome> {
    let coverage = &report.source;
    let reason = if report.source_state.has_read_gap(report.read_complete) {
        culprit_model::message!("view.backup_history.limit.partial")
    } else if let Some(reason) = coverage.first_rows_message() {
        reason
    } else if let Some(reason) = coverage.failure_message(|code| match code {
        ErrorCode::PermissionDenied => culprit_model::message!("view.backup_history.limit.permission"),
        _ if report.source_state == SourceState::Partial => {
            culprit_model::message!("view.backup_history.limit.partial")
        }
        _ => culprit_model::message!("view.backup_history.summary.unavailable"),
    }) {
        reason
    } else if report.source_state == SourceState::Unavailable {
        culprit_model::message!("view.backup_history.summary.unavailable")
    } else {
        culprit_model::message!("view.backup_history.limit.retained")
    };
    Ok(culprit_model::SourceOutcome {
        source: coverage.source_id()?,
        state: report.source_state,
        reason: Some(reason.into()),
    })
}

/// What a backup history says about full backups, if it has all of those that matter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FullBackup<'a> {
    Recorded {
        days: f64,
        observation_key: &'a str,
    },
    /// The history holds no usable full backup. It may have been cleaned up, or another replica keeps it, so this is
    /// not the age of a backup.
    NotRecorded {
        database_days: f64,
    },
}

impl FullBackup<'_> {
    /// The entry of the history that says so.
    pub fn observation_key(&self) -> Option<&str> {
        match self {
            Self::Recorded { observation_key, .. } => Some(observation_key),
            Self::NotRecorded { .. } => None,
        }
    }

    pub fn reading(&self) -> UpkeepReading {
        match *self {
            Self::Recorded { days, .. } => UpkeepReading::LastFullBackup { days },
            Self::NotRecorded { database_days } => UpkeepReading::NoFullBackup { database_days },
        }
    }
}

pub fn last_full_backup(report: &BackupHistoryReport) -> Option<FullBackup<'_>> {
    if !report.read_complete
        || report.source_state == SourceState::Unavailable
        || report.source.error_code.is_some()
        || matches!(report.source.stopped, Some(CollectionStop::TimedOut | CollectionStop::Cancelled))
        || (report.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase
            && report.scope.hyperscale != Some(false))
    {
        return None;
    }
    let age = |time| crate::native_time::conservative_offset_free_age_days(time, &report.context.observed_until);
    let finished: Vec<_> = report
        .entries
        .iter()
        .filter(|entry| {
            entry.native.backup_type() == Some(MssqlBackupType::Database)
                && !matches!(&entry.native, MssqlBackupRecord::Msdb(b) if b.flags.damaged == Some(true))
        })
        .filter_map(|entry| {
            let finished = match &entry.native {
                MssqlBackupRecord::AzureSqlDatabase(b) => b.finished_without_offset.as_str(),
                MssqlBackupRecord::Msdb(b) => b.finished_without_offset.as_deref()?,
            };
            Some((entry, finished))
        })
        .collect();
    if finished.is_empty() {
        // Nothing says whether Azure lists its backups to a readable copy too.
        let is_azure_copy = report.scope.profile == MssqlBackupHistoryProfile::AzureSqlDatabase
            && report.context.database_writable != Some(true);
        // A list that was cut still has the newest usable backup of each kind, if the read looked for it.
        let has_any = report.source.stopped.is_none() || report.source.chosen_by == Some(ChosenBy::NewestOfEachKind);
        if !has_any || is_azure_copy {
            return None;
        }
        let created = report.scope.native_database.qualifiers.get("database_created_without_offset")?;
        return Some(FullBackup::NotRecorded { database_days: age(created)? });
    }
    finished
        .into_iter()
        .filter_map(|(entry, finished)| Some((age(finished)?, entry.observation_key.as_str())))
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(days, observation_key)| FullBackup::Recorded { days, observation_key })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// Where and when a capture read the backups.
pub fn recorded_context(source: &impl OwnSource) -> Result<NativeReadContext> {
    let SelectedRead::BackupHistory(read) = selected_read(source)? else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    Ok(read.into_context())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;

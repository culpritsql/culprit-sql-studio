//! Original source signals reuse the incident journal without inventing an Activity participant or event lifetime.

use super::{
    CollectionDescription, CollectionTarget, DIAGNOSTICS_SOURCE, Deserialize, DiagnosticEpisode, DiagnosticReport,
    DiagnosticRevision, DiagnosticScope, DiagnosticSignal, NativeRecordIdentity, Result, Serialize, SourcePartition,
    TS, TelemetryRecord, invalid,
};
use culprit_check_kit::incident_limit::{IncidentLimit, LimitedIncident, RecordedTrouble};
use culprit_check_kit::who;
use culprit_checks::{blocking::is_empty_queue, work_share::incident};
use culprit_model::{
    Digest,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key,
    message,
    time::ObservationBounds,
    workload::heavy::HeavyStatement,
};
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{OriginalAcquisition, RecoveryInventory, RevisionEpisode};
use culprit_protocol::recipes::{Asks, SharedTrigger, Trigger};
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};

use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger, SnapshotDataset, TelemetryCollection};
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
mod classifier;
pub(in crate::telemetry) use classifier::OriginalCaptureClassifier;
use culprit_clickhouse_knowledge::health::original::ClickHouseOriginalCondition;
mod provider;
use provider::{ByRow, shared_extent};
pub use provider::{EngineIncident, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource};
mod qualification;
pub use qualification::{DiagnosticInputQualification, diagnostic_original_input_qualification};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticSourceKind {
    Provider(ProviderIncidentSource),
    ClickHouseOperational,
    MemoryFailures,
    NativeFailures,
    Cleanup,
    TaskSpace,
    QueryHistory,
    WorkerQueues,
    Deadlocks,
    StatementCounters,
}
impl DiagnosticSourceKind {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::ClickHouseOperational => Some(crate::engines::admission_ids::CLICKHOUSE),
            Self::MemoryFailures | Self::Cleanup | Self::TaskSpace | Self::QueryHistory | Self::WorkerQueues => {
                Some(crate::engines::admission_ids::MSSQL)
            }
            Self::Provider(_) | Self::NativeFailures | Self::Deadlocks | Self::StatementCounters => None,
        }
    }

    /// Eligible collection families only; native original headers/rows still establish actual applicability.
    pub fn supports_collection(collection: TelemetryCollection) -> bool {
        match collection {
            TelemetryCollection::Snapshot(SnapshotDataset::Native(dataset)) => dataset.admits_incident_original(),
            _ => matches!(
                collection,
                TelemetryCollection::QueryHistory
                    | TelemetryCollection::DeadlockHistory
                    | TelemetryCollection::Snapshot(
                        SnapshotDataset::StatementCounters
                            | SnapshotDataset::Operational
                            | SnapshotDataset::Sequences
                            | SnapshotDataset::Replication
                            | SnapshotDataset::Jobs
                            | SnapshotDataset::Cleanup
                            | SnapshotDataset::NativeFailures
                    )
            ),
        }
    }
}
pub type DiagnosticPopulation = culprit_protocol::diagnostic_scope::DiagnosticPopulation<DiagnosticSourceKind>;

impl culprit_protocol::diagnostic_scope::DiagnosticSource for DiagnosticSourceKind {
    fn period(&self) -> culprit_protocol::diagnostic_scope::DiagnosticPeriod {
        use culprit_protocol::diagnostic_scope::DiagnosticPeriod;
        match self {
            Self::QueryHistory => DiagnosticPeriod::NativeInterval,
            Self::Deadlocks => DiagnosticPeriod::TimeWindow,
            Self::Provider(_)
            | Self::ClickHouseOperational
            | Self::MemoryFailures
            | Self::NativeFailures
            | Self::Cleanup
            | Self::TaskSpace
            | Self::StatementCounters
            | Self::WorkerQueues => DiagnosticPeriod::Current,
        }
    }
}

/// Native failure records and historical counts remain captured observations, not current/global incident counts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticOriginalCondition {
    Provider {
        incident: ProviderIncident,
    },
    ClickHouse(ClickHouseOriginalCondition),
    MysqlError,
    PostgresFailure,
    /// Retained deadlock graph occurrence from a qualified shared or database deadlock source.
    DeadlockEvent,
    /// The same failure of the same statement again and again in a server's log, where a single one means nothing.
    RepeatedFailure {
        /// The server's own code or name for it.
        error: String,
        /// The digest of the statement without its values.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        statement: Option<Digest>,
    },
    /// A statement needed a large part of an hour, or failed in a part of its runs, far more than it usually does. That
    /// lasts until it has been quiet for several hours.
    HeavyStatement {
        /// The hour that opened it.
        opened: Box<HeavyStatement>,
    },
    #[serde(untagged)]
    Mssql(MssqlOriginalCondition),
}
impl DiagnosticOriginalCondition {
    /// Only a provider's incident is explained by its own report. Any other event is complete once it is recorded.
    pub(super) fn settled_analysis(
        &self,
        reported: bool,
    ) -> (DiagnosticAnalysisStatus, Option<DiagnosticAnalysisIssue>) {
        match (self, reported) {
            (Self::Provider { .. }, true) => (DiagnosticAnalysisStatus::Analyzed, None),
            (Self::Provider { .. }, false) => {
                (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::Unsupported))
            }
            _ => (DiagnosticAnalysisStatus::Recorded, None),
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::MysqlError => Some(crate::engines::admission_ids::MYSQL),
            Self::PostgresFailure => Some(crate::engines::admission_ids::POSTGRES),
            Self::Provider { .. }
            | Self::DeadlockEvent
            | Self::RepeatedFailure { .. }
            | Self::ClickHouse(_)
            | Self::HeavyStatement { .. } => None,
        }
    }

    /// Each engine declares what it recorded itself. What every engine can record is declared here.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn declared(&self) -> RecordedTrouble {
        // The log says which statement failed, and why.
        let failed = |limit| (limit, who::FAILED_STATEMENT, Trigger::Own(Asks::OwnReport));
        let (limit, responsible, trigger) = match self {
            Self::Provider { incident } => {
                let native = incident.native();
                (incident.incident_limit(), native.responsible(), native.trigger())
            }
            Self::ClickHouse(condition) => return condition.declared(),
            Self::Mssql(condition) => return condition.declared(),
            Self::DeadlockEvent => (
                IncidentLimit::Once("the server ended the work of one of them"),
                who::DEADLOCK,
                Trigger::Shared(SharedTrigger::Deadlock),
            ),
            Self::MysqlError | Self::PostgresFailure => {
                failed(IncidentLimit::Once("only failures that count once become this condition"))
            }
            Self::RepeatedFailure { .. } => failed(IncidentLimit::SAME_EVENT),
            Self::HeavyStatement { opened } if opened.is_about_failures() => (
                IncidentLimit::Decided("it failed far more often in an hour than in the hours before"),
                who::STOPPED_STATEMENT,
                Trigger::Shared(SharedTrigger::FailingStatement),
            ),
            Self::HeavyStatement { .. } => (
                IncidentLimit::Decided("it needed far more of an hour than in the hours before"),
                who::HEAVY_STATEMENT,
                Trigger::Shared(SharedTrigger::HeavyStatement),
            ),
        };
        RecordedTrouble { limit, responsible, trigger }
    }

    pub(crate) fn incident_limit(&self) -> IncidentLimit {
        self.declared().limit
    }

    pub(super) fn responsible(&self) -> Responsibility {
        self.declared().responsible
    }

    pub(super) fn trigger(&self) -> Trigger {
        self.declared().trigger
    }

    pub fn investigation_label(&self) -> Message {
        let of = |kind| message!("view.incident_history.condition", kind = MessageValue::keyword(kind));
        match self {
            Self::Provider { incident } => incident.native().title(),
            Self::ClickHouse(condition) => condition.investigation_label(),
            Self::Mssql(condition) => condition.investigation_label().unwrap_or_else(|| of("other")),
            Self::HeavyStatement { opened } => incident::title(opened).unwrap_or_else(|| of("other")),
            Self::DeadlockEvent => of("deadlock"),
            // Whatever else a server recorded is a failure.
            _ => of("failure"),
        }
    }

    pub fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::Provider { incident } => incident.counter_interval(),
            _ => None,
        }
    }
    pub fn replication_pressure(&self) -> Option<&ReplicationPressureTrigger> {
        match self {
            Self::Provider { incident: ProviderIncident::ReplicationPressure { trigger } } => Some(trigger),
            _ => None,
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Mssql(condition) => condition.is_valid(),
            Self::Provider { incident } => incident.native().is_valid(),
            Self::ClickHouse(condition) => condition.is_valid(),
            Self::HeavyStatement { opened } => opened.is_valid(),
            Self::RepeatedFailure { error, .. } => valid_evidence_key(error),
            Self::MysqlError | Self::PostgresFailure | Self::DeadlockEvent => true,
        }
    }

    pub(super) fn accepts_identity(&self, key: &NativeRecordIdentity) -> bool {
        if let Self::Mssql(condition) = self {
            return condition.accepts_identity(key);
        }
        if !self.is_valid() || !key.is_valid() {
            return false;
        }
        match (self, key) {
            (Self::Provider { incident }, key) => incident.native().accepts_identity(key),
            (Self::DeadlockEvent, NativeRecordIdentity::Deadlock { .. })
            | (
                Self::HeavyStatement { .. },
                NativeRecordIdentity::Runtime(_) | NativeRecordIdentity::Operational { .. },
            ) => true,
            (
                Self::ClickHouse(_) | Self::MysqlError | Self::PostgresFailure | Self::RepeatedFailure { .. },
                NativeRecordIdentity::Operational { .. },
            ) => true,
            _ => false,
        }
    }

    /// An owner may group multiple rows under one typed subject. Counter crossings
    /// retain the exact row, except for a replication trend's qualified span.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn group_namespace(&self) -> Option<&'static str> {
        match self {
            Self::ClickHouse(condition) => condition.group_namespace(),
            Self::Mssql(condition) => condition.group_namespace(),
            Self::Provider { incident } => incident.native().group_namespace(),
            Self::RepeatedFailure { .. } => Some("diagnostic-repeated-failure-v1"),
            Self::MysqlError | Self::PostgresFailure | Self::DeadlockEvent | Self::HeavyStatement { .. } => None,
        }
    }

    pub(super) fn groups_originals(&self) -> bool {
        self.group_namespace().is_some()
            || self.replication_pressure().is_some()
            || matches!(self, Self::HeavyStatement { .. })
    }

    pub(super) fn group_digest(&self) -> Option<Result<String>> {
        if let Some(trigger) = self.replication_pressure() {
            return Some(culprit_protocol::capture_digest(&(
                "diagnostic-replication-pressure-v1",
                trigger.gauge,
                &trigger.binding,
                trigger.database_writable,
            )));
        }
        if let Self::HeavyStatement { opened } = self {
            let failures = opened.is_about_failures();
            let same = ("diagnostic-heavy-statement-v2", &opened.statement, opened.text_rules, failures);
            return Some(culprit_protocol::capture_digest(&same));
        }
        self.group_namespace().map(|namespace| culprit_protocol::capture_digest(&(namespace, self)))
    }

    pub(super) fn has_current_lifecycle(&self) -> bool {
        match self {
            Self::Mssql(condition) => condition.has_current_lifecycle(),
            Self::HeavyStatement { .. } => true,
            Self::Provider { incident } => {
                incident.native().recovery_policy()
                    != culprit_protocol::diagnostic_revision::IncidentRecovery::PointOnly
            }
            _ => false,
        }
    }
    /// This classification is shared by the observer and authenticated journal validation.
    /// It cannot grant source admission or restore an unavailable body.
    pub fn from_record(source: &CollectionDescription, record: &TelemetryRecord) -> Option<Self> {
        let source_kind = diagnostic_original_source_kind(source)?;
        OriginalCaptureClassifier::single(source_kind, source).ok()?.condition(record)
    }
    fn from_qualified_record(
        source_kind: DiagnosticSourceKind,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        let condition = match (source_kind, record) {
            (DiagnosticSourceKind::Provider(input), record) => {
                Self::Provider { incident: ProviderIncident::from_record(input, source, record)? }
            }
            (DiagnosticSourceKind::Deadlocks, TelemetryRecord::Deadlock(row)) if row.is_valid() => Self::DeadlockEvent,
            (DiagnosticSourceKind::ClickHouseOperational, TelemetryRecord::Operational(row)) => {
                Self::ClickHouse(source.qualified_columnar_point(row).ok()?.incident()?)
            }
            (DiagnosticSourceKind::TaskSpace, TelemetryRecord::Operational(row)) => {
                let (request, statement) = row.body.retaining_task_request(&source.target.engine())?;
                Self::Mssql(MssqlOriginalCondition::TemporarySpace {
                    request: request.clone(),
                    statement_identity: statement.clone(),
                })
            }
            (DiagnosticSourceKind::WorkerQueues, TelemetryRecord::Operational(row))
                if shared_extent(source, row).is_some_and(|part| part.count > Some(0)) =>
            {
                Self::Mssql(MssqlOriginalCondition::WorkerQueue)
            }
            (
                DiagnosticSourceKind::MemoryFailures | DiagnosticSourceKind::Cleanup,
                TelemetryRecord::Operational(row),
            ) => row.body.engine_fact()?.original_resource_condition(source_kind, &source.target.engine())?,
            _ => return None,
        };
        condition.is_valid().then_some(condition)
    }
}
/// One native acquisition owner is necessary; a name or ordinary target-only snapshot is insufficient.
/// The target identifies the original database route, not ownership of shared error-log/OOM resources.
pub fn diagnostic_original_source_kind(source: &CollectionDescription) -> Option<DiagnosticSourceKind> {
    diagnostic_original_input_qualification(Some(source)).source()
}
pub(in crate::telemetry) fn scope(source: &CollectionDescription) -> Result<DiagnosticScope> {
    let (kind, measurement_scope) =
        qualification::qualify(source).map_err(|_| culprit_model::locate_error!(invalid()))?;
    let scope = DiagnosticScope {
        target: source.target.clone(),
        partition: source.partition.clone(),
        source: source.source.clone(),
        population: DiagnosticPopulation::Source { source: kind, range: source.observation.range()?.canonical()? },
        measurement_scope,
        // Query history remains in its data namespace. The present acquisition process is not a historical executor.
        native_epoch: match source.query_history() {
            Some(history) => history.query_ids.id(),
            None => source.partition.native_epoch(),
        }
        .map(str::to_owned),
    };
    scope.is_valid().then_some(scope).ok_or_else(|| culprit_model::locate_error!(invalid()))
}
impl DiagnosticSignal {
    /// The statement that an engine's incident names.
    pub fn incident_statement(&self) -> Option<&culprit_model::NativeQueryIdentity> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, .. } => {
                incident.native().statement()
            }
            _ => None,
        }
    }

    /// What opened the incident of a statement.
    pub fn heavy_statement(&self) -> Option<&HeavyStatement> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::HeavyStatement { opened }, .. } => {
                Some(opened)
            }
            _ => None,
        }
    }
    /// Whether this is an incident of the same statement, as far as the same rules made both IDs. That it fails is another
    /// trouble than that it needs much time.
    pub(in crate::telemetry) fn is_about(&self, heavy: &HeavyStatement) -> bool {
        self.heavy_statement().is_some_and(|opened| {
            opened.statement == heavy.statement
                && opened.text_rules == heavy.text_rules
                && opened.is_about_failures() == heavy.is_about_failures()
        })
    }
    pub(super) fn generation_bound_subject(&self) -> Option<&NativeRecordIdentity> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, native_key }
                if incident.native().recovery_policy()
                    == culprit_protocol::diagnostic_revision::IncidentRecovery::HealthySubject =>
            {
                Some(native_key)
            }
            _ => None,
        }
    }
}
impl DiagnosticEpisode {
    /// Finish local classification after the one question-planning pass. Native question state is independent
    /// and still owes its admitted work; the original observation does not become an established cause.
    pub fn finish_original_observation_planning(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut settled = self.clone();
        if let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal
            && settled.analysis == DiagnosticAnalysisStatus::Pending
        {
            let reported = matches!(self.report, Some(DiagnosticReport::OriginalObservation { .. }));
            (settled.analysis, settled.issue) = condition.settled_analysis(reported);
        }
        if !settled.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(settled)
    }
    /// Reconciliation is limited to authenticated historical observations of one source group.
    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.history().original_group_key()
    }
    pub fn original_observation_matches(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        condition.accepts_identity(&row.native_identity())
            && (condition.groups_originals() || native_key == &row.native_identity())
            && source.scope_like(&self.scope).is_ok_and(|scope| scope.same_scope(&self.scope))
            && match condition {
                DiagnosticOriginalCondition::Provider { incident } => incident.matches_point(source, row),
                // Which statement a row belongs to is known to the analysis of the whole hour.
                DiagnosticOriginalCondition::HeavyStatement { .. } => true,
                _ => DiagnosticOriginalCondition::from_record(source, row).as_ref() == Some(condition),
            }
    }
}

/// Acquisition bounds qualify when Culprit observed the original; they are never the event or query interval.
pub fn diagnostic_original_observed_until(source: &CollectionDescription) -> Option<&str> {
    diagnostic_original_source_kind(source)?;
    source.observation.snapshot().map(|snapshot| snapshot.observed_until.as_str()).or_else(|| point_observed_at(source))
}

fn point_observed_at(source: &CollectionDescription) -> Option<&str> {
    if let Some(events) = source.observation.events() {
        return Some(&events.observed_at);
    }
    let history = source.query_history()?;
    let (ended_at, read_at) = (&history.interval.until, &history.acquisition_owner.as_deref()?.observed_until);
    // What ran in an interval was last seen in it, however late somebody reads it.
    Some(if ObservationBounds::new(ended_at, read_at).is_some() { ended_at } else { read_at })
}

impl DiagnosticSourceKind {
    pub(in crate::telemetry) fn acquisition(
        self,
        originals: &culprit_protocol::DiagnosticOriginals<'_, TelemetryRecord>,
    ) -> Result<OriginalAcquisition> {
        let source = originals.source();
        let Some(snapshot) = source.observation.snapshot() else {
            let at = point_observed_at(source).map(culprit_model::UtcInstant::parse).transpose()?;
            return Ok(OriginalAcquisition::Point(at));
        };
        let mut inventory = RecoveryInventory::from_snapshot(snapshot)?;
        if self == Self::Cleanup && originals.rows().iter().all(|row| row.record.operational().is_some()) {
            let points = originals.rows().iter().filter_map(|row| row.record.operational()?.cleanup_boundary());
            let cleared = culprit_mssql::operations::transactions::cleared_boundary(
                &source.target.engine(),
                &snapshot.sources,
                points,
            );
            inventory = inventory.with_cleared_source(cleared);
        }
        if self == Self::WorkerQueues {
            let rows = originals.rows().iter().filter_map(|row| row.record.operational());
            let parts: Vec<_> =
                rows.filter_map(|row| Some((row.source.as_str(), shared_extent(source, row)?))).collect();
            let queue = parts.first().map(|(source, _)| *source);
            let is_empty = is_empty_queue(parts.into_iter().map(|(_, part)| part));
            inventory = inventory.with_cleared_source(queue.filter(|_| is_empty));
        }
        Ok(OriginalAcquisition::Snapshot(inventory))
    }
}

pub fn original_revision(record: &TelemetryRecord) -> Option<&DiagnosticRevision> {
    let TelemetryRecord::Operational(crate::Observation {
        source,
        key,
        body: crate::ObservationBody::DiagnosticRevision(revision),
        ..
    }) = record
    else {
        return None;
    };
    (source == DIAGNOSTICS_SOURCE
        && key == &revision.id
        && revision.is_valid()
        && matches!(revision.episode.signal, DiagnosticSignal::OriginalObservation { .. }))
    .then_some(revision.as_ref())
}

impl culprit_protocol::OriginalHistoryRow for TelemetryRecord {
    fn original_group_key(&self) -> Result<Option<String>> {
        match original_revision(self) {
            Some(revision) => revision.episode.original_group_key(),
            None => Ok(None),
        }
    }
}

//! Original source signals reuse the incident journal without inventing an Activity participant or event lifetime.

use super::{
    CollectionDescription, CollectionTarget, DIAGNOSTICS_SOURCE, Deserialize, DiagnosticEpisode, DiagnosticReport,
    DiagnosticRevision, DiagnosticScope, DiagnosticSignal, NativeRecordIdentity, ObservationBounds, Result, Serialize,
    SourcePartition, TS, TelemetryRecord, diagnostic_baseline_can_resolve, invalid,
};
use crate::telemetry::NativeDataset;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_mssql::dataset::DatasetRules;
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

use crate::telemetry::{CounterIncidentInterval, ReplicationPressureTrigger, SnapshotDataset, TelemetryCollection};
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
mod classifier;
pub(in crate::telemetry) use classifier::OriginalCaptureClassifier;
use culprit_clickhouse_knowledge::health::original::ClickHouseOriginalCondition;
mod provider;
pub use provider::{
    OriginalIncidentDetail, OriginalObservationVerdict, ProviderIncident, ProviderIncidentSource, ReplicationIncident,
    mysql_purged_gtids_from_observation,
};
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
}
impl DiagnosticSourceKind {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::ClickHouseOperational => Some(crate::engines::admission_ids::CLICKHOUSE),
            Self::MemoryFailures | Self::Cleanup | Self::TaskSpace | Self::QueryHistory | Self::WorkerQueues => {
                Some(crate::engines::admission_ids::MSSQL)
            }
            Self::Provider(_) | Self::NativeFailures | Self::Deadlocks => None,
        }
    }

    /// Eligible collection families only; native original headers/rows still establish actual applicability.
    pub fn supports_collection(collection: TelemetryCollection) -> bool {
        match collection {
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(dataset))) => {
                dataset.admits_incident_original()
            }
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mysql(dataset))) => {
                dataset.admits_incident_original()
            }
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
    #[serde(untagged)]
    Mssql(MssqlOriginalCondition),
}
impl DiagnosticOriginalCondition {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::MysqlError => Some(crate::engines::admission_ids::MYSQL),
            Self::PostgresFailure => Some(crate::engines::admission_ids::POSTGRES),
            Self::Provider { .. } | Self::DeadlockEvent | Self::ClickHouse(_) => None,
        }
    }

    pub fn investigation_label(&self) -> Message {
        let fallback = || message!("view.incident_history.condition", kind = MessageValue::keyword("other"));
        match self {
            Self::Provider { incident } => incident.title(),
            Self::ClickHouse(condition) => condition.investigation_label(),
            Self::Mssql(condition) => condition.investigation_label().unwrap_or_else(fallback),
            _ => fallback(),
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
            Self::Provider { incident } => incident.valid(),
            Self::ClickHouse(condition) => condition.is_valid(),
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
            (Self::Provider { incident }, key) => incident.accepts_identity(key),
            (Self::DeadlockEvent, NativeRecordIdentity::Deadlock { .. }) => true,
            (
                Self::ClickHouse(_) | Self::MysqlError | Self::PostgresFailure,
                NativeRecordIdentity::Operational { .. },
            ) => true,
            _ => false,
        }
    }

    /// An owner may group multiple rows under one typed subject. Counter crossings
    /// retain the exact row, except for a replication trend's qualified span.
    fn group_namespace(&self) -> Option<&'static str> {
        match self {
            Self::ClickHouse(condition) => condition.group_namespace(),
            Self::Mssql(condition) => condition.group_namespace(),
            Self::Provider { incident } => incident.group_namespace(),
            _ => None,
        }
    }

    pub(super) fn groups_originals(&self) -> bool {
        self.group_namespace().is_some() || self.replication_pressure().is_some()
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
        self.group_namespace().map(|namespace| culprit_protocol::capture_digest(&(namespace, self)))
    }

    pub(super) fn has_current_lifecycle(&self) -> bool {
        match self {
            Self::Mssql(condition) => condition.has_current_lifecycle(),
            Self::Provider { incident } => incident.tracks_current_state(),
            _ => false,
        }
    }
    /// This classification is shared by the observer and authenticated journal validation.
    /// It cannot grant source admission or restore an unavailable body.
    pub fn from_record(source: &CollectionDescription, record: &TelemetryRecord) -> Option<Self> {
        let source_kind = diagnostic_original_source_kind(source)?;
        Self::from_qualified_record(source_kind, source, record)
    }
    pub(crate) fn from_qualified_record(
        source_kind: DiagnosticSourceKind,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        let condition = match (source_kind, record) {
            (DiagnosticSourceKind::Provider(input), record) => {
                Self::Provider { incident: ProviderIncident::from_record(input, source, record)? }
            }
            (DiagnosticSourceKind::Deadlocks, TelemetryRecord::Deadlock(row)) if row.is_valid() => Self::DeadlockEvent,
            (DiagnosticSourceKind::NativeFailures, TelemetryRecord::Operational(row)) => {
                row.body.engine_fact()?.original_failure(&source.target.engine())?
            }
            (DiagnosticSourceKind::QueryHistory, TelemetryRecord::QueryRuntime(row)) => {
                let failure = culprit_mssql::query_store::failure::from_runtime(
                    &source.target.engine(),
                    &source.source,
                    &row.executions,
                    &row.key.native,
                    &row.key.references.query.as_ref()?.native,
                    &row.key.references.plan.as_ref()?.native,
                    row.key.cohort.as_ref()?,
                )?;
                Self::Mssql(failure.into())
            }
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
                if row.has_positive_worker_queue() =>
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
pub(super) fn scope(source: &CollectionDescription) -> Result<DiagnosticScope> {
    let (kind, measurement_scope) =
        qualification::qualify(source).map_err(|_| culprit_model::locate_error!(invalid()))?;
    let scope = DiagnosticScope {
        target: source.target.clone(),
        partition: source.partition.clone(),
        source: source.source.clone(),
        population: DiagnosticPopulation::Source { source: kind, range: source.observation.range()?.canonical()? },
        measurement_scope,
        // Query history remains in its data namespace. The present acquisition process is not a historical executor.
        native_epoch: source.partition.native_epoch().map(str::to_owned),
    };
    scope.is_valid().then_some(scope).ok_or_else(|| culprit_model::locate_error!(invalid()))
}
impl DiagnosticSignal {
    pub(super) fn generation_bound_subject(&self) -> Option<&NativeRecordIdentity> {
        match self {
            Self::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { incident }, native_key }
                if incident.has_generation_bound_subject() =>
            {
                Some(native_key)
            }
            _ => None,
        }
    }
    pub(crate) fn is_capture_point(&self) -> bool {
        self.is_task_point()
            || matches!(self, Self::OriginalObservation { condition, .. } if !condition.has_current_lifecycle())
    }
}
impl DiagnosticEpisode {
    /// Stable native grouping, independent of a later capture receipt or source-read answer. This is a lookup
    /// key only; an immutable original revision must be authenticated before its episode can be reused.
    /// Finish local classification after the one question-planning pass. Native question state is independent
    /// and still owes its admitted work; the original observation does not become an established cause.
    pub fn finish_original_observation_planning(&self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut settled = self.clone();
        if matches!(settled.signal, DiagnosticSignal::OriginalObservation { .. })
            && settled.analysis == DiagnosticAnalysisStatus::Pending
        {
            if matches!(
                settled.signal,
                DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Provider { .. }, .. }
            ) && matches!(settled.report, Some(DiagnosticReport::OriginalObservation { .. }))
            {
                settled.analysis = DiagnosticAnalysisStatus::Analyzed;
                settled.issue = None;
            } else {
                settled.analysis = DiagnosticAnalysisStatus::Unresolved;
                settled.issue = Some(DiagnosticAnalysisIssue::Unsupported);
            }
        }
        if !settled.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(settled)
    }
    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        match &self.signal {
            DiagnosticSignal::OriginalObservation { condition, .. }
                if self.signal.is_capture_point() && condition.counter_interval().is_none() =>
            {
                self.signal.original_group_key(&self.scope).map(Some)
            }
            _ => Ok(None),
        }
    }
    pub(super) fn original_point_is_consistent(&self) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, .. } = &self.signal else {
            return true;
        };
        if let Some(interval) = condition.counter_interval()
            && (&self.first != interval.after() || self.latest != self.first || self.peak.is_some())
        {
            return false;
        }
        if let Some(trigger) = condition.replication_pressure()
            && (self.first != trigger.confirmation.reference || self.peak.is_some())
        {
            return false;
        }
        condition.fits_original_scope(&self.scope)
            && (condition.has_current_lifecycle()
                || (self.peak.is_none() && self.lifecycle == DiagnosticLifecycle::Uncertain && self.recovery.is_none()))
    }
    pub fn original_observation_matches(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        condition.accepts_identity(&row.native_identity())
            && (condition.groups_originals() || native_key == &row.native_identity())
            && source.diagnostic_scope().is_ok_and(|scope| scope.same_scope(&self.scope))
            && match condition {
                DiagnosticOriginalCondition::Provider { incident } => incident.matches_point(source, row),
                _ => DiagnosticOriginalCondition::from_record(source, row).as_ref() == Some(condition),
            }
    }
}

/// Acquisition bounds qualify when Culprit observed the original; they are never the event or query interval.
pub fn diagnostic_original_observed_until(source: &CollectionDescription) -> Option<&str> {
    diagnostic_original_source_kind(source)?;
    source
        .observation
        .snapshot()
        .map(|snapshot| snapshot.observed_until.as_str())
        .or_else(|| source.observation.events().map(|events| events.observed_at.as_str()))
        .or_else(|| source.query_history()?.acquisition_owner.as_deref().map(|owner| owner.observed_until.as_str()))
}
impl DiagnosticEpisode {
    pub(crate) fn original_scope_can_resolve(&self, source: &CollectionDescription) -> bool {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &self.signal else {
            return false;
        };
        if !condition.has_current_lifecycle() {
            return false;
        }
        let (NativeRecordIdentity::Operational { source: native_source, .. }
        | NativeRecordIdentity::Replication { source: native_source, .. }) = native_key
        else {
            return false;
        };
        source.diagnostic_scope().is_ok_and(|scope| scope.same_scope(&self.scope))
            && diagnostic_original_observed_until(source)
                .is_some_and(|at| ObservationBounds::new(&self.last_seen_at, at).is_some())
            && source.observation.snapshot().is_some_and(|snapshot| {
                snapshot.sources.iter().any(|coverage| {
                    coverage.source == *native_source
                        && (diagnostic_baseline_can_resolve(&self.scope, coverage.state, coverage.complete_scope)
                            || self.signal.generation_bound_subject().is_some()
                                && coverage.complete_scope
                                && coverage.state == culprit_model::coverage::SourceState::Collected
                                && ObservationBounds::new(&self.last_seen_at, &snapshot.observed_from).is_some())
                        && coverage.error_code.is_none()
                        && coverage.stopped.is_none()
                })
            })
    }
}

impl DiagnosticSignal {
    pub fn original_group_key(&self, scope: &DiagnosticScope) -> Result<String> {
        if !matches!(self, Self::OriginalObservation { .. }) || !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        culprit_protocol::capture_digest(&("diagnostic-original-group-v1", scope.key()?, self.key()?))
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

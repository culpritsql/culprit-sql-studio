//! Single typed observation envelope carried on [`crate::Snapshot::observations`], [`crate::telemetry::TelemetryRecord::Operational`],
//! and [`crate::telemetry::CapturedOperationalRead`].
//!
//! Portable observations use engine-free [`ObservationBody`] variants (`Space`, `Counter`, `Sequence`, `Posture`, …)
//! so shared checks, views, synthesis, and UI never name an engine. Engine-specific records sit inside
//! [`ObservationBody::Engine`] ([`crate::facts::EngineFact`]), which only `<engine>` modules may open.

use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::facts::EngineFact;
use crate::operations::{IndexUsageScope, LoggedFailure, OperationalCounter, SequenceCapacity, SpaceUsage};
use crate::telemetry::{
    CollectionStop, ConfiguredLogRateLimits, CurrentRequestWorkNative, CurrentRequestWorkObservation,
    DefinitionContentKind, DefinitionReference, DiagnosticRevision, ExecutionGrantObservation, FileIoCounters,
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_PROCESS_CPU_KIND, MaintenanceProgressObservation,
    MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlCurrentRequestPlan, MssqlNumaNodePoint, MssqlProcessCpuPoint,
    NativeCatalogCounters, NativeCounterSample, NativeCounterSet, NativeIdentity, OperationalSpace, QueueSample,
    ReadableSecondaryRecoveryPoint, RetentionCoverage, RetentionObservation, SessionMemoryObservation,
    SessionMemorySnapshot, SnapshotDataset, StatementCounterSample, StatementCounterSnapshot,
    StatementRuntimeDistribution, StoragePopulation, TelemetryStream, cpu_history_candidate, cpu_pool_candidate,
    numa_node_candidate, resource_governor_candidate, valid_counter, valid_key,
};
use crate::{
    FileScope, MeasurementScope, PostureSnapshot, RecordedProviderAcquisition, RecordedSourceAcquisition, Result,
    SourceOutcome,
};

/// UTC bounds during which an [`Observation`] was read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ObservationWindow {
    pub observed_from: String,
    pub observed_until: String,
}

/// Provider-registered source identifier on an [`Observation`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(transparent)]
#[ts(export)]
pub struct SourceId(pub String);

impl SourceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl Deref for SourceId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SourceId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SourceId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SourceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<&String> for SourceId {
    fn from(value: &String) -> Self {
        Self(value.clone())
    }
}

impl From<String> for SourceId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<SourceId> for String {
    fn from(value: SourceId) -> Self {
        value.0
    }
}

impl PartialEq<&str> for SourceId {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<str> for SourceId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<String> for SourceId {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl PartialEq<&String> for SourceId {
    fn eq(&self, other: &&String) -> bool {
        self.0 == **other
    }
}

impl PartialEq<SourceId> for String {
    fn eq(&self, other: &SourceId) -> bool {
        *self == other.0
    }
}

impl PartialEq<SourceId> for &str {
    fn eq(&self, other: &SourceId) -> bool {
        *self == other.0
    }
}

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn default_observation_scope() -> MeasurementScope {
    MeasurementScope::Database
}

/// One source-qualified observation recorded in [`crate::Snapshot::observations`],
/// [`crate::telemetry::TelemetryRecord::Operational`], and [`crate::telemetry::CapturedOperationalRead`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct Observation {
    pub source: SourceId,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default = "default_observation_scope")]
    pub scope: MeasurementScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub identity: Option<NativeIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub window: Option<ObservationWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub coverage: Option<SourceOutcome>,
    pub body: ObservationBody,
}

impl Observation {
    pub fn new(source: impl Into<SourceId>, scope: MeasurementScope, body: ObservationBody) -> Self {
        Self { source: source.into(), key: String::new(), scope, identity: None, window: None, coverage: None, body }
    }

    pub fn sample(source: impl Into<SourceId>, key: impl Into<String>, body: ObservationBody) -> Self {
        let scope = body.default_sample_scope();
        Self { source: source.into(), key: key.into(), scope, identity: None, window: None, coverage: None, body }
    }

    pub fn engine_sample(source: impl Into<SourceId>, key: impl Into<String>, fact: EngineFact) -> Self {
        Self::sample(source, key, ObservationBody::Engine(fact))
    }

    pub fn from_counters(source: impl Into<SourceId>, counters: NativeCounterSet) -> Result<Self> {
        let key = counters.key()?;
        let scope = counters.scope;
        let observation = Self {
            source: source.into(),
            key,
            scope,
            identity: None,
            window: None,
            coverage: None,
            body: ObservationBody::CounterSet(Box::new(counters)),
        };
        if !observation.is_valid_sample() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(observation)
    }

    pub fn database(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Database, body)
    }

    pub fn server(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Server, body)
    }

    pub fn with_scope(mut self, scope: MeasurementScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_identity(mut self, identity: NativeIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn with_window(mut self, window: ObservationWindow) -> Self {
        self.window = Some(window);
        self
    }

    pub fn with_coverage(mut self, coverage: SourceOutcome) -> Self {
        self.coverage = Some(coverage);
        self
    }

    pub fn stream(&self) -> TelemetryStream {
        SnapshotDataset::Operational.stream()
    }

    /// Validates an operational sample row in [`TelemetryStream::OperationalSamples`] or a retained read.
    pub fn is_valid(&self) -> bool {
        self.is_valid_sample()
    }

    pub fn is_valid_sample(&self) -> bool {
        valid_key(&self.source)
            && valid_key(&self.key)
            && self.identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self
                .window
                .as_ref()
                .is_none_or(|w| crate::telemetry::ObservationBounds::new(&w.observed_from, &w.observed_until).is_some())
            && self.body.is_valid_sample()
            && self.body.matches_sample_key(&self.key)
            && self.body.matches_sample_source(&self.source)
    }
}

/// Payload of an [`Observation`]. Shared variants carry engine-free operational evidence; [`Self::Engine`] carries
/// records owned by one engine's `facts/<engine>.rs` catalog.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ObservationBody {
    // Live / synthesized snapshot observations
    Space(SpaceUsage),
    Counter(OperationalCounter),
    Sequence(SequenceCapacity),
    LogFailure(LoggedFailure),
    IndexUsageScope(IndexUsageScope),
    Posture(Box<PostureSnapshot>),
    SessionMemorySnapshot(SessionMemorySnapshot),
    StatementWork(Box<StatementCounterSnapshot>),
    SourceAcquisition(RecordedSourceAcquisition),
    ProviderAcquisition(Box<RecordedProviderAcquisition>),

    // Portable captured operational sample rows
    OperationalSpace(OperationalSpace),
    CounterSample(NativeCounterSample),
    CounterSet(Box<NativeCounterSet>),
    CatalogCounters(Box<NativeCatalogCounters>),
    Queue(QueueSample),
    FileIo(Box<FileIoCounters>),
    Retention(Box<RetentionObservation>),
    RetentionCoverage(RetentionCoverage),
    ExecutionGrant(Box<ExecutionGrantObservation>),
    SessionMemory(Box<SessionMemoryObservation>),
    StatementCounters(Box<StatementCounterSample>),
    RuntimeDistribution(Box<StatementRuntimeDistribution>),
    ConfiguredLogRateLimits(Box<ConfiguredLogRateLimits>),
    CurrentRequestWork(Box<CurrentRequestWorkObservation>),
    MaintenanceProgress(Box<MaintenanceProgressObservation>),
    ReadableSecondaryRecovery(Box<ReadableSecondaryRecoveryPoint>),
    DiagnosticRevision(Box<DiagnosticRevision>),

    // Engine-owned fact catalog
    Engine(EngineFact),
}

impl ObservationBody {
    pub fn space(&self) -> Option<&SpaceUsage> {
        match self {
            Self::Space(value) => Some(value),
            _ => None,
        }
    }

    pub fn counter(&self) -> Option<&OperationalCounter> {
        match self {
            Self::Counter(value) => Some(value),
            _ => None,
        }
    }

    pub fn sequence(&self) -> Option<&SequenceCapacity> {
        match self {
            Self::Sequence(value) => Some(value),
            _ => None,
        }
    }

    pub fn log_failure(&self) -> Option<&LoggedFailure> {
        match self {
            Self::LogFailure(value) => Some(value),
            _ => None,
        }
    }

    pub fn engine_fact(&self) -> Option<&EngineFact> {
        match self {
            Self::Engine(fact) => Some(fact),
            _ => None,
        }
    }

    pub fn engine_fact_mut(&mut self) -> Option<&mut EngineFact> {
        match self {
            Self::Engine(fact) => Some(fact),
            _ => None,
        }
    }

    pub(crate) fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::OperationalSpace(space) => match space.scope {
                FileScope::Database => MeasurementScope::Database,
                FileScope::Server => MeasurementScope::Server,
            },
            Self::CounterSample(sample) => sample.scope,
            Self::CounterSet(set) => set.scope,
            Self::SessionMemory(_) => MeasurementScope::Server,
            Self::Engine(fact) => fact.default_sample_scope(),
            _ => MeasurementScope::Database,
        }
    }

    pub fn is_valid_sample(&self) -> bool {
        let name = |value: &str| value.len() <= 2048;
        match self {
            Self::OperationalSpace(space) => {
                space.population.matches(space.kind, space.scope)
                    && crate::telemetry::storage_time(&space.observed_at)
                    && space.database.as_deref().is_none_or(crate::telemetry::storage_name)
                    && space.native_name.as_deref().is_none_or(name)
                    && space.reuse_wait.as_deref().is_none_or(name)
                    && [&space.total_bytes, &space.used_bytes, &space.limit_bytes]
                        .into_iter()
                        .all(|value| value.as_deref().is_none_or(valid_counter))
                    && space.parts.len() <= 16
                    && space.parts.iter().all(|part| part.bytes.as_deref().is_none_or(valid_counter))
                    && space
                        .parts
                        .iter()
                        .enumerate()
                        .all(|(index, part)| !space.parts[..index].iter().any(|previous| previous.kind == part.kind))
            }
            Self::Sequence(sequence) => {
                name(&sequence.name)
                    && sequence.table.as_deref().is_none_or(name)
                    && [&sequence.current, &sequence.increment, &sequence.minimum, &sequence.maximum]
                        .into_iter()
                        .all(|value| value.len() <= 40 && value.parse::<i128>().is_ok())
            }
            Self::FileIo(counters) => counters.is_valid(),
            Self::CounterSample(counter) => counter.is_valid(),
            Self::StatementCounters(counters) => counters.is_valid(),
            Self::RuntimeDistribution(obs) => obs.is_valid(),
            Self::DiagnosticRevision(revision) => revision.is_valid(),
            Self::CounterSet(counters) => {
                counters.is_valid()
                    && (!cpu_pool_candidate(counters) || MssqlCpuPoolPoint::from_sample(counters).is_ok())
                    && (!cpu_history_candidate(counters) || MssqlCpuHistoryPoint::from_sample(counters).is_ok())
                    && (!resource_governor_candidate(counters)
                        || crate::Engine::Mssql
                            .spec()
                            .performance_counters()
                            .is_some_and(|profile| profile.validate(counters).is_ok()))
                    && (counters.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
                        || MssqlProcessCpuPoint::from_sample(counters).is_ok())
            }
            Self::MaintenanceProgress(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::CatalogCounters(counters) => counters.is_valid(),
            Self::Retention(retainer) => retainer.is_valid(),
            Self::RetentionCoverage(coverage) => coverage.is_valid(),
            Self::ExecutionGrant(grant) => grant.is_valid(),
            Self::SessionMemory(obs) => obs.is_valid(),
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            Self::Queue(queue) => queue.is_valid(),
            Self::ConfiguredLogRateLimits(point) => point.is_valid(),
            Self::Engine(fact) => fact.is_valid_sample(),
            Self::Space(_)
            | Self::Counter(_)
            | Self::LogFailure(_)
            | Self::IndexUsageScope(_)
            | Self::Posture(_)
            | Self::SessionMemorySnapshot(_)
            | Self::StatementWork(_)
            | Self::SourceAcquisition(_)
            | Self::ProviderAcquisition(_) => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::Engine(fact) => return fact.matches_sample_key(key),
            Self::CounterSet(counters) => counters.key(),
            Self::MaintenanceProgress(point) => point.key(),
            Self::CurrentRequestWork(point) => point.key(),
            Self::CatalogCounters(counters) => counters.catalog.key(),
            Self::Retention(retainer) => retainer.key(),
            Self::RetentionCoverage(coverage) => coverage.key(),
            Self::ExecutionGrant(grant) => grant.key(),
            Self::SessionMemory(obs) => obs.key(),
            Self::ReadableSecondaryRecovery(point) => point.key(),
            Self::StatementCounters(counters) => counters.key(),
            Self::RuntimeDistribution(obs) => obs.key(),
            Self::DiagnosticRevision(revision) => Ok(revision.id.clone()),
            Self::ConfiguredLogRateLimits(point) => point.key(),
            Self::OperationalSpace(_)
            | Self::Sequence(_)
            | Self::FileIo(_)
            | Self::CounterSample(_)
            | Self::Queue(_) => return true,
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Engine(fact) => fact.matches_sample_source(source),
            Self::CounterSet(sample) if cpu_pool_candidate(sample) => source == MSSQL_CPU_POOLS_SOURCE,
            Self::CounterSet(sample) if cpu_history_candidate(sample) => source == MSSQL_CPU_HISTORY_SOURCE,
            Self::CounterSet(sample) if numa_node_candidate(sample) => {
                MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| source == point.kind().source())
            }
            Self::CounterSet(sample) if resource_governor_candidate(sample) => {
                source == crate::source_id::PERFORMANCE_COUNTERS
            }
            Self::CounterSet(sample)
                if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) =>
            {
                source == crate::source_id::PROCESSOR_TOPOLOGY
            }
            Self::ConfiguredLogRateLimits(_) => source == crate::telemetry::CONFIGURED_LOG_RATES_SOURCE,
            Self::OperationalSpace(space) if space.population == StoragePopulation::SharedTempdbTransactionLog => {
                source == crate::source_id::LOG_CAPACITY
            }
            Self::Retention(retainer) => retainer.source == source,
            Self::RetentionCoverage(_) => source == RetentionCoverage::SOURCE,
            Self::ExecutionGrant(grant) => grant.source == source,
            Self::SessionMemory(obs) => obs.source == source,
            Self::ReadableSecondaryRecovery(_) => source == crate::source_id::READABLE_SECONDARY_RECOVERY,
            Self::RuntimeDistribution(obs) => obs.distribution.source == source,
            _ => self.is_valid_sample(),
        }
    }

    #[cfg(test)]
    pub(crate) fn redact(&mut self, engine: crate::Engine) {
        self.redact_sample(engine);
    }

    pub(crate) fn redact_sample(&mut self, engine: crate::Engine) {
        match self {
            Self::CatalogCounters(counters) => counters.catalog.redact(engine),
            Self::ExecutionGrant(grant) => grant.redact(engine),
            Self::ReadableSecondaryRecovery(point) => point.redact(),
            Self::CurrentRequestWork(obs) => obs.redact(),
            Self::Engine(fact) => fact.redact_sample(engine),
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::CatalogCounters(value) => [
                value.catalog.definition.as_ref().map(|v| DefinitionReference {
                    kind: DefinitionContentKind::Definition,
                    pointer: "/record/data/body/data/catalog/definition/payload".into(),
                    payload: &v.payload,
                }),
                value.catalog.predicate.as_ref().map(|v| DefinitionReference {
                    kind: DefinitionContentKind::Expression,
                    pointer: "/record/data/body/data/catalog/predicate/payload".into(),
                    payload: &v.payload,
                }),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::ReadableSecondaryRecovery(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: "/record/data/body/data/focus/original/statement".into(),
                payload: &value.focus.original.statement,
            }],
            Self::ExecutionGrant(value) => value
                .request
                .as_ref()
                .map(|r| DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: "/record/data/body/data/request/statement".into(),
                    payload: &r.statement,
                })
                .into_iter()
                .collect(),
            Self::CurrentRequestWork(value) => {
                let mut fields = vec![DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: "/record/data/body/data/statement".into(),
                    payload: &value.statement,
                }];
                if let CurrentRequestWorkNative::Mssql { work } = &value.native
                    && let MssqlCurrentRequestPlan::Observed { plan, .. } = &work.current_plan
                {
                    fields.push(DefinitionReference {
                        kind: DefinitionContentKind::Plan,
                        pointer: "/record/data/body/data/native/work/current_plan/plan".into(),
                        payload: plan,
                    });
                }
                fields
            }
            Self::Engine(fact) => fact.definition_fields("/record/data/body/data/fact/data"),
            _ => Vec::new(),
        }
    }
}

fn set_portable_singleton(
    snapshot: &mut crate::Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&ObservationBody) -> bool,
    body: Option<ObservationBody>,
) {
    snapshot.observations.retain(|obs| !matches_variant(&obs.body));
    if let Some(body) = body {
        snapshot.observations.push(Observation::new(source, scope, body));
    }
}

fn take_portable_singleton<T>(
    snapshot: &mut crate::Snapshot,
    matches_variant: impl Fn(&ObservationBody) -> bool,
    unwrap: impl FnOnce(ObservationBody) -> T,
) -> Option<T> {
    let idx = snapshot.observations.iter().position(|obs| matches_variant(&obs.body))?;
    Some(unwrap(snapshot.observations.remove(idx).body))
}

impl crate::Snapshot {
    pub fn push_observation(&mut self, observation: Observation) {
        self.observations.push(observation);
    }

    pub fn spaces(&self) -> impl Iterator<Item = &SpaceUsage> {
        self.observations.iter().filter_map(|obs| obs.body.space())
    }

    pub fn spaces_mut(&mut self) -> impl Iterator<Item = &mut SpaceUsage> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Space(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_space(&mut self, space: SpaceUsage) {
        let scope = match space.scope {
            FileScope::Database => MeasurementScope::Database,
            FileScope::Server => MeasurementScope::Server,
        };
        let src = match space.kind {
            crate::FileKind::Log => crate::source_id::LOG_CAPACITY,
            crate::FileKind::Temp => crate::source_id::TEMP_CAPACITY,
            _ => crate::source_id::FILE_CAPACITY,
        };
        self.observations.push(Observation::new(src, scope, ObservationBody::Space(space)));
    }

    pub fn set_spaces(&mut self, spaces: Vec<SpaceUsage>) {
        self.clear_spaces();
        for space in spaces {
            self.push_space(space);
        }
    }

    pub fn clear_spaces(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Space(_)));
    }

    pub fn counters(&self) -> impl Iterator<Item = &OperationalCounter> {
        self.observations.iter().filter_map(|obs| obs.body.counter())
    }

    pub fn counters_mut(&mut self) -> impl Iterator<Item = &mut OperationalCounter> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Counter(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_counter(&mut self, counter: OperationalCounter) {
        let scope = match counter.scope {
            FileScope::Database => MeasurementScope::Database,
            FileScope::Server => MeasurementScope::Server,
        };
        self.observations.push(Observation::new(crate::source_id::SIGNALS, scope, ObservationBody::Counter(counter)));
    }

    pub fn set_counters(&mut self, counters: Vec<OperationalCounter>) {
        self.clear_counters();
        for counter in counters {
            self.push_counter(counter);
        }
    }

    pub fn clear_counters(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Counter(_)));
    }

    pub fn sequences(&self) -> impl Iterator<Item = &SequenceCapacity> {
        self.observations.iter().filter_map(|obs| obs.body.sequence())
    }

    pub fn sequences_mut(&mut self) -> impl Iterator<Item = &mut SequenceCapacity> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::Sequence(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_sequence(&mut self, seq: SequenceCapacity) {
        self.observations
            .push(Observation::database(crate::source_id::SEQUENCE_CAPACITY, ObservationBody::Sequence(seq)));
    }

    pub fn extend_sequences(&mut self, sequences: impl IntoIterator<Item = SequenceCapacity>) {
        for seq in sequences {
            self.push_sequence(seq);
        }
    }

    pub fn set_sequences(&mut self, sequences: Vec<SequenceCapacity>) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Sequence(_)));
        self.extend_sequences(sequences);
    }

    pub fn log_failures(&self) -> impl Iterator<Item = &LoggedFailure> {
        self.observations.iter().filter_map(|obs| obs.body.log_failure())
    }

    pub fn log_failures_mut(&mut self) -> impl Iterator<Item = &mut LoggedFailure> {
        self.observations.iter_mut().filter_map(|obs| match &mut obs.body {
            ObservationBody::LogFailure(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_log_failure(&mut self, failure: LoggedFailure) {
        self.observations
            .push(Observation::database(crate::source_id::QUERY_LOG, ObservationBody::LogFailure(failure)));
    }

    pub fn set_log_failures(&mut self, failures: Vec<LoggedFailure>) {
        self.clear_log_failures();
        for failure in failures {
            self.push_log_failure(failure);
        }
    }

    pub fn clear_log_failures(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::LogFailure(_)));
    }

    pub fn index_usage_scope(&self) -> Option<IndexUsageScope> {
        self.observations.iter().find_map(|obs| match obs.body {
            ObservationBody::IndexUsageScope(scope) => Some(scope),
            _ => None,
        })
    }

    pub fn set_index_usage_scope(&mut self, scope: Option<IndexUsageScope>) {
        set_portable_singleton(
            self,
            crate::source_id::INDEXES,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::IndexUsageScope(_)),
            scope.map(ObservationBody::IndexUsageScope),
        );
    }

    pub fn session_memory(&self) -> Option<&SessionMemorySnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::SessionMemorySnapshot(v) => Some(v),
            _ => None,
        })
    }

    pub fn session_memory_mut(&mut self) -> Option<&mut SessionMemorySnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::SessionMemorySnapshot(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_session_memory(&mut self, value: Option<SessionMemorySnapshot>) {
        set_portable_singleton(
            self,
            crate::source_id::SESSION_MEMORY,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::SessionMemorySnapshot(_)),
            value.map(ObservationBody::SessionMemorySnapshot),
        );
    }

    pub fn posture(&self) -> Option<&PostureSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Posture(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn posture_mut(&mut self) -> Option<&mut PostureSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Posture(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn posture_or_insert_default(&mut self) -> &mut PostureSnapshot {
        if self.posture().is_none() {
            self.observations
                .push(Observation::database(crate::POSTURE_SOURCE, ObservationBody::Posture(Box::default())));
        }
        self.posture_mut().expect("posture inserted")
    }

    pub fn set_posture(&mut self, value: Option<Box<PostureSnapshot>>) {
        set_portable_singleton(
            self,
            crate::POSTURE_SOURCE,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::Posture(_)),
            value.map(ObservationBody::Posture),
        );
    }

    pub fn source_acquisitions(&self) -> impl Iterator<Item = &RecordedSourceAcquisition> {
        self.observations.iter().filter_map(|obs| match &obs.body {
            ObservationBody::SourceAcquisition(v) => Some(v),
            _ => None,
        })
    }

    pub fn source_acquisitions_vec(&self) -> Vec<RecordedSourceAcquisition> {
        self.source_acquisitions().cloned().collect()
    }

    pub fn push_source_acquisition(&mut self, value: RecordedSourceAcquisition) {
        self.observations.push(Observation::database("source-acquisition", ObservationBody::SourceAcquisition(value)));
    }

    pub fn append_source_acquisition(&mut self, original: Box<crate::CapturedSourceAcquisition>) -> Result<()> {
        let mut list = self.source_acquisitions_vec();
        crate::append_source_acquisition(&mut list, original)?;
        self.set_source_acquisitions(list);
        Ok(())
    }

    pub fn set_source_acquisitions(&mut self, values: Vec<RecordedSourceAcquisition>) {
        self.clear_source_acquisitions();
        for value in values {
            self.push_source_acquisition(value);
        }
    }

    pub fn clear_source_acquisitions(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::SourceAcquisition(_)));
    }

    pub fn provider_acquisition(&self) -> Option<&RecordedProviderAcquisition> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::ProviderAcquisition(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn set_provider_acquisition(&mut self, value: Option<Box<RecordedProviderAcquisition>>) {
        set_portable_singleton(
            self,
            "provider-acquisition",
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::ProviderAcquisition(_)),
            value.map(ObservationBody::ProviderAcquisition),
        );
    }

    pub fn statement_work(&self) -> Option<&StatementCounterSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::StatementWork(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn statement_work_mut(&mut self) -> Option<&mut StatementCounterSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::StatementWork(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn take_statement_work(&mut self) -> Option<Box<StatementCounterSnapshot>> {
        take_portable_singleton(
            self,
            |b| matches!(b, ObservationBody::StatementWork(_)),
            |b| match b {
                ObservationBody::StatementWork(v) => v,
                _ => unreachable!(),
            },
        )
    }

    pub fn set_statement_work(&mut self, value: Option<Box<StatementCounterSnapshot>>) {
        let source = value.as_ref().map_or(crate::source_id::WORKLOAD, |v| v.source.as_str()).to_owned();
        set_portable_singleton(
            self,
            &source,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::StatementWork(_)),
            value.map(ObservationBody::StatementWork),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::FileKind;
    use crate::facts::{ClickhouseFact, MssqlFact, MysqlFact, PostgresFact, SqliteFact, YugabyteFact};
    use crate::operations::{ClusterHealth, FreezeAge, OperationalCounterKind, SqliteFileHealth};
    use crate::telemetry::RecordedOperationalRead;

    #[test]
    fn observation_envelope_and_engine_facts_round_trip_with_distinct_wire_tags() {
        let unavailable =
            || RecordedOperationalRead::Unavailable { reason: crate::message!("view.table_memory.sharing_withheld") };
        let samples = vec![
            Observation::database(
                "file_capacity",
                ObservationBody::Space(SpaceUsage {
                    origin: None,
                    parts: vec![],
                    name: "PRIMARY".into(),
                    kind: FileKind::Data,
                    scope: FileScope::Database,
                    total_bytes: 1024.0,
                    used_bytes: 512.0,
                    growth_enabled: Some(true),
                    limit_bytes: None,
                    reuse_wait: None,
                }),
            ),
            Observation::server(
                "archiver",
                ObservationBody::Counter(OperationalCounter {
                    kind: OperationalCounterKind::ArchiveFailures,
                    subject: "wal".into(),
                    scope: FileScope::Server,
                    count: 2.0,
                    since: Some("2026-11-01T00:00:00Z".into()),
                    last_event_at: None,
                    before: None,
                }),
            ),
            Observation::sample(
                "sequence_capacity",
                "public.orders_id_seq",
                ObservationBody::Sequence(SequenceCapacity {
                    name: "public.orders_id_seq".into(),
                    table: Some("public.orders".into()),
                    current: "42".into(),
                    increment: "1".into(),
                    minimum: "1".into(),
                    maximum: "2147483647".into(),
                    cycles: false,
                    allocated: true,
                }),
            ),
            Observation::database(
                "query log",
                ObservationBody::LogFailure(LoggedFailure {
                    query_id: "q1".into(),
                    statement: "SELECT ?".into(),
                    code: "23505".into(),
                    count: 3.0,
                    first_at: None,
                    last_at: None,
                }),
            ),
            Observation::database(
                "docdb-index-usage",
                ObservationBody::IndexUsageScope(IndexUsageScope::AllReadMembers),
            ),
            Observation::database("posture", ObservationBody::Posture(Box::default())),
            Observation::database(
                "table-memory",
                ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TableMemory(unavailable()))),
            ),
            Observation::database(
                "multixacts",
                ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(FreezeAge {
                    subject: "app".into(),
                    age: 1000.0,
                    freeze_max_age: Some(400_000_000.0),
                }))),
            ),
            Observation::server(
                "cluster_health",
                ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(ClusterHealth {
                    ready: Some(true),
                    connected: Some(true),
                    primary_component: Some(true),
                    local_state: Some("Synced".into()),
                    flow_control_paused: Some(0.0),
                }))),
            ),
            Observation::database(
                "wal_file",
                ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(SqliteFileHealth {
                    wal_bytes: Some(4096.0),
                    before: None,
                }))),
            ),
            Observation::server(
                "clickhouse",
                ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(
                    crate::telemetry::ClickHouseObservation::NodePressure(crate::telemetry::ClickHouseNodePressure {
                        node: "ch-1".into(),
                        database: "analytics".into(),
                        metric: crate::telemetry::ClickHousePressureMetric::QuotaCpu,
                        first_minute: 1_764_460_800,
                        values: [0.1, 0.2, 0.3, 0.4, 0.5],
                    }),
                )))),
            ),
            Observation::engine_sample(
                "ysql-terminated-queries",
                "yb-term-1",
                EngineFact::Yugabyte(YugabyteFact::Termination(Box::new(
                    crate::telemetry::YsqlTerminationObservation {
                        node: "yb-1".into(),
                        database_oid: 16384,
                        emitter_node: None,
                        query_id: None,
                        started_at: None,
                        ended_at: "2026-11-30T00:00:00Z".into(),
                        reason: crate::operations::TerminationReason::Sigkill,
                        history_complete: true,
                    },
                ))),
            ),
        ];

        let mut engine_tags = BTreeSet::new();
        for sample in &samples {
            let value = serde_json::to_value(sample).unwrap();
            if let ObservationBody::Engine(_) = &sample.body {
                assert_eq!(value["body"]["kind"], "engine");
                let engine_tag = value["body"]["data"]["engine"].as_str().unwrap().to_owned();
                assert!(engine_tags.insert(engine_tag), "duplicate engine tag in test matrix");
            }
            let decoded: Observation = serde_json::from_value(value).unwrap();
            assert_eq!(&decoded, sample);
        }
        assert_eq!(engine_tags.len(), crate::Engine::ALL.len());
    }
}

//! Single typed observation envelope carried on [`crate::Snapshot::observations`].
//!
//! Portable observations use shared [`ObservationBody`] variants (`Space`, `Counter`, `Sequence`, `Jobs`, …) so
//! portable checks, views, and surfaces never name an engine. Engine-specific records sit inside
//! [`ObservationBody::Engine`] ([`crate::facts::EngineFact`]), which only `<engine>` modules may open.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::facts::EngineFact;
use crate::operations::{
    IndexUsageScope, LoggedFailure, MemoryFailureSnapshot, NodeResources, OperationalCounter, SequenceCapacity,
    SpaceUsage, TerminationHistory,
};
use crate::telemetry::{
    CleanupSnapshot, CompilerAdmissionSnapshot, DatabasePropertiesRead, JobsSnapshot, MaintenanceProgressSnapshot,
    NativeFailureSnapshot, NativeIdentity, PageWaitSnapshot, RecordedPerformanceCounters, RecordedQueryHistoryRead,
    SessionMemorySnapshot, StatementCounterSnapshot, StorageRead, TaskSpaceSnapshot,
};
use crate::waits::ActivityHistory;
use crate::{MeasurementScope, PostureSnapshot, RecordedProviderAcquisition, RecordedSourceAcquisition, SourceOutcome};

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

impl From<&str> for SourceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for SourceId {
    fn from(value: String) -> Self {
        Self(value)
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

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One source-qualified observation recorded in [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct Observation {
    pub source: SourceId,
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
        Self { source: source.into(), scope, identity: None, window: None, coverage: None, body }
    }

    pub fn database(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Database, body)
    }

    pub fn server(source: impl Into<SourceId>, body: ObservationBody) -> Self {
        Self::new(source, MeasurementScope::Server, body)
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
}

/// Payload of an [`Observation`]. Shared variants carry engine-free operational evidence; [`Self::Engine`] carries
/// records owned by one engine's `facts/<engine>.rs` catalog.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ObservationBody {
    Space(SpaceUsage),
    Counter(OperationalCounter),
    Sequence(SequenceCapacity),
    LogFailure(LoggedFailure),
    IndexUsageScope(IndexUsageScope),
    ActivityHistory(ActivityHistory),
    TerminationHistory(TerminationHistory),
    NodeResources(NodeResources),
    MemoryFailures(MemoryFailureSnapshot),
    NativeFailures(NativeFailureSnapshot),
    Jobs(Box<JobsSnapshot>),
    SessionMemory(SessionMemorySnapshot),
    PageWaits(PageWaitSnapshot),
    TaskSpace(TaskSpaceSnapshot),
    CompilerAdmission(CompilerAdmissionSnapshot),
    MaintenanceProgress(MaintenanceProgressSnapshot),
    Cleanup(CleanupSnapshot),
    Posture(Box<PostureSnapshot>),
    SourceAcquisition(RecordedSourceAcquisition),
    ProviderAcquisition(Box<RecordedProviderAcquisition>),
    Storage(Box<StorageRead>),
    DatabaseProperties(Box<DatabasePropertiesRead>),
    DatabasePerformanceCounters(RecordedPerformanceCounters),
    StatementWork(Box<StatementCounterSnapshot>),
    RuntimeFragments(Box<RecordedQueryHistoryRead>),
    QueryWaitFragments(Box<RecordedQueryHistoryRead>),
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
            crate::FileScope::Database => MeasurementScope::Database,
            crate::FileScope::Server => MeasurementScope::Server,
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
            crate::FileScope::Database => MeasurementScope::Database,
            crate::FileScope::Server => MeasurementScope::Server,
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

    pub fn activity_history(&self) -> Option<&ActivityHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::ActivityHistory(v) => Some(v),
            _ => None,
        })
    }

    pub fn activity_history_mut(&mut self) -> Option<&mut ActivityHistory> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::ActivityHistory(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_activity_history(&mut self, value: Option<ActivityHistory>) {
        set_portable_singleton(
            self,
            crate::source_id::DOCDB_ACTIVITY_HISTORY,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::ActivityHistory(_)),
            value.map(ObservationBody::ActivityHistory),
        );
    }

    pub fn termination_history(&self) -> Option<&TerminationHistory> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::TerminationHistory(v) => Some(v),
            _ => None,
        })
    }

    pub fn termination_history_mut(&mut self) -> Option<&mut TerminationHistory> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::TerminationHistory(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_termination_history(&mut self, value: Option<TerminationHistory>) {
        set_portable_singleton(
            self,
            crate::source_id::DOCDB_TERMINATIONS,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::TerminationHistory(_)),
            value.map(ObservationBody::TerminationHistory),
        );
    }

    pub fn node_resources(&self) -> Option<&NodeResources> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::NodeResources(v) => Some(v),
            _ => None,
        })
    }

    pub fn node_resources_mut(&mut self) -> Option<&mut NodeResources> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::NodeResources(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_node_resources(&mut self, value: Option<NodeResources>) {
        set_portable_singleton(
            self,
            crate::source_id::DOCDB_NODE_RESOURCES,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::NodeResources(_)),
            value.map(ObservationBody::NodeResources),
        );
    }

    pub fn memory_failures(&self) -> Option<&MemoryFailureSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::MemoryFailures(v) => Some(v),
            _ => None,
        })
    }

    pub fn memory_failures_mut(&mut self) -> Option<&mut MemoryFailureSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::MemoryFailures(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_memory_failures(&mut self, value: Option<MemoryFailureSnapshot>) {
        let scope = value.as_ref().map_or(MeasurementScope::Server, |v| v.scope);
        let source = value.as_ref().map_or_else(|| crate::source_id::MEMORY_FAILURES.to_owned(), |v| v.source.clone());
        set_portable_singleton(
            self,
            &source,
            scope,
            |b| matches!(b, ObservationBody::MemoryFailures(_)),
            value.map(ObservationBody::MemoryFailures),
        );
    }

    pub fn native_failures(&self) -> Option<&NativeFailureSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::NativeFailures(v) => Some(v),
            _ => None,
        })
    }

    pub fn native_failures_mut(&mut self) -> Option<&mut NativeFailureSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::NativeFailures(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_native_failures(&mut self, value: Option<NativeFailureSnapshot>) {
        let source = value.as_ref().map_or_else(|| crate::source_id::NATIVE_FAILURES.to_owned(), |v| v.source.clone());
        set_portable_singleton(
            self,
            &source,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::NativeFailures(_)),
            value.map(ObservationBody::NativeFailures),
        );
    }

    pub fn jobs(&self) -> Option<&JobsSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Jobs(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn jobs_mut(&mut self) -> Option<&mut JobsSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Jobs(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn take_jobs(&mut self) -> Option<Box<JobsSnapshot>> {
        take_portable_singleton(
            self,
            |b| matches!(b, ObservationBody::Jobs(_)),
            |b| match b {
                ObservationBody::Jobs(v) => v,
                _ => unreachable!(),
            },
        )
    }

    pub fn set_jobs(&mut self, value: Option<Box<JobsSnapshot>>) {
        let source = value.as_ref().map_or("jobs", |v| v.primary_source()).to_owned();
        set_portable_singleton(
            self,
            &source,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::Jobs(_)),
            value.map(ObservationBody::Jobs),
        );
    }

    pub fn session_memory(&self) -> Option<&SessionMemorySnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::SessionMemory(v) => Some(v),
            _ => None,
        })
    }

    pub fn session_memory_mut(&mut self) -> Option<&mut SessionMemorySnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::SessionMemory(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_session_memory(&mut self, value: Option<SessionMemorySnapshot>) {
        set_portable_singleton(
            self,
            crate::source_id::SESSION_MEMORY,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::SessionMemory(_)),
            value.map(ObservationBody::SessionMemory),
        );
    }

    pub fn page_waits(&self) -> Option<&PageWaitSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::PageWaits(v) => Some(v),
            _ => None,
        })
    }

    pub fn page_waits_mut(&mut self) -> Option<&mut PageWaitSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::PageWaits(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_page_waits(&mut self, value: Option<PageWaitSnapshot>) {
        set_portable_singleton(
            self,
            crate::source_id::PAGE_WAIT_TARGETS,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::PageWaits(_)),
            value.map(ObservationBody::PageWaits),
        );
    }

    pub fn task_space(&self) -> Option<&TaskSpaceSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::TaskSpace(v) => Some(v),
            _ => None,
        })
    }

    pub fn task_space_mut(&mut self) -> Option<&mut TaskSpaceSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::TaskSpace(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_task_space(&mut self, value: Option<TaskSpaceSnapshot>) {
        set_portable_singleton(
            self,
            crate::source_id::TASK_SPACE,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::TaskSpace(_)),
            value.map(ObservationBody::TaskSpace),
        );
    }

    pub fn compiler_admission(&self) -> Option<&CompilerAdmissionSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::CompilerAdmission(v) => Some(v),
            _ => None,
        })
    }

    pub fn compiler_admission_mut(&mut self) -> Option<&mut CompilerAdmissionSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::CompilerAdmission(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_compiler_admission(&mut self, value: Option<CompilerAdmissionSnapshot>) {
        set_portable_singleton(
            self,
            crate::source_id::COMPILATION_GATEWAYS,
            MeasurementScope::Server,
            |b| matches!(b, ObservationBody::CompilerAdmission(_)),
            value.map(ObservationBody::CompilerAdmission),
        );
    }

    pub fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::MaintenanceProgress(v) => Some(v),
            _ => None,
        })
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::MaintenanceProgress(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_maintenance_progress(&mut self, value: Option<MaintenanceProgressSnapshot>) {
        set_portable_singleton(
            self,
            "maintenance_progress",
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::MaintenanceProgress(_)),
            value.map(ObservationBody::MaintenanceProgress),
        );
    }

    pub fn cleanups(&self) -> impl Iterator<Item = &CleanupSnapshot> {
        self.observations.iter().filter_map(|obs| match &obs.body {
            ObservationBody::Cleanup(v) => Some(v),
            _ => None,
        })
    }

    pub fn push_cleanup(&mut self, value: CleanupSnapshot) {
        let source = value.source.clone();
        self.observations.push(Observation::database(source, ObservationBody::Cleanup(value)));
    }

    pub fn set_cleanups(&mut self, values: Vec<CleanupSnapshot>) {
        self.clear_cleanups();
        for value in values {
            self.push_cleanup(value);
        }
    }

    pub fn clear_cleanups(&mut self) {
        self.observations.retain(|obs| !matches!(obs.body, ObservationBody::Cleanup(_)));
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

    pub fn append_source_acquisition(&mut self, original: Box<crate::CapturedSourceAcquisition>) -> crate::Result<()> {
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

    pub fn storage_read(&self) -> Option<&StorageRead> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::Storage(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn storage_read_mut(&mut self) -> Option<&mut StorageRead> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::Storage(v) => Some(v.as_mut()),
            _ => None,
        })
    }

    pub fn take_storage_read(&mut self) -> Option<Box<StorageRead>> {
        take_portable_singleton(
            self,
            |b| matches!(b, ObservationBody::Storage(_)),
            |b| match b {
                ObservationBody::Storage(v) => v,
                _ => unreachable!(),
            },
        )
    }

    pub fn set_storage_read(&mut self, value: Option<Box<StorageRead>>) {
        set_portable_singleton(
            self,
            crate::source_id::FILE_CAPACITY,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::Storage(_)),
            value.map(ObservationBody::Storage),
        );
    }

    pub fn database_properties(&self) -> Option<&DatabasePropertiesRead> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::DatabaseProperties(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn take_database_properties(&mut self) -> Option<Box<DatabasePropertiesRead>> {
        take_portable_singleton(
            self,
            |b| matches!(b, ObservationBody::DatabaseProperties(_)),
            |b| match b {
                ObservationBody::DatabaseProperties(v) => v,
                _ => unreachable!(),
            },
        )
    }

    pub fn set_database_properties(&mut self, value: Option<Box<DatabasePropertiesRead>>) {
        set_portable_singleton(
            self,
            crate::telemetry::DATABASE_PROPERTIES_SOURCE,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::DatabaseProperties(_)),
            value.map(ObservationBody::DatabaseProperties),
        );
    }

    pub fn database_performance_counters(&self) -> Option<&RecordedPerformanceCounters> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::DatabasePerformanceCounters(v) => Some(v),
            _ => None,
        })
    }

    pub fn database_performance_counters_mut(&mut self) -> Option<&mut RecordedPerformanceCounters> {
        self.observations.iter_mut().find_map(|obs| match &mut obs.body {
            ObservationBody::DatabasePerformanceCounters(v) => Some(v),
            _ => None,
        })
    }

    pub fn set_database_performance_counters(&mut self, value: Option<RecordedPerformanceCounters>) {
        set_portable_singleton(
            self,
            crate::source_id::PERFORMANCE_COUNTERS,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::DatabasePerformanceCounters(_)),
            value.map(ObservationBody::DatabasePerformanceCounters),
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

    pub fn runtime_fragments(&self) -> Option<&RecordedQueryHistoryRead> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::RuntimeFragments(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn set_runtime_fragments(&mut self, value: Option<Box<RecordedQueryHistoryRead>>) {
        set_portable_singleton(
            self,
            crate::source_id::QUERY_STORE,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::RuntimeFragments(_)),
            value.map(ObservationBody::RuntimeFragments),
        );
    }

    pub fn query_wait_fragments(&self) -> Option<&RecordedQueryHistoryRead> {
        self.observations.iter().find_map(|obs| match &obs.body {
            ObservationBody::QueryWaitFragments(v) => Some(v.as_ref()),
            _ => None,
        })
    }

    pub fn set_query_wait_fragments(&mut self, value: Option<Box<RecordedQueryHistoryRead>>) {
        set_portable_singleton(
            self,
            crate::source_id::QUERY_WAITS,
            MeasurementScope::Database,
            |b| matches!(b, ObservationBody::QueryWaitFragments(_)),
            value.map(ObservationBody::QueryWaitFragments),
        );
    }

    /// Native job diagnostics and retained error buffers are independent source-owned assessments of the opt-in.
    /// An explicit unavailable/not-applicable source still counts as assessed; it never becomes successful evidence.
    pub fn native_failure_diagnostics_assessed(&self) -> bool {
        let spec = self.server.engine.spec();
        self.native_failures().is_some()
            || self.jobs().is_some()
            || self.sources.iter().any(|source| spec.is_native_failure_or_job_source(&source.source))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::facts::{ClickhouseFact, MssqlFact, MysqlFact, PostgresFact, SqliteFact, YugabyteFact};
    use crate::operations::{ClusterHealth, FreezeAge, OperationalCounterKind, SqliteFileHealth};
    use crate::telemetry::RecordedOperationalRead;
    use crate::{FileKind, FileScope};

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
            Observation::database(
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
            Observation::database(
                "sequence_capacity",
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
            Observation::server(
                "wal_file",
                ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(SqliteFileHealth {
                    wal_bytes: Some(4096.0),
                    before: None,
                }))),
            ),
            Observation::server(
                "clickhouse",
                ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(
                    crate::telemetry::ClickHouseObservation::NodePressure(crate::telemetry::ClickHouseNodePressure {
                        node: "ch-1".into(),
                        database: "analytics".into(),
                        metric: crate::telemetry::ClickHousePressureMetric::QuotaCpu,
                        first_minute: 1_764_460_800,
                        values: [0.1, 0.2, 0.3, 0.4, 0.5],
                    }),
                ))),
            ),
            Observation::server(
                "docdb-terminations",
                ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::Termination(Box::new(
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
                )))),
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

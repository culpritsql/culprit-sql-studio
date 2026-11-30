//! A native interval, retained samples and event/counter semantics are different contracts.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum TelemetryCollection {
    QueryHistory,
    ResourceHistory,
    DeadlockHistory,
    Activity,
    Diagnostics,
    DerivedDiagnosis,
    CollectorConnections,
    Snapshot(SnapshotDataset),
}
impl TelemetryCollection {
    /// Local synthesis is sealed through the canonical path, never enrolled or acquired by a native provider.
    pub fn is_local_output(self) -> bool {
        matches!(self, Self::Diagnostics | Self::DerivedDiagnosis | Self::CollectorConnections)
    }
    pub fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::QueryHistory => &[
                TelemetryStream::QueryRuntime,
                TelemetryStream::QueryWaits,
                TelemetryStream::QueryDefinitions,
                TelemetryStream::PlanDefinitions,
            ],
            Self::ResourceHistory => &[TelemetryStream::ResourceSamples],
            Self::DeadlockHistory => &[TelemetryStream::DeadlockEvents],
            Self::Activity => &[TelemetryStream::ActivityObservations],
            Self::CollectorConnections => &[TelemetryStream::CollectorConnections],
            Self::Diagnostics => &[TelemetryStream::OperationalSamples, TelemetryStream::DiagnosticCheckpoints],
            Self::DerivedDiagnosis => {
                &[TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges]
            }
            Self::Snapshot(dataset) => dataset.streams(),
        }
    }
    pub fn source_streams(self) -> &'static [TelemetryStream] {
        self.streams()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
pub enum CollectionSelection {
    ClickHouseInvestigation {
        focus: Box<ClickHouseInvestigation>,
    },
    CollectorConnection {
        attempt: CaptureIdentity,
    },
    SourceRead {
        focus: Box<SourceReadFocus>,
        execution: Box<SourceReadExecutionScope>,
    },
    QueryHistory {
        from: String,
        until: String,
    },
    ResourceHistory {
        from: String,
        until: String,
    },
    DeadlockHistory {
        from: String,
        until: String,
    },
    Activity,
    /// Six current native user-resource-pool settings, independent of optional elastic-pool membership.
    ResourcePoolSettings,
    FocusedBlocking {
        focus: Box<ActivityRequestFocus>,
    },
    CacheEntryMemory {
        focus: Box<CacheEntryMemoryFocus>,
    },
    TableMemory {
        target: Box<MssqlObjectIdentity>,
    },
    ColumnstoreRowgroups {
        target: Box<MssqlColumnstoreTarget>,
    },
    FullTextPopulations {
        target: Box<MssqlFullTextPopulationTarget>,
    },
    FocusedPageWait {
        focus: Box<ActivityWaitFocus>,
    },
    PageWaitTasks {
        activity: DiagnosticCaptureRef,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
    PageWaitWriters {
        focus: Box<PageWaitWriterFocus>,
    },
    PageTaskHolders {
        focus: Box<PageTaskHolderFocus>,
    },
    FocusedRequestMemory {
        focus: Box<ActivityRequestFocus>,
    },
    MaintenanceProgress {
        focus: Box<ActivityRequestFocus>,
    },
    CurrentRequestWork {
        focus: Box<ActivityRequestFocus>,
    },
    FocusedCompilationAdmission {
        focus: Box<ActivityRequestFocus>,
    },
    SharedCompilationAdmissionFocus {
        focus: Box<ActivityRequestFocus>,
        partition: SourcePartition,
    },
    SharedPageWaitFocus {
        focus: Box<ActivityWaitFocus>,
        partition: SourcePartition,
    },
    DerivedDiagnosis {
        analysis_id: String,
    },
    Diagnostics {
        parent: DiagnosticCaptureRef,
        controller_version: u32,
        step_id: String,
    },
    Snapshot {
        dataset: SnapshotDataset,
    },
}
impl CollectionSelection {
    pub fn collection(&self) -> TelemetryCollection {
        match self {
            Self::ClickHouseInvestigation { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            Self::SourceRead { focus, .. } => focus.question.collection(),
            Self::ResourcePoolSettings => TelemetryCollection::Snapshot(SnapshotDataset::Settings),
            Self::QueryHistory { .. } => TelemetryCollection::QueryHistory,
            Self::ResourceHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::DeadlockHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity | Self::FocusedBlocking { .. } => TelemetryCollection::Activity,
            Self::FocusedRequestMemory { .. } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestMemory),
            Self::MaintenanceProgress { .. } => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
            Self::CurrentRequestWork { .. } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
            Self::FocusedCompilationAdmission { .. } | Self::SharedCompilationAdmissionFocus { .. } => {
                TelemetryCollection::Snapshot(SnapshotDataset::CompilerAdmission)
            }
            Self::CacheEntryMemory { .. } => TelemetryCollection::Snapshot(SnapshotDataset::CacheEntryMemory),
            Self::TableMemory { .. } => TelemetryCollection::Snapshot(SnapshotDataset::TableMemory),
            Self::ColumnstoreRowgroups { .. } => TelemetryCollection::Snapshot(SnapshotDataset::ColumnstoreRowgroups),
            Self::FullTextPopulations { .. } => TelemetryCollection::Snapshot(SnapshotDataset::FullTextPopulations),
            Self::FocusedPageWait { .. } | Self::SharedPageWaitFocus { .. } | Self::PageWaitTasks { .. } => {
                TelemetryCollection::Snapshot(SnapshotDataset::PageWaitTargets)
            }
            Self::PageWaitWriters { .. } => TelemetryCollection::Snapshot(SnapshotDataset::PageWaitWriters),
            Self::PageTaskHolders { .. } => TelemetryCollection::Snapshot(SnapshotDataset::PageTaskHolders),
            Self::DerivedDiagnosis { .. } => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection { .. } => TelemetryCollection::CollectorConnections,
            Self::Diagnostics { .. } => TelemetryCollection::Diagnostics,
            Self::Snapshot { dataset } => TelemetryCollection::Snapshot(*dataset),
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::FocusedPageWait { focus } | Self::SharedPageWaitFocus { focus, .. } => Some(&focus.participant),
            Self::PageWaitWriters { focus } => Some(&focus.waiter.participant),
            Self::PageTaskHolders { focus } => Some(&focus.participant),
            Self::FocusedRequestMemory { focus }
            | Self::FocusedBlocking { focus }
            | Self::MaintenanceProgress { focus }
            | Self::CurrentRequestWork { focus }
            | Self::FocusedCompilationAdmission { focus }
            | Self::SharedCompilationAdmissionFocus { focus, .. } => Some(focus),
            _ => None,
        }
    }

    /// The outbox/recovery owner must authenticate retained capture receipts before this work can begin.
    pub fn requires_authenticated_parent(&self) -> bool {
        self.focus().is_some()
            || matches!(self, Self::SourceRead { .. } | Self::PageWaitTasks { .. } | Self::Diagnostics { .. })
    }

    pub fn shared_partition(&self) -> Option<&SourcePartition> {
        match self {
            Self::SharedPageWaitFocus { partition, .. } | Self::SharedCompilationAdmissionFocus { partition, .. } => {
                Some(partition)
            }
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum TelemetrySemantics {
    Interval,
    Sample,
    /// Native events need a source position; polling samples cannot establish event completeness.
    Event,
    /// Running totals require reset/epoch evidence before calculating a delta.
    CumulativeCounter,
    Definition,
    Checkpoint,
    /// Collector control observation; no native database availability, execution or counter semantics.
    Control,
    /// Persisted interpretation of exact original inputs, separate from native events or samples.
    Derived,
}
impl TelemetryStream {
    pub fn semantics(self) -> TelemetrySemantics {
        match self {
            Self::QueryRuntime | Self::QueryWaits => TelemetrySemantics::Interval,
            Self::ResourceSamples => TelemetrySemantics::Sample,
            Self::QueryDefinitions | Self::PlanDefinitions | Self::ObjectDefinitions => TelemetrySemantics::Definition,
            Self::ActivityObservations => TelemetrySemantics::Sample,
            Self::DeadlockEvents => TelemetrySemantics::Event,
            Self::DiagnosticCheckpoints => TelemetrySemantics::Checkpoint,
            Self::OperationalSamples => TelemetrySemantics::Sample,
            Self::WaitCounterSamples => TelemetrySemantics::CumulativeCounter,
            Self::ReplicationSamples => TelemetrySemantics::Sample,
            Self::SettingObservations => TelemetrySemantics::Sample,
            Self::TuningObservations => TelemetrySemantics::Sample,
            Self::DerivedIncidents | Self::DerivedFindings | Self::DerivedChanges => TelemetrySemantics::Derived,
            Self::CollectorConnections => TelemetrySemantics::Control,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
pub enum TelemetryRange {
    NativeInterval {
        interval: TelemetryInterval,
    },
    /// Half-open bounds on native sample/event timestamps, not an invented native interval ID.
    TimeWindow {
        from: String,
        until: String,
    },
    /// Latest confirmed current observation. Capture revisions, not clocks, choose its head.
    Current,
    /// Exact controller/focus work identity. It does not imply a native time interval or source continuity.
    Focused {
        key: String,
    },
}
impl TelemetryRange {
    pub fn canonical(&self) -> Result<Self> {
        Ok(match self {
            Self::NativeInterval { interval } => Self::NativeInterval {
                interval: TelemetryInterval {
                    native_id: interval.native_id.clone(),
                    from: canonical_time(&interval.from)?,
                    until: canonical_time(&interval.until)?,
                },
            },
            Self::TimeWindow { from, until } => {
                Self::TimeWindow { from: canonical_time(from)?, until: canonical_time(until)? }
            }
            Self::Current => Self::Current,
            Self::Focused { key } => {
                if !valid_digest(key) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Self::Focused { key: key.clone() }
            }
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct QueryHistoryDescription {
    pub interval: TelemetryInterval,
    /// Actual native acquisition owner, independent of the data namespace and historical execution populations.
    /// None means the source did not acquire this capability; it never authorizes member-local work.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub acquisition_owner: Option<Box<NativeReadContext>>,
    /// Native execution groups available at capture time, independent of the connected physical compute member.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub population_catalog: Option<crate::NativeRuntimePopulationCatalog>,
    /// Explicit source-owned membership, independent of opaque native qualifier names and comparison cohorts.
    pub population_binding: QueryHistoryPopulationBinding,
    /// Source-owned native wait meaning frozen with this capture. None establishes neither a vocabulary nor zero waits.
    pub waits: Option<QueryWaitSemantics>,
    /// Dimensions required on every native measurement, with the admissible values observed by the source.
    pub dimensions: std::collections::BTreeMap<String, Vec<String>>,
    /// Audit facts interpreted by the native adapter, never by common collection or delivery policy.
    pub native_properties: std::collections::BTreeMap<String, String>,
}

pub const MAX_QUERY_HISTORY_DIMENSION_VALUES: usize = 100;

impl QueryHistoryDescription {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.interval.native_id)
            && self.acquisition_owner.as_ref().is_none_or(|owner| {
                owner.has_qualified_local_owner()
                    && owner.target.database().is_some()
                    && owner.database_writable.is_some()
            })
            && self.population_binding.is_valid(self.population_catalog.as_ref(), &self.dimensions)
            && self.population_catalog.as_ref().is_none_or(|catalog| {
                catalog.membership.matches_window(Some(&self.interval.from), Some(&self.interval.until))
            })
            && self.waits.as_ref().is_none_or(QueryWaitSemantics::is_valid)
            && self.dimensions.len() <= MAX_NATIVE_QUALIFIERS
            && super::native_identity::native_properties_valid(&self.native_properties)
            && self.dimensions.iter().all(|(name, values)| {
                let unique = values.iter().collect::<std::collections::BTreeSet<_>>();
                valid_key(name)
                    && !values.is_empty()
                    && values.len() <= MAX_QUERY_HISTORY_DIMENSION_VALUES
                    && unique.len() == values.len()
                    && values.iter().all(|value| valid_key(value))
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct SampleHistoryDescription {
    pub from: String,
    pub until: String,
    pub observed_at: String,
    /// Retained native timestamp bounds observed before paging. They do not prove continuity between samples.
    pub available_from: Option<String>,
    pub available_until: Option<String>,
    pub expected_samples: u32,
    /// None when the native source does not promise a sampling period.
    pub nominal_period_ms: Option<u32>,
}
impl SampleHistoryDescription {
    /// A delayed native head is recoverable; only a proven missing lower bound establishes retention loss.
    pub fn coverage_stop(&self) -> Option<CollectionStop> {
        if !self.is_valid() {
            return Some(CollectionStop::InvalidPage);
        }
        if self.covers_request() {
            return None;
        }
        let Ok(from) = DateTime::parse_from_rfc3339(&self.from) else {
            return Some(CollectionStop::InvalidPage);
        };
        if self
            .available_from
            .as_deref()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .is_some_and(|first| first > from)
        {
            Some(CollectionStop::RetentionGap)
        } else {
            Some(CollectionStop::SourceNotReady)
        }
    }
    pub fn covers_request(&self) -> bool {
        let parse = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        match (
            parse(&self.from),
            parse(&self.until),
            self.available_from.as_deref().and_then(parse),
            self.available_until.as_deref().and_then(parse),
        ) {
            (Some(from), Some(until), Some(first), Some(last)) => first <= from && from < until && until <= last,
            _ => false,
        }
    }
    pub(super) fn is_valid(&self) -> bool {
        let time = |value: &str| value.len() <= 64 && DateTime::parse_from_rfc3339(value).is_ok();
        time(&self.from)
            && time(&self.until)
            && time(&self.observed_at)
            && self.available_from.as_deref().is_none_or(time)
            && self.available_until.as_deref().is_none_or(time)
            && self.available_from.is_some() == self.available_until.is_some()
            && self.nominal_period_ms != Some(0)
            && DateTime::parse_from_rfc3339(&self.from).ok() < DateTime::parse_from_rfc3339(&self.until).ok()
            && DateTime::parse_from_rfc3339(&self.until).ok() <= DateTime::parse_from_rfc3339(&self.observed_at).ok()
            && match (&self.available_from, &self.available_until) {
                (Some(from), Some(until)) => {
                    DateTime::parse_from_rfc3339(from).ok() <= DateTime::parse_from_rfc3339(until).ok()
                        && DateTime::parse_from_rfc3339(until).ok()
                            <= DateTime::parse_from_rfc3339(&self.observed_at).ok()
                }
                _ => self.expected_samples == 0,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DiagnosticCaptureDescription {
    pub controller_version: u32,
    pub parent: DiagnosticCaptureRef,
    pub step_id: String,
    /// Analysis time on the collector; native observation clocks remain in referenced evidence.
    pub analyzed_at: String,
    pub records: u32,
    pub checkpoint_records: u32,
    /// Private recovery bindings for every native scope referenced by this update, including older epochs.
    /// Warehouse projections expose only these keys; exact native identities remain authenticated here.
    pub scope_bindings: std::collections::BTreeMap<String, DiagnosticScope>,
}
impl DiagnosticCaptureDescription {
    pub fn accepts_scope(&self, scope: &DiagnosticScope) -> bool {
        scope.key().is_ok_and(|key| self.scope_bindings.get(&key) == Some(scope))
    }
    pub fn is_valid(&self) -> bool {
        self.controller_version > 0
            && self.parent.is_valid()
            && valid_digest(&self.step_id)
            && canonical_time(&self.analyzed_at).is_ok()
            && self.records <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.checkpoint_records > 0
            && self.checkpoint_records <= MAX_DIAGNOSTIC_EPISODES as u32
            && self.scope_bindings.len() <= MAX_DIAGNOSTIC_EPISODES
            && self.scope_bindings.iter().all(|(key, scope)| scope.key().is_ok_and(|expected| &expected == key))
    }
    pub fn work_key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.parent, self.controller_version, &self.step_id))
            .map(|bytes| digest(&bytes))
            .map_err(|_| CollectionStop::InvalidPage.error())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SourceObservation {
    CollectorConnection(CollectorConnectionDescription),
    /// Provisional ordinary snapshot. This actual read owner supplies no global data incarnation.
    PagedSnapshotAcquisition {
        snapshot: PagedSnapshotDescription,
        execution: Box<NativeReadContext>,
        #[serde(deserialize_with = "super::settings::required_context")]
        settings_context: Option<NativeSettingsContext>,
    },
    /// Completed ordinary snapshot with its original read owner, independent of the data namespace.
    SnapshotAcquisition {
        snapshot: StateSnapshotDescription,
        execution: Box<NativeReadContext>,
        #[serde(deserialize_with = "super::settings::required_context")]
        settings_context: Option<NativeSettingsContext>,
    },
    /// Existing held local readers retain their actual native role; identity/bounds stay in the source/snapshot.
    LocalResource {
        snapshot: StateSnapshotDescription,
        database_writable: bool,
    },
    /// The dataset keeps its logical namespace. Execution is the original source-owned native read owner,
    /// separate from query/compile population identities and from the private incident retained in lineage.
    SourceRead {
        snapshot: StateSnapshotDescription,
        focus_key: String,
        execution: Box<NativeReadContext>,
    },
    PagedSourceRead {
        snapshot: PagedSnapshotDescription,
        focus_key: String,
        execution: Box<NativeReadContext>,
    },
    QueryHistory(QueryHistoryDescription),
    RetainedSamples(SampleHistoryDescription),
    RetainedEvents(EventHistoryDescription),
    Activity(ActivitySnapshotDescription),
    FocusedBlocking {
        snapshot: ActivitySnapshotDescription,
        result: Box<ActivityBlockingFocusResult>,
    },
    MetadataLockContext {
        snapshot: ActivitySnapshotDescription,
        focus_key: String,
        execution: Box<NativeReadContext>,
        result: Box<MetadataLockContextDescription>,
    },
    FocusedRequestMemory {
        snapshot: StateSnapshotDescription,
        result: Box<ActivityRequestMemoryFocusResult>,
    },
    MaintenanceProgress {
        snapshot: StateSnapshotDescription,
        result: Box<FocusedRequestResult>,
    },
    CurrentRequestWork {
        profile: CurrentRequestWorkProfile,
        snapshot: StateSnapshotDescription,
        result: Box<FocusedRequestResult>,
    },
    Diagnostics(DiagnosticCaptureDescription),
    DerivedDiagnosis(Box<DerivedDiagnosisDescription>),
    Snapshot(StateSnapshotDescription),
    PagedSnapshot(PagedSnapshotDescription),
    EngineSnapshot {
        snapshot: StateSnapshotDescription,
        scope: crate::facts::EngineFact,
    },
    EngineSamples(crate::facts::EngineFact),
}
/// Closed envelope classification of [`SourceObservation`] so generic envelope, count, and timestamp consumers
/// match the structural observation families once instead of duplicating per-engine snapshot arms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SourceObservationEnvelope<'a> {
    StateSnapshot(&'a StateSnapshotDescription),
    PagedSnapshot(&'a PagedSnapshotDescription),
    Activity(&'a ActivitySnapshotDescription),
    SampleHistory(&'a SampleHistoryDescription),
    ManagedInstanceResources(&'a MssqlManagedInstanceResourceHistory),
    EventHistory(&'a EventHistoryDescription),
    CollectorConnection(&'a CollectorConnectionDescription),
    DerivedDiagnosis(&'a DerivedDiagnosisDescription),
    Diagnostics(&'a DiagnosticCaptureDescription),
    QueryHistory(&'a QueryHistoryDescription),
}

impl SourceObservation {
    pub fn mssql_snapshot(snapshot: StateSnapshotDescription, scope: crate::facts::MssqlFact) -> Self {
        Self::EngineSnapshot { snapshot, scope: crate::facts::EngineFact::Mssql(scope) }
    }

    pub fn postgres_snapshot(snapshot: StateSnapshotDescription, scope: crate::facts::PostgresFact) -> Self {
        Self::EngineSnapshot { snapshot, scope: crate::facts::EngineFact::Postgres(scope) }
    }

    pub fn mysql_snapshot(snapshot: StateSnapshotDescription, scope: crate::facts::MysqlFact) -> Self {
        Self::EngineSnapshot { snapshot, scope: crate::facts::EngineFact::Mysql(scope) }
    }

    pub fn clickhouse_snapshot(snapshot: StateSnapshotDescription, scope: crate::facts::ClickhouseFact) -> Self {
        Self::EngineSnapshot { snapshot, scope: crate::facts::EngineFact::Clickhouse(scope) }
    }

    pub fn mssql_samples(scope: crate::facts::MssqlFact) -> Self {
        Self::EngineSamples(crate::facts::EngineFact::Mssql(scope))
    }

    pub fn envelope(&self) -> SourceObservationEnvelope<'_> {
        use crate::facts::{EngineFact, MssqlFact};
        match self {
            Self::Snapshot(snapshot)
            | Self::SnapshotAcquisition { snapshot, .. }
            | Self::LocalResource { snapshot, .. }
            | Self::SourceRead { snapshot, .. }
            | Self::FocusedRequestMemory { snapshot, .. }
            | Self::MaintenanceProgress { snapshot, .. }
            | Self::CurrentRequestWork { snapshot, .. }
            | Self::EngineSnapshot { snapshot, .. } => SourceObservationEnvelope::StateSnapshot(snapshot),
            Self::PagedSnapshot(snapshot)
            | Self::PagedSnapshotAcquisition { snapshot, .. }
            | Self::PagedSourceRead { snapshot, .. } => SourceObservationEnvelope::PagedSnapshot(snapshot),
            Self::Activity(snapshot)
            | Self::FocusedBlocking { snapshot, .. }
            | Self::MetadataLockContext { snapshot, .. } => SourceObservationEnvelope::Activity(snapshot),
            Self::RetainedSamples(history) => SourceObservationEnvelope::SampleHistory(history),
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => {
                    SourceObservationEnvelope::SampleHistory(&history.history)
                }
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => {
                    SourceObservationEnvelope::ManagedInstanceResources(history)
                }
                _ => unreachable!("invalid EngineSamples validated before envelope inspection"),
            },
            Self::RetainedEvents(history) => SourceObservationEnvelope::EventHistory(history),
            Self::CollectorConnection(description) => SourceObservationEnvelope::CollectorConnection(description),
            Self::DerivedDiagnosis(description) => SourceObservationEnvelope::DerivedDiagnosis(description),
            Self::Diagnostics(description) => SourceObservationEnvelope::Diagnostics(description),
            Self::QueryHistory(description) => SourceObservationEnvelope::QueryHistory(description),
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        use crate::facts::{EngineFact, MssqlFact};
        match self {
            Self::FocusedBlocking { result, .. } => Some(&result.focus),
            Self::MetadataLockContext { result, .. } => Some(&result.request.focus),
            Self::FocusedRequestMemory { result, .. } => Some(&result.focus),
            Self::MaintenanceProgress { result, .. } | Self::CurrentRequestWork { result, .. } => {
                result.focus.as_deref()
            }
            Self::EngineSnapshot { scope, .. } => match scope {
                EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result }) => Some(&result.focus.participant),
                EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. }) => Some(&focus.waiter.participant),
                EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, .. }) => Some(&focus.participant),
                EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result }) => Some(&result.focus),
                _ => None,
            },
            _ => None,
        }
    }
    pub fn diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        use crate::facts::{EngineFact, MssqlFact};
        match self {
            Self::FocusedBlocking { result, .. } => {
                Some(DiagnosticFocus::Blocking { focus: Box::new(result.focus.clone()) })
            }
            Self::CurrentRequestWork { result, .. } => result
                .focus
                .as_deref()
                .map(|focus| DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus.clone()) }),
            Self::FocusedRequestMemory { result, .. } => {
                Some(DiagnosticFocus::RequestMemory { focus: Box::new(result.focus.clone()) })
            }
            Self::EngineSnapshot { scope, .. } => match scope {
                EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result }) => {
                    Some(DiagnosticFocus::CompilationAdmission { focus: Box::new(result.focus.clone()) })
                }
                EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result }) => Some(result.focus.clone().into()),
                EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. }) => {
                    Some(DiagnosticFocus::PageWaitWriters { focus: focus.clone() })
                }
                EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, .. }) => {
                    Some(DiagnosticFocus::PageTaskHolders { focus: focus.clone() })
                }
                _ => None,
            },
            _ => None,
        }
    }
    pub fn collection(&self) -> TelemetryCollection {
        use crate::facts::{ClickhouseFact, EngineFact, MssqlFact, MysqlFact, PostgresFact};
        match self {
            Self::QueryHistory(_) => TelemetryCollection::QueryHistory,
            Self::RetainedSamples(_) | Self::EngineSamples(_) => TelemetryCollection::ResourceHistory,
            Self::RetainedEvents(_) => TelemetryCollection::DeadlockHistory,
            Self::Activity(_) | Self::FocusedBlocking { .. } | Self::MetadataLockContext { .. } => {
                TelemetryCollection::Activity
            }
            Self::EngineSnapshot { snapshot, scope } => match scope {
                EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { .. }) => {
                    TelemetryCollection::Snapshot(SnapshotDataset::Operational)
                }
                EngineFact::Mssql(mssql) => match mssql {
                    MssqlFact::CacheEntryMemoryScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::CacheEntryMemory)
                    }
                    MssqlFact::BackupHistoryScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::BackupHistory)
                    }
                    MssqlFact::SuspectPagesScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::SuspectPages),
                    MssqlFact::TableMemoryScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::TableMemory),
                    MssqlFact::MssqlPoolCurrentScope { .. } => TelemetryCollection::Snapshot(snapshot.dataset),
                    MssqlFact::MssqlPoolSettingsScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::Settings)
                    }
                    MssqlFact::MssqlReplicationScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::Replication)
                    }
                    MssqlFact::ColumnstoreRowgroupsScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::ColumnstoreRowgroups)
                    }
                    MssqlFact::FullTextPopulationsScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::FullTextPopulations)
                    }
                    MssqlFact::MssqlAgentJobsScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
                    MssqlFact::DatabasePerformanceCountersScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::DatabasePerformanceCounters)
                    }
                    MssqlFact::PageWaitTargetsScope { .. } | MssqlFact::FocusedPageWaitScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::PageWaitTargets)
                    }
                    MssqlFact::PageWaitWritersScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::PageWaitWriters)
                    }
                    MssqlFact::PageTaskHoldersScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::PageTaskHolders)
                    }
                    MssqlFact::FocusedCompilationAdmissionScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::CompilerAdmission)
                    }
                    _ => TelemetryCollection::Snapshot(snapshot.dataset),
                },
                EngineFact::Postgres(PostgresFact::TimescaleJobsScope { .. }) => {
                    TelemetryCollection::Snapshot(SnapshotDataset::Jobs)
                }
                EngineFact::Mysql(mysql) => match mysql {
                    MysqlFact::MysqlEventsScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
                    MysqlFact::GroupReplicationScope { .. } => {
                        TelemetryCollection::Snapshot(SnapshotDataset::GroupReplication)
                    }
                    MysqlFact::GaleraScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Galera),
                    _ => TelemetryCollection::Snapshot(snapshot.dataset),
                },
                _ => TelemetryCollection::Snapshot(snapshot.dataset),
            },
            Self::FocusedRequestMemory { .. } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestMemory),
            Self::MaintenanceProgress { .. } => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
            Self::CurrentRequestWork { .. } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
            Self::Diagnostics(_) => TelemetryCollection::Diagnostics,
            Self::DerivedDiagnosis(_) => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection(_) => TelemetryCollection::CollectorConnections,
            Self::Snapshot(snapshot)
            | Self::SnapshotAcquisition { snapshot, .. }
            | Self::LocalResource { snapshot, .. }
            | Self::SourceRead { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
            Self::PagedSnapshot(snapshot)
            | Self::PagedSnapshotAcquisition { snapshot, .. }
            | Self::PagedSourceRead { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }
    /// The same retained-window semantics serve ordinary and explicitly scoped readable-member histories.
    pub fn sample_history(&self) -> Option<&SampleHistoryDescription> {
        match self {
            Self::RetainedSamples(history) => Some(history),
            Self::EngineSamples(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlReadableResources(
                history,
            ))) => Some(&history.history),
            _ => None,
        }
    }
    pub fn range(&self) -> Result<TelemetryRange> {
        use crate::facts::{ClickhouseFact, EngineFact, MssqlFact};
        Ok(match self {
            Self::SourceRead { focus_key, .. }
            | Self::PagedSourceRead { focus_key, .. }
            | Self::MetadataLockContext { focus_key, .. } => TelemetryRange::Focused { key: focus_key.clone() },
            Self::QueryHistory(history) => TelemetryRange::NativeInterval { interval: history.interval.clone() },
            Self::RetainedSamples(history) => {
                TelemetryRange::TimeWindow { from: history.from.clone(), until: history.until.clone() }
            }
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => TelemetryRange::TimeWindow {
                    from: history.history.from.clone(),
                    until: history.history.until.clone(),
                },
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => {
                    TelemetryRange::TimeWindow { from: history.from.clone(), until: history.until.clone() }
                }
                _ => return Err(CollectionStop::InvalidPage.error()),
            },
            Self::RetainedEvents(history) => {
                TelemetryRange::TimeWindow { from: history.from.clone(), until: history.until.clone() }
            }
            Self::Activity(_) => TelemetryRange::Current,
            Self::FocusedBlocking { result, .. } => TelemetryRange::Focused { key: result.focus.key()? },
            Self::FocusedRequestMemory { result, .. } => TelemetryRange::Focused { key: result.focus.key()? },
            Self::MaintenanceProgress { snapshot, result } | Self::CurrentRequestWork { snapshot, result, .. } => {
                match &result.focus {
                    Some(focus) => TelemetryRange::Focused { key: focus.key()? },
                    None => TelemetryRange::TimeWindow {
                        from: snapshot.observed_from.clone(),
                        until: snapshot.observed_until.clone(),
                    },
                }
            }
            Self::Diagnostics(description) => TelemetryRange::Focused { key: description.work_key()? },
            Self::DerivedDiagnosis(description) => TelemetryRange::Focused { key: description.analysis_id.clone() },
            Self::CollectorConnection(description) => {
                TelemetryRange::Focused { key: description.snapshot_sha256.clone() }
            }
            Self::EngineSnapshot { scope, .. } => match scope {
                EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus }) => {
                    TelemetryRange::Focused { key: focus.key()? }
                }
                EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { focus }) => {
                    TelemetryRange::Focused { key: focus.key()? }
                }
                EngineFact::Mssql(MssqlFact::TableMemoryScope { target, .. }) => {
                    TelemetryRange::Focused { key: target.key()? }
                }
                EngineFact::Mssql(MssqlFact::ColumnstoreRowgroupsScope { target, .. }) => {
                    TelemetryRange::Focused { key: target.key()? }
                }
                EngineFact::Mssql(MssqlFact::FullTextPopulationsScope { target, .. }) => {
                    TelemetryRange::Focused { key: target.key()? }
                }
                EngineFact::Mssql(MssqlFact::FocusedPageWaitScope { result }) => {
                    TelemetryRange::Focused { key: result.focus.key()? }
                }
                EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. }) => {
                    TelemetryRange::Focused { key: focus.key()? }
                }
                EngineFact::Mssql(MssqlFact::PageTaskHoldersScope { focus, .. }) => {
                    TelemetryRange::Focused { key: focus.key()? }
                }
                EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result }) => {
                    TelemetryRange::Focused { key: result.focus.key()? }
                }
                EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { original_activity: Some(activity), .. }) => {
                    TelemetryRange::Focused {
                        key: digest(
                            &serde_json::to_vec(&("page-wait-task-population-v1", activity))
                                .map_err(|_| CollectionStop::InvalidPage.error())?,
                        ),
                    }
                }
                _ => TelemetryRange::Current,
            },
            Self::LocalResource { .. }
            | Self::Snapshot(_)
            | Self::SnapshotAcquisition { .. }
            | Self::PagedSnapshotAcquisition { .. }
            | Self::PagedSnapshot(_) => TelemetryRange::Current,
        })
    }
    pub fn accepts_sample(&self, at: &str) -> bool {
        use crate::facts::{EngineFact, MssqlFact};
        let (from, until) = match self {
            Self::RetainedSamples(history) => (&history.from, &history.until),
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) if history.is_valid() => {
                    (&history.history.from, &history.history.until)
                }
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) if history.is_valid() => {
                    (&history.from, &history.until)
                }
                _ => return false,
            },
            _ => return false,
        };
        let parse = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        matches!((parse(from), parse(at), parse(until)), (Some(from),Some(at),Some(until)) if from <= at && at < until)
    }
    /// A valid original may contain only a bounded prefix. Retaining that original does not permit a
    /// history scheduler to skip the unread suffix. This says nothing about native publication freshness.
    pub fn can_advance_history_window(&self) -> bool {
        use crate::facts::{EngineFact, MssqlFact};
        match self {
            Self::RetainedSamples(history) => history.covers_request(),
            Self::RetainedEvents(_) => true,
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => {
                    history.is_valid() && history.history.covers_request()
                }
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => {
                    history.is_valid()
                        && history.coverage.state == crate::SourceState::Collected
                        && history.coverage.complete_scope
                        && history.coverage.stopped.is_none()
                }
                _ => false,
            },
            _ => false,
        }
    }

    pub fn native_coverage_state(&self) -> Result<Option<crate::SourceState>> {
        use crate::facts::{EngineFact, MssqlFact};
        match self {
            Self::RetainedEvents(history) if history.unavailable_error.is_some() => {
                Ok(Some(crate::SourceState::Unavailable))
            }
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => {
                    Ok(Some(history.coverage.state))
                }
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => {
                    if !history.is_valid() {
                        return Err(CollectionStop::InvalidPage.error());
                    }
                    // EOF and retained timestamp bounds do not supply historical member/role continuity.
                    Ok(Some(crate::SourceState::Partial))
                }
                _ => Err(CollectionStop::InvalidPage.error()),
            },
            _ => self.snapshot().map(StateSnapshotDescription::coverage_state).transpose(),
        }
    }

    pub fn covers_request(&self) -> bool {
        use crate::facts::{ClickhouseFact, EngineFact, MssqlFact, MysqlFact, PostgresFact};
        match self {
            Self::DerivedDiagnosis(description) => description.is_valid(),
            Self::CollectorConnection(description) => description.is_valid(),
            Self::LocalResource { snapshot, .. } => local_resource_header_is_valid(snapshot),
            Self::SnapshotAcquisition { snapshot, execution, settings_context } => {
                super::snapshot_acquisition::completed_header_is_valid(snapshot, execution, settings_context.as_ref())
            }
            Self::SourceRead { snapshot, focus_key, execution } => {
                snapshot.is_valid()
                    && SourceReadQuestion::for_dataset(snapshot.dataset).is_some()
                    && valid_digest(focus_key)
                    && SourceReadQuestion::for_dataset(snapshot.dataset)
                        .is_some_and(|question| SourceReadExecutionScope::from_context(question, execution).is_ok())
                    && same_time(&snapshot.observed_from, &execution.observed_from)
                    && same_time(&snapshot.observed_until, &execution.observed_until)
            }
            Self::QueryHistory(history) => history.is_valid(),
            Self::RetainedSamples(history) => history.covers_request(),
            // This proves a complete retained-source read; historical completeness is a separate explicit fact.
            Self::RetainedEvents(_) => true,
            Self::Activity(snapshot) => snapshot.is_valid(),
            Self::FocusedBlocking { snapshot, result } => result.is_valid_header(snapshot),
            Self::MetadataLockContext { snapshot, focus_key, execution, result } => {
                result.is_valid_header(snapshot)
                    && valid_digest(focus_key)
                    && SourceReadExecutionScope::from_context(SourceReadQuestion::MetadataLockContext, execution)
                        .is_ok()
                    && same_time(&snapshot.observed_from, &execution.observed_from)
                    && same_time(&snapshot.observed_until, &execution.observed_until)
            }
            Self::EngineSamples(scope) => match scope {
                EngineFact::Mssql(MssqlFact::MssqlReadableResources(history)) => {
                    history.is_valid() && history.history.covers_request()
                }
                EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(history)) => history.is_valid(),
                _ => false,
            },
            Self::EngineSnapshot { snapshot, scope } => match scope {
                EngineFact::Mssql(mssql) => match mssql {
                    MssqlFact::BackupHistoryScope { .. } => backup_history_header_is_valid(snapshot),
                    MssqlFact::SuspectPagesScope { native_database, .. } => {
                        suspect_pages_header_is_valid(snapshot)
                            && validate_database_performance_identity(native_database)
                    }
                    MssqlFact::MssqlAgentJobsScope { metadata } => metadata.matches_snapshot(snapshot),
                    MssqlFact::MssqlPoolCurrentScope { authority } => authority.matches_snapshot(snapshot),
                    MssqlFact::MssqlPoolSettingsScope { membership } => membership.matches_snapshot(snapshot),
                    MssqlFact::MssqlReplicationScope { scope, .. } => {
                        snapshot.is_valid()
                            && snapshot.dataset == SnapshotDataset::Replication
                            && scope.is_valid()
                            && snapshot.sources.iter().all(|source| {
                                !matches!(
                                    source.source.as_str(),
                                    MSSQL_HYPERSCALE_REPLICAS_SOURCE | MSSQL_AZURE_REPLICA_STATE_SOURCE
                                ) || !source.complete_scope
                            })
                    }
                    MssqlFact::TableMemoryScope { target, metadata, .. } => {
                        table_memory_header_is_valid(snapshot) && target.is_valid() && metadata.is_valid()
                    }
                    MssqlFact::ColumnstoreRowgroupsScope { target, index_type, .. } => {
                        columnstore_rowgroup_header_is_valid(snapshot)
                            && target.is_valid()
                            && matches!(*index_type, 5 | 6)
                    }
                    MssqlFact::FullTextPopulationsScope { target, metadata, .. } => {
                        full_text_population_header_is_valid(snapshot, metadata) && target.is_valid()
                    }
                    MssqlFact::CacheEntryMemoryScope { focus } => {
                        snapshot.is_valid() && focus.is_valid() && snapshot.dataset == SnapshotDataset::CacheEntryMemory
                    }
                    MssqlFact::DatabasePerformanceCountersScope { native_database, .. } => {
                        database_performance_header_is_valid(snapshot)
                            && validate_database_performance_identity(native_database)
                    }
                    MssqlFact::PageWaitTargetsScope { original_activity, .. } => {
                        original_activity.as_ref().is_none_or(DiagnosticCaptureRef::is_valid)
                            && snapshot.is_valid()
                            && snapshot.dataset == SnapshotDataset::PageWaitTargets
                            && snapshot.sources.iter().all(|source| !source.complete_scope)
                    }
                    MssqlFact::FocusedPageWaitScope { result } => snapshot.is_valid() && result.is_valid(),
                    MssqlFact::PageTaskHoldersScope { focus, database_writable } => {
                        snapshot.is_valid()
                            && snapshot.dataset == SnapshotDataset::PageTaskHolders
                            && snapshot.records == 1
                            && snapshot.sources.len() == 1
                            && !snapshot.sources[0].complete_scope
                            && focus.is_valid()
                            && database_writable.is_some()
                            && *database_writable == focus.participant.database_writable
                            && ObservationBounds::new(&focus.original_observed_until, &snapshot.observed_from).is_some()
                    }
                    MssqlFact::PageWaitWritersScope { focus, database_writable } => {
                        snapshot.is_valid()
                            && snapshot.dataset == SnapshotDataset::PageWaitWriters
                            && snapshot.records == 1
                            && focus.is_valid()
                            && database_writable.is_some()
                            && *database_writable == focus.waiter.participant.database_writable
                    }
                    MssqlFact::FocusedCompilationAdmissionScope { result } => {
                        snapshot.is_valid()
                            && result.is_valid()
                            && snapshot.dataset == SnapshotDataset::CompilerAdmission
                            && snapshot.records as usize
                                == result.gateways.len()
                                    + usize::from(result.membership == CompilationAdmissionMembership::Observed)
                            && snapshot.observed_from == result.observed_from
                            && snapshot.observed_until == result.observed_until
                    }
                    _ => false,
                },
                EngineFact::Postgres(PostgresFact::TimescaleJobsScope { metadata }) => {
                    metadata.matches_snapshot(snapshot)
                }
                EngineFact::Mysql(mysql) => match mysql {
                    MysqlFact::MysqlEventsScope { metadata } => metadata.matches_snapshot(snapshot),
                    MysqlFact::GroupReplicationScope { metadata } => {
                        group_replication_header_is_valid(snapshot) && metadata.is_valid()
                    }
                    MysqlFact::GaleraScope { metadata } => galera_header_is_valid(snapshot) && metadata.is_valid(),
                    _ => false,
                },
                EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { focus }) => {
                    snapshot.is_valid() && snapshot.dataset == SnapshotDataset::Operational && focus.is_valid()
                }
                _ => false,
            },
            Self::MaintenanceProgress { snapshot, result } => {
                snapshot.dataset == SnapshotDataset::MaintenanceProgress && result.is_valid_header(snapshot)
            }
            Self::CurrentRequestWork { profile, snapshot, result } => {
                snapshot.dataset == SnapshotDataset::CurrentRequestWork
                    && result.is_valid_header(snapshot)
                    && result.focus.as_deref().is_none_or(|focus| profile.accepts_focus(focus))
            }
            Self::FocusedRequestMemory { snapshot, result } => {
                snapshot.is_valid()
                    && result.is_valid()
                    && snapshot.dataset == SnapshotDataset::CurrentRequestMemory
                    && snapshot.records as usize
                        == result.peers.len() + usize::from(result.membership == RequestMemoryMembership::Observed)
                    && snapshot.observed_from == result.observed_from
                    && snapshot.observed_until == result.observed_until
            }
            Self::Diagnostics(description) => description.is_valid(),
            Self::Snapshot(snapshot) => {
                !matches!(
                    snapshot.dataset,
                    SnapshotDataset::Jobs
                        | SnapshotDataset::CacheEntryMemory
                        | SnapshotDataset::MaintenanceProgress
                        | SnapshotDataset::CurrentRequestWork
                        | SnapshotDataset::PageWaitTargets
                        | SnapshotDataset::PageWaitWriters
                        | SnapshotDataset::PageTaskHolders
                ) && snapshot.is_valid()
            }
            Self::PagedSnapshot(_) | Self::PagedSnapshotAcquisition { .. } | Self::PagedSourceRead { .. } => false,
        }
    }
    pub fn events(&self) -> Option<&EventHistoryDescription> {
        match self.envelope() {
            SourceObservationEnvelope::EventHistory(history) => Some(history),
            _ => None,
        }
    }
    pub fn activity(&self) -> Option<&ActivitySnapshotDescription> {
        match self.envelope() {
            SourceObservationEnvelope::Activity(snapshot) => Some(snapshot),
            _ => None,
        }
    }
    pub fn snapshot(&self) -> Option<&StateSnapshotDescription> {
        match self.envelope() {
            SourceObservationEnvelope::StateSnapshot(snapshot) => Some(snapshot),
            _ => None,
        }
    }
    pub fn accepts_snapshot_record(&self, stream: TelemetryStream, source: &str) -> bool {
        match self.envelope() {
            SourceObservationEnvelope::StateSnapshot(snapshot) => snapshot.accepts(stream, source),
            SourceObservationEnvelope::PagedSnapshot(snapshot) => snapshot.accepts(stream, source),
            SourceObservationEnvelope::Diagnostics(_) => {
                stream == TelemetryStream::OperationalSamples && source == DIAGNOSTICS_SOURCE
            }
            _ => false,
        }
    }
    pub fn matches_file_counts(&self, files: &[CollectedFile]) -> bool {
        let count =
            |stream| files.iter().filter(|file| file.stream == stream).map(|file| u64::from(file.rows)).sum::<u64>();
        match self.envelope() {
            SourceObservationEnvelope::CollectorConnection(_) => count(TelemetryStream::CollectorConnections) == 1,
            SourceObservationEnvelope::QueryHistory(_) => true,
            SourceObservationEnvelope::EventHistory(history) => {
                history.unavailable_error.is_none() || count(TelemetryStream::DeadlockEvents) == 0
            }
            SourceObservationEnvelope::SampleHistory(history) => {
                count(TelemetryStream::ResourceSamples) == u64::from(history.expected_samples)
            }
            SourceObservationEnvelope::ManagedInstanceResources(history) => {
                count(TelemetryStream::ResourceSamples) == u64::from(history.coverage.records)
            }
            SourceObservationEnvelope::Activity(snapshot) => {
                count(TelemetryStream::ActivityObservations) == u64::from(snapshot.observations)
            }
            SourceObservationEnvelope::DerivedDiagnosis(description) => {
                count(TelemetryStream::DerivedIncidents) == u64::from(description.counts.incidents)
                    && count(TelemetryStream::DerivedFindings) == u64::from(description.counts.findings)
                    && count(TelemetryStream::DerivedChanges) == u64::from(description.counts.changes)
            }
            SourceObservationEnvelope::Diagnostics(description) => {
                count(TelemetryStream::OperationalSamples) == u64::from(description.records)
                    && count(TelemetryStream::DiagnosticCheckpoints) == u64::from(description.checkpoint_records)
            }
            SourceObservationEnvelope::StateSnapshot(snapshot) => {
                count(snapshot.dataset.stream()) == u64::from(snapshot.records)
            }
            SourceObservationEnvelope::PagedSnapshot(_) => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct CollectionDescription {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: String,
    pub observation: SourceObservation,
    pub continuity: SourceContinuity,
}
impl CollectionDescription {
    /// Expected `TelemetryStream::ResourceSamples` row count for a completed resource-sample capture.
    pub fn resource_sample_records(&self) -> Option<u32> {
        match &self.observation {
            SourceObservation::EngineSamples(scope) => match scope {
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(
                    history,
                )) if history.matches_source(self) => Some(history.coverage.records),
                _ => None,
            },
            _ => None,
        }
    }
    /// Validate one row against an already qualified source description. Collection admission, manifest reopening
    /// and archived analysis validate the complete immutable metadata before iterating rows.
    pub fn accepts_measurement(&self, key: &NativeMeasurementKey) -> bool {
        self.is_partition_qualified()
            && self.query_history().is_some_and(|history| {
                history.population_binding.resolve(&key.native.qualifiers).is_ok()
                    && history.dimensions.iter().all(|(dimension, allowed)| {
                        key.native.qualifiers.get(dimension).is_some_and(|value| allowed.contains(value))
                    })
            })
    }

    pub fn completed(&self, completion: SourceCompletion) -> Result<Option<Self>> {
        if !self.partition_is_consistent() {
            return Err(CollectionStop::InvalidPage.error());
        }
        match completion {
            SourceCompletion::Changed => Ok(None),
            SourceCompletion::Verified
                if !matches!(
                    self.observation,
                    SourceObservation::PagedSnapshot(_)
                        | SourceObservation::PagedSnapshotAcquisition { .. }
                        | SourceObservation::PagedSourceRead { .. }
                ) && !matches!(&self.observation,SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some()) =>
            {
                Ok(Some(self.clone()))
            }
            SourceCompletion::QueryHistory(history) => {
                let SourceObservation::QueryHistory(initial) = &self.observation else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !initial.accepts_completion(&history) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::QueryHistory(*history);
                if !completed.partition_is_consistent() || !completed.observation.covers_request() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::SourceRead { snapshot, execution } => {
                let SourceObservation::PagedSourceRead { snapshot: declared, focus_key, execution: initial } =
                    &self.observation
                else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !declared.accepts_completion(&snapshot)
                    || !SourceReadExecutionScope::from_context(
                        SourceReadQuestion::for_dataset(snapshot.dataset)
                            .ok_or_else(|| CollectionStop::InvalidPage.error())?,
                        initial,
                    )?
                    .matches_context(&execution)
                    || !same_time(&initial.observed_from, &execution.observed_from)
                    || ObservationBounds::new(&initial.observed_until, &execution.observed_until).is_none()
                {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation =
                    SourceObservation::SourceRead { snapshot, focus_key: focus_key.clone(), execution };
                if !completed.partition_is_consistent() || !completed.observation.covers_request() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::SnapshotAcquisition { snapshot, execution, settings_context } => {
                super::snapshot_acquisition::complete(self, snapshot, execution, settings_context).map(Some)
            }
            SourceCompletion::LocalResource { snapshot, execution } => {
                let SourceObservation::PagedSnapshot(declared) = &self.observation else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                let Some(database_writable) = execution.database_writable else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !snapshot.dataset.is_mssql_database_catalog()
                    || self.target.engine() != crate::Engine::Mssql
                    || self.target.database().is_none()
                    || !declared.accepts_completion(&snapshot)
                    || !execution.has_qualified_local_owner()
                    || !matches!(&execution.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                        if member.kind == SharedResourceKind::Instance)
                    || self.target != execution.target
                    || self.partition != execution.partition
                    || !same_time(&snapshot.observed_from, &execution.observed_from)
                    || !same_time(&snapshot.observed_until, &execution.observed_until)
                {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::LocalResource { snapshot, database_writable };
                if !completed.partition_is_consistent() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::Snapshot(snapshot) => {
                let SourceObservation::PagedSnapshot(declared) = &self.observation else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !declared.accepts_completion(&snapshot) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::Snapshot(snapshot);
                if !completed.partition_is_consistent() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::Verified => Err(CollectionStop::InvalidPage.error()),
        }
    }
    pub fn query_history(&self) -> Option<&QueryHistoryDescription> {
        match &self.observation {
            SourceObservation::QueryHistory(history) => Some(history),
            _ => None,
        }
    }
    pub fn matches_request(&self, request: &CollectionRequest) -> bool {
        if request.validate().is_err()
            || self.source.is_empty()
            || !self.partition_is_consistent()
            || !request.subject.accepts(&self.target)
        {
            return false;
        }
        if let (
            SourceObservation::MetadataLockContext { snapshot, focus_key, execution: actual, result },
            CollectionSelection::SourceRead { focus, execution: expected },
        ) = (&self.observation, &request.selection)
        {
            return focus.question == SourceReadQuestion::MetadataLockContext
                && focus.metadata_lock_request() == Some(&result.request.focus)
                && focus.key().ok().as_ref() == Some(focus_key)
                && result.is_valid_source(self, snapshot)
                && self.observation.covers_request()
                && expected.accepts_question(focus.question)
                && expected.matches_context(actual)
                && expected.matches_target(&self.target)
                && expected.partition() == &self.partition
                && snapshot.coverage.source == self.source
                && snapshot.observations <= request.budget.max_snapshot_rows;
        }
        if let CollectionSelection::SourceRead { focus, execution: expected } = &request.selection {
            let Some(actual) = self.observation.execution_context() else {
                return false;
            };
            let (dataset, observed_rows, focus_key, valid) = match &self.observation {
                SourceObservation::SourceRead { snapshot, focus_key, .. } => {
                    (snapshot.dataset, snapshot.records, focus_key, self.observation.covers_request())
                }
                SourceObservation::PagedSourceRead { snapshot, focus_key, .. } => {
                    (snapshot.dataset, 0, focus_key, snapshot.is_valid())
                }
                _ => return false,
            };
            return valid
                && focus.question.accepts_dataset(dataset)
                && focus.key().ok().as_ref() == Some(focus_key)
                && expected.accepts_question(focus.question)
                && expected.matches_context(actual)
                && expected.matches_target(&self.target)
                && self.partition == SourcePartition::Target
                && observed_rows <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::FocusedBlocking { snapshot, result },
            CollectionSelection::FocusedBlocking { focus },
        ) = (&self.observation, &request.selection)
        {
            return result.is_valid_source(self, snapshot)
                && &result.focus == focus.as_ref()
                && request.subject == CollectionSubject::Database
                && snapshot.coverage.source == self.source
                && snapshot.observations <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::Activity(snapshot), CollectionSelection::Activity) =
            (&self.observation, &request.selection)
        {
            return snapshot.is_valid()
                && snapshot.coverage.source == self.source
                && snapshot.observations <= request.budget.max_snapshot_rows
                && (snapshot.native_rows <= request.budget.max_snapshot_rows
                    || snapshot.native_rows == request.budget.max_snapshot_rows.saturating_add(1)
                        && snapshot.coverage.state == crate::SourceState::Partial
                        && snapshot.coverage.stopped == Some(CollectionStop::RowLimit));
        }
        if let (
            SourceObservation::EngineSnapshot { snapshot, scope },
            CollectionSelection::FocusedPageWait { focus } | CollectionSelection::SharedPageWaitFocus { focus, .. },
        ) = (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result }) = scope
        {
            return snapshot.is_valid()
                && result.is_valid()
                && &result.focus == focus.as_ref()
                && focus.is_valid_for(&request.subject)
                && focus.matches_capture_scope(self)
                && request.selection.shared_partition().is_none_or(|partition| self.partition == *partition)
                && snapshot.dataset == SnapshotDataset::PageWaitTargets
                && snapshot.records <= request.budget.max_snapshot_rows
                && snapshot.observed_from == result.observed_from
                && snapshot.observed_until == result.observed_until;
        }
        if let (
            SourceObservation::EngineSnapshot { snapshot, scope },
            CollectionSelection::FocusedCompilationAdmission { focus }
            | CollectionSelection::SharedCompilationAdmissionFocus { focus, .. },
        ) = (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope { result }) =
                scope
        {
            return self.observation.covers_request()
                && &result.focus == focus.as_ref()
                && focus.matches_capture_scope(self)
                && request.selection.shared_partition().is_none_or(|partition| self.partition == *partition)
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::FocusedRequestMemory { snapshot, result },
            CollectionSelection::FocusedRequestMemory { focus },
        ) = (&self.observation, &request.selection)
        {
            return self.observation.covers_request()
                && &result.focus == focus.as_ref()
                && focus.matches_capture_scope(self)
                && request.subject == CollectionSubject::Database
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::PageTaskHolders { focus }) =
            (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope {
                focus: original,
                ..
            }) = scope
        {
            return self.observation.covers_request()
                && original == focus
                && request.subject == CollectionSubject::Database
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::PageWaitWriters { focus }) =
            (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope {
                focus: original,
                ..
            }) = scope
        {
            return self.observation.covers_request()
                && original == focus
                && request.subject == CollectionSubject::Database
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::MaintenanceProgress { snapshot, result },
            CollectionSelection::MaintenanceProgress { focus },
        )
        | (
            SourceObservation::CurrentRequestWork { snapshot, result, .. },
            CollectionSelection::CurrentRequestWork { focus },
        ) = (&self.observation, &request.selection)
        {
            return result.is_valid_source(self, snapshot)
                && result.focus.as_deref() == Some(focus.as_ref())
                && request.subject == CollectionSubject::Database
                && focus.target.telemetry_id().ok() == self.target.telemetry_id().ok()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::CollectorConnection(description),
            CollectionSelection::CollectorConnection { attempt },
        ) = (&self.observation, &request.selection)
        {
            return description.matches_source(self) && &description.attempt == attempt;
        }
        if let (
            SourceObservation::DerivedDiagnosis(description),
            CollectionSelection::DerivedDiagnosis { analysis_id },
        ) = (&self.observation, &request.selection)
        {
            return description.is_valid()
                && description.analysis_id == *analysis_id
                && description.counts.total().is_some_and(|rows| rows <= request.budget.max_snapshot_rows);
        }
        if let (
            SourceObservation::Diagnostics(description),
            CollectionSelection::Diagnostics { parent, controller_version, step_id },
        ) = (&self.observation, &request.selection)
        {
            return description.is_valid()
                && &description.parent == parent
                && description.controller_version == *controller_version
                && &description.step_id == step_id
                && description.records.saturating_add(description.checkpoint_records)
                    <= request.budget.max_snapshot_rows;
        }
        if matches!(request.selection, CollectionSelection::ClickHouseInvestigation { .. })
            || matches!(
                &self.observation,
                SourceObservation::EngineSnapshot {
                    scope: crate::facts::EngineFact::Clickhouse(
                        crate::facts::ClickhouseFact::ClickHouseInvestigationScope { .. }
                    ),
                    ..
                }
            )
        {
            return matches!(
                (&self.observation, &request.selection),
                (
                    SourceObservation::EngineSnapshot {
                        snapshot,
                        scope: crate::facts::EngineFact::Clickhouse(crate::facts::ClickhouseFact::ClickHouseInvestigationScope { focus }),
                    },
                    CollectionSelection::ClickHouseInvestigation { focus: requested }
                ) if focus == requested
                    && self.target == CollectionTarget::Database(requested.target.clone())
                    && snapshot.records <= request.budget.max_snapshot_rows
            );
        }
        if matches!(&request.selection, CollectionSelection::TableMemory { .. })
            || matches!(
                &self.observation,
                SourceObservation::EngineSnapshot { scope, .. }
                    if matches!(scope, crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { .. }))
            )
        {
            let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::TableMemory { target }) =
                (&self.observation, &request.selection)
            else {
                return false;
            };
            let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { target: original, .. }) =
                scope
            else {
                return false;
            };
            return original == target
                && table_memory_context(self).is_ok()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::EngineSnapshot { snapshot, scope },
            CollectionSelection::ColumnstoreRowgroups { target },
        ) = (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ColumnstoreRowgroupsScope {
                target: original,
                ..
            }) = scope
        {
            return original == target
                && columnstore_rowgroup_context(self).is_ok()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::EngineSnapshot { snapshot, scope },
            CollectionSelection::FullTextPopulations { target },
        ) = (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FullTextPopulationsScope {
                target: original,
                ..
            }) = scope
        {
            return original == target
                && full_text_population_context(self).is_ok()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::CacheEntryMemory { focus }) =
            (&self.observation, &request.selection)
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CacheEntryMemoryScope { focus: original }) =
                scope
        {
            return focus.is_valid()
                && original == focus
                && snapshot.is_valid()
                && snapshot.dataset == SnapshotDataset::CacheEntryMemory
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::EngineSnapshot { snapshot, scope },
            CollectionSelection::Snapshot { dataset: SnapshotDataset::Jobs },
        ) = (&self.observation, &request.selection)
        {
            return match scope {
                crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata }) => {
                    metadata.matches_source(self, snapshot) && snapshot.records <= request.budget.max_snapshot_rows
                }
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata }) => {
                    metadata.matches_source(self, snapshot) && snapshot.records <= request.budget.max_snapshot_rows
                }
                crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope { metadata }) => {
                    metadata.matches_source(self, snapshot) && snapshot.records <= request.budget.max_snapshot_rows
                }
                _ => false,
            };
        }
        if let SourceObservation::EngineSnapshot { snapshot, scope } = &self.observation
            && let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                original_activity,
                ..
            }) = scope
        {
            let associated = match &request.selection {
                CollectionSelection::PageWaitTasks { activity, original_context, .. } => {
                    request.subject == CollectionSubject::Database
                        && original_activity.as_ref() == Some(activity)
                        && NativeReadContext::from_snapshot(self)
                            .is_ok_and(|current| current.matches_earlier_scope(original_context))
                }
                CollectionSelection::Snapshot { dataset: SnapshotDataset::PageWaitTargets } => {
                    original_activity.is_none()
                }
                _ => false,
            };
            return associated
                && self.observation.covers_request()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::Snapshot(snapshot)
            | SourceObservation::SnapshotAcquisition { snapshot, .. }
            | SourceObservation::LocalResource { snapshot, .. },
            CollectionSelection::Snapshot { dataset },
        ) = (&self.observation, &request.selection)
        {
            return self.observation.covers_request()
                && snapshot.dataset == *dataset
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::Snapshot { dataset }) =
            (&self.observation, &request.selection)
            && matches!(
                scope,
                crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlPoolCurrentScope { .. }
                        | crate::facts::MssqlFact::BackupHistoryScope { .. }
                        | crate::facts::MssqlFact::MssqlReplicationScope { .. }
                        | crate::facts::MssqlFact::SuspectPagesScope { .. }
                        | crate::facts::MssqlFact::DatabasePerformanceCountersScope { .. }
                ) | crate::facts::EngineFact::Mysql(
                    crate::facts::MysqlFact::GroupReplicationScope { .. } | crate::facts::MysqlFact::GaleraScope { .. }
                )
            )
        {
            return self.observation.covers_request()
                && snapshot.dataset == *dataset
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (SourceObservation::EngineSnapshot { snapshot, scope }, CollectionSelection::ResourcePoolSettings) =
            (&self.observation, &request.selection)
            && matches!(scope, crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolSettingsScope { .. }))
        {
            return self.observation.covers_request() && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::PagedSnapshot(snapshot) | SourceObservation::PagedSnapshotAcquisition { snapshot, .. },
            CollectionSelection::Snapshot { dataset },
        ) = (&self.observation, &request.selection)
        {
            return snapshot.is_valid() && snapshot.dataset == *dataset;
        }
        let Ok((from, until)) = request.bounds() else {
            return false;
        };
        let expected = TelemetryRange::TimeWindow { from: from.to_rfc3339(), until: until.to_rfc3339() }.canonical();
        let (start, end, valid) = match (&self.observation, request.collection()) {
            (SourceObservation::QueryHistory(history), TelemetryCollection::QueryHistory) => {
                (&history.interval.from, &history.interval.until, history.is_valid())
            }
            (SourceObservation::RetainedSamples(history), TelemetryCollection::ResourceHistory) => {
                (&history.from, &history.until, history.is_valid())
            }
            (SourceObservation::EngineSamples(scope), TelemetryCollection::ResourceHistory) => match scope {
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlReadableResources(history)) => (
                    &history.history.from,
                    &history.history.until,
                    history.matches_source(self)
                        && history.history.expected_samples <= request.budget.max_snapshot_rows,
                ),
                crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(
                    history,
                )) => (
                    &history.from,
                    &history.until,
                    history.matches_source(self) && history.coverage.records <= request.budget.max_snapshot_rows,
                ),
                _ => return false,
            },
            (SourceObservation::RetainedEvents(history), TelemetryCollection::DeadlockHistory) => {
                (&history.from, &history.until, history.is_valid())
            }
            _ => return false,
        };
        valid
            && !self.source.is_empty()
            && self.target.is_valid()
            && TelemetryRange::TimeWindow { from: start.clone(), until: end.clone() }.canonical().ok() == expected.ok()
    }
}

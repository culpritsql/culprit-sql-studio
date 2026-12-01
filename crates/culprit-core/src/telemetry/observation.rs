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
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SnapshotSelectionFocus {
    Request(Box<ActivityRequestFocus>),
    Wait(Box<ActivityWaitFocus>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
pub enum CollectionSelection {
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
    Activity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        focus: Option<Box<ActivityRequestFocus>>,
    },
    Snapshot {
        dataset: SnapshotDataset,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        focus: Option<SnapshotSelectionFocus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        target: Option<Box<crate::facts::EngineFact>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        partition: Option<SourcePartition>,
    },
    SourceRead {
        focus: Box<SourceReadFocus>,
        execution: Box<SourceReadExecutionScope>,
    },
    CollectorConnection {
        attempt: CaptureIdentity,
    },
    Diagnostics {
        parent: DiagnosticCaptureRef,
        controller_version: u32,
        step_id: String,
    },
    DerivedDiagnosis {
        analysis_id: String,
    },
}

impl CollectionSelection {
    pub const fn plain_activity() -> Self {
        Self::Activity { focus: None }
    }

    pub fn focused_blocking(focus: impl Into<Box<ActivityRequestFocus>>) -> Self {
        Self::Activity { focus: Some(focus.into()) }
    }

    pub const fn plain_snapshot(dataset: SnapshotDataset) -> Self {
        Self::Snapshot { dataset, source: None, focus: None, target: None, partition: None }
    }

    pub fn source_snapshot(dataset: SnapshotDataset, source: impl Into<String>) -> Self {
        Self::Snapshot { dataset, source: Some(source.into()), focus: None, target: None, partition: None }
    }

    pub fn focused_request_snapshot(dataset: SnapshotDataset, focus: impl Into<Box<ActivityRequestFocus>>) -> Self {
        Self::Snapshot {
            dataset,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus.into())),
            target: None,
            partition: None,
        }
    }

    pub fn shared_request_snapshot(
        dataset: SnapshotDataset,
        focus: impl Into<Box<ActivityRequestFocus>>,
        partition: SourcePartition,
    ) -> Self {
        Self::Snapshot {
            dataset,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus.into())),
            target: None,
            partition: Some(partition),
        }
    }

    pub fn focused_wait_snapshot(dataset: SnapshotDataset, focus: impl Into<Box<ActivityWaitFocus>>) -> Self {
        Self::Snapshot {
            dataset,
            source: None,
            focus: Some(SnapshotSelectionFocus::Wait(focus.into())),
            target: None,
            partition: None,
        }
    }

    pub fn shared_wait_snapshot(
        dataset: SnapshotDataset,
        focus: impl Into<Box<ActivityWaitFocus>>,
        partition: SourcePartition,
    ) -> Self {
        Self::Snapshot {
            dataset,
            source: None,
            focus: Some(SnapshotSelectionFocus::Wait(focus.into())),
            target: None,
            partition: Some(partition),
        }
    }

    pub fn target_snapshot(dataset: SnapshotDataset, target: impl Into<crate::facts::EngineFact>) -> Self {
        Self::Snapshot { dataset, source: None, focus: None, target: Some(Box::new(target.into())), partition: None }
    }

    pub fn collection(&self) -> TelemetryCollection {
        match self {
            Self::SourceRead { focus, .. } => focus.question.collection(),
            Self::QueryHistory { .. } => TelemetryCollection::QueryHistory,
            Self::ResourceHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::DeadlockHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity { .. } => TelemetryCollection::Activity,
            Self::DerivedDiagnosis { .. } => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection { .. } => TelemetryCollection::CollectorConnections,
            Self::Diagnostics { .. } => TelemetryCollection::Diagnostics,
            Self::Snapshot { dataset, .. } => TelemetryCollection::Snapshot(*dataset),
        }
    }

    pub fn recipe_selector(&self) -> Option<RecipeSelector> {
        match self {
            Self::QueryHistory { .. } => Some(RecipeSelector::Collection(TelemetryCollection::QueryHistory)),
            Self::ResourceHistory { .. } => Some(RecipeSelector::Collection(TelemetryCollection::ResourceHistory)),
            Self::DeadlockHistory { .. } => Some(RecipeSelector::Collection(TelemetryCollection::DeadlockHistory)),
            Self::Activity { focus: None } => Some(RecipeSelector::Collection(TelemetryCollection::Activity)),
            Self::Activity { focus: Some(_) } => Some(RecipeSelector::Focused(FocusedRecipeKind::Blocking)),
            Self::SourceRead { focus, .. } => Some(focus.question.selector()),
            Self::CollectorConnection { .. } => {
                Some(RecipeSelector::Collection(TelemetryCollection::CollectorConnections))
            }
            Self::Diagnostics { .. } => Some(RecipeSelector::Collection(TelemetryCollection::Diagnostics)),
            Self::DerivedDiagnosis { .. } => Some(RecipeSelector::Collection(TelemetryCollection::DerivedDiagnosis)),
            Self::Snapshot { dataset, source, focus, target, partition } => {
                match (dataset, source, focus, target, partition) {
                    (dataset, None, None, None, None) => {
                        Some(RecipeSelector::Collection(TelemetryCollection::Snapshot(*dataset)))
                    }
                    (dataset, Some(source), None, None, None) => Some(RecipeSelector::Source {
                        collection: TelemetryCollection::Snapshot(*dataset),
                        source: std::borrow::Cow::Owned(source.clone()),
                    }),
                    (
                        SnapshotDataset::CurrentRequestMemory,
                        None,
                        Some(SnapshotSelectionFocus::Request(_)),
                        None,
                        None,
                    ) => Some(RecipeSelector::Focused(FocusedRecipeKind::RequestMemory)),
                    (
                        SnapshotDataset::MaintenanceProgress,
                        None,
                        Some(SnapshotSelectionFocus::Request(_)),
                        None,
                        None,
                    ) => Some(RecipeSelector::Focused(FocusedRecipeKind::MaintenanceProgress)),
                    (
                        SnapshotDataset::CurrentRequestWork,
                        None,
                        Some(SnapshotSelectionFocus::Request(_)),
                        None,
                        None,
                    ) => Some(RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork)),
                    (SnapshotDataset::CompilerAdmission, None, Some(SnapshotSelectionFocus::Request(_)), None, _) => {
                        Some(RecipeSelector::Focused(FocusedRecipeKind::CompilationAdmission))
                    }
                    (SnapshotDataset::PageWaitTargets, None, Some(SnapshotSelectionFocus::Wait(_)), None, _) => {
                        Some(RecipeSelector::Focused(FocusedRecipeKind::PageWait))
                    }
                    (dataset, None, None, Some(target), None) => {
                        target.selection_recipe_kind(*dataset).map(RecipeSelector::Focused)
                    }
                    _ => None,
                }
            }
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::Activity { focus } => focus.as_deref(),
            Self::Snapshot { focus: Some(SnapshotSelectionFocus::Wait(focus)), .. } => Some(&focus.participant),
            Self::Snapshot { focus: Some(SnapshotSelectionFocus::Request(focus)), .. } => Some(focus),
            Self::Snapshot { target: Some(target), .. } => target.selection_activity_focus(),
            _ => None,
        }
    }

    /// The outbox/recovery owner must authenticate retained capture receipts before this work can begin.
    pub fn requires_authenticated_parent(&self) -> bool {
        self.focus().is_some()
            || matches!(self, Self::SourceRead { .. } | Self::Diagnostics { .. })
            || matches!(self, Self::Snapshot { target: Some(target), .. } if target.selection_requires_authenticated_parent())
    }

    pub fn shared_partition(&self) -> Option<&SourcePartition> {
        match self {
            Self::Snapshot { partition: Some(partition), .. } => Some(partition),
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
    pub(crate) fn is_valid(&self) -> bool {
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

/// The dataset keeps its logical namespace. Execution is the original source-owned native read owner,
/// separate from query/compile population identities and from the private incident retained in lineage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct SourceReadHeader {
    pub question: SourceReadQuestion,
    pub focus_key: String,
    pub execution: Box<NativeReadContext>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum FocusedSnapshotHeader {
    RequestWork {
        #[serde(deserialize_with = "Option::deserialize")]
        profile: Option<CurrentRequestWorkProfile>,
        result: Box<FocusedRequestResult>,
    },
    RequestMemory {
        result: Box<ActivityRequestMemoryFocusResult>,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SnapshotCaptureHeader {
    /// Completed ordinary snapshot with its original read owner, independent of the data namespace.
    Acquisition {
        execution: Box<NativeReadContext>,
        #[serde(deserialize_with = "super::settings::required_context")]
        settings_context: Option<NativeSettingsContext>,
    },
    /// Existing held local readers retain their actual native role; identity/bounds stay in the source/snapshot.
    LocalResource {
        database_writable: bool,
    },
    SourceRead(SourceReadHeader),
    FocusedRequest(FocusedSnapshotHeader),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum PagedCaptureHeader {
    /// Provisional ordinary snapshot. This actual read owner supplies no global data incarnation.
    Acquisition {
        execution: Box<NativeReadContext>,
        #[serde(deserialize_with = "super::settings::required_context")]
        settings_context: Option<NativeSettingsContext>,
    },
    SourceRead(SourceReadHeader),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ActivityCaptureHeader {
    FocusedBlocking { result: Box<ActivityBlockingFocusResult> },
    SourceRead(SourceReadHeader),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SampleHistoryHeader {
    Retained(SampleHistoryDescription),
    BoundedSource { from: String, until: String, observed_at: String, coverage: StateSourceCoverage },
}

impl SampleHistoryHeader {
    pub fn from(&self) -> &str {
        match self {
            Self::Retained(history) => &history.from,
            Self::BoundedSource { from, .. } => from,
        }
    }

    pub fn until(&self) -> &str {
        match self {
            Self::Retained(history) => &history.until,
            Self::BoundedSource { until, .. } => until,
        }
    }

    pub fn observed_at(&self) -> &str {
        match self {
            Self::Retained(history) => &history.observed_at,
            Self::BoundedSource { observed_at, .. } => observed_at,
        }
    }

    pub fn retained(&self) -> Option<&SampleHistoryDescription> {
        match self {
            Self::Retained(history) => Some(history),
            Self::BoundedSource { .. } => None,
        }
    }

    pub fn expected_records(&self) -> u32 {
        match self {
            Self::Retained(history) => history.expected_samples,
            Self::BoundedSource { coverage, .. } => coverage.records,
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Retained(history) => history.is_valid(),
            Self::BoundedSource { from, until, observed_at, coverage } => {
                let time = |value: &str| value.len() <= 64 && DateTime::parse_from_rfc3339(value).is_ok();
                time(from)
                    && time(until)
                    && time(observed_at)
                    && DateTime::parse_from_rfc3339(from).ok() < DateTime::parse_from_rfc3339(until).ok()
                    && (same_time(until, observed_at)
                        || DateTime::parse_from_rfc3339(until).ok() < DateTime::parse_from_rfc3339(observed_at).ok())
                    && coverage.is_valid()
            }
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum SourceObservation {
    Snapshot {
        snapshot: StateSnapshotDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<SnapshotCaptureHeader>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<crate::facts::EngineFact>,
    },
    PagedSnapshot {
        snapshot: PagedSnapshotDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<PagedCaptureHeader>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<crate::facts::EngineFact>,
    },
    Activity {
        snapshot: ActivitySnapshotDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        header: Option<ActivityCaptureHeader>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<crate::facts::EngineFact>,
    },
    SampleHistory {
        header: SampleHistoryHeader,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<crate::facts::EngineFact>,
    },
    EventHistory {
        history: EventHistoryDescription,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        scope: Option<crate::facts::EngineFact>,
    },
    QueryHistory(QueryHistoryDescription),
    Diagnostics(DiagnosticCaptureDescription),
    DerivedDiagnosis(Box<DerivedDiagnosisDescription>),
    CollectorConnection(CollectorConnectionDescription),
}

impl From<StateSnapshotDescription> for SourceObservation {
    fn from(snapshot: StateSnapshotDescription) -> Self {
        Self::plain_snapshot(snapshot)
    }
}

impl From<PagedSnapshotDescription> for SourceObservation {
    fn from(snapshot: PagedSnapshotDescription) -> Self {
        Self::paged(snapshot)
    }
}

impl From<ActivitySnapshotDescription> for SourceObservation {
    fn from(snapshot: ActivitySnapshotDescription) -> Self {
        Self::plain_activity(snapshot)
    }
}

impl From<SampleHistoryDescription> for SourceObservation {
    fn from(history: SampleHistoryDescription) -> Self {
        Self::retained_samples(history)
    }
}

impl From<EventHistoryDescription> for SourceObservation {
    fn from(history: EventHistoryDescription) -> Self {
        Self::event_history(history)
    }
}

/// Closed envelope classification of [`SourceObservation`] so generic envelope, count, and timestamp consumers
/// match the structural observation families once instead of duplicating per-engine snapshot arms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SourceObservationEnvelope<'a> {
    StateSnapshot(&'a StateSnapshotDescription),
    PagedSnapshot(&'a PagedSnapshotDescription),
    Activity(&'a ActivitySnapshotDescription),
    SampleHistory(&'a SampleHistoryHeader),
    EventHistory(&'a EventHistoryDescription),
    CollectorConnection(&'a CollectorConnectionDescription),
    DerivedDiagnosis(&'a DerivedDiagnosisDescription),
    Diagnostics(&'a DiagnosticCaptureDescription),
    QueryHistory(&'a QueryHistoryDescription),
}

impl SourceObservation {
    pub fn plain_snapshot(snapshot: StateSnapshotDescription) -> Self {
        Self::Snapshot { snapshot, header: None, scope: None }
    }

    pub fn engine_snapshot(snapshot: StateSnapshotDescription, scope: impl Into<crate::facts::EngineFact>) -> Self {
        Self::Snapshot { snapshot, header: None, scope: Some(scope.into()) }
    }

    pub fn snapshot_acquisition(
        snapshot: StateSnapshotDescription,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<NativeSettingsContext>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::Acquisition { execution: execution.into(), settings_context }),
            scope: None,
        }
    }

    pub fn local_resource(snapshot: StateSnapshotDescription, database_writable: bool) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
            scope: None,
        }
    }

    pub fn source_read(
        snapshot: StateSnapshotDescription,
        question: SourceReadQuestion,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader {
                question,
                focus_key,
                execution: execution.into(),
            })),
            scope: None,
        }
    }

    pub fn focused_request_memory(
        snapshot: StateSnapshotDescription,
        result: impl Into<Box<ActivityRequestMemoryFocusResult>>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory {
                result: result.into(),
            })),
            scope: None,
        }
    }

    pub fn maintenance_progress(
        snapshot: StateSnapshotDescription,
        result: impl Into<Box<FocusedRequestResult>>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                profile: None,
                result: result.into(),
            })),
            scope: None,
        }
    }

    pub fn current_request_work(
        profile: CurrentRequestWorkProfile,
        snapshot: StateSnapshotDescription,
        result: impl Into<Box<FocusedRequestResult>>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                profile: Some(profile),
                result: result.into(),
            })),
            scope: None,
        }
    }

    pub fn paged(snapshot: PagedSnapshotDescription) -> Self {
        Self::PagedSnapshot { snapshot, header: None, scope: None }
    }

    pub fn paged_acquisition(
        snapshot: PagedSnapshotDescription,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<NativeSettingsContext>,
    ) -> Self {
        Self::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::Acquisition { execution: execution.into(), settings_context }),
            scope: None,
        }
    }

    pub fn paged_source_read(
        snapshot: PagedSnapshotDescription,
        question: SourceReadQuestion,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
    ) -> Self {
        Self::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::SourceRead(SourceReadHeader {
                question,
                focus_key,
                execution: execution.into(),
            })),
            scope: None,
        }
    }

    pub fn plain_activity(snapshot: ActivitySnapshotDescription) -> Self {
        Self::Activity { snapshot, header: None, scope: None }
    }

    pub fn focused_blocking(
        snapshot: ActivitySnapshotDescription,
        result: impl Into<Box<ActivityBlockingFocusResult>>,
        scope: Option<crate::facts::EngineFact>,
    ) -> Self {
        Self::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::FocusedBlocking { result: result.into() }),
            scope,
        }
    }

    pub fn activity_source_read(
        snapshot: ActivitySnapshotDescription,
        question: SourceReadQuestion,
        focus_key: String,
        execution: impl Into<Box<NativeReadContext>>,
        scope: impl Into<crate::facts::EngineFact>,
    ) -> Self {
        Self::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::SourceRead(SourceReadHeader {
                question,
                focus_key,
                execution: execution.into(),
            })),
            scope: Some(scope.into()),
        }
    }

    pub fn retained_samples(history: SampleHistoryDescription) -> Self {
        Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None }
    }

    pub fn engine_retained_samples(
        history: SampleHistoryDescription,
        scope: impl Into<crate::facts::EngineFact>,
    ) -> Self {
        Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: Some(scope.into()) }
    }

    pub fn bounded_samples(
        from: String,
        until: String,
        observed_at: String,
        coverage: StateSourceCoverage,
        scope: impl Into<crate::facts::EngineFact>,
    ) -> Self {
        Self::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage },
            scope: Some(scope.into()),
        }
    }

    pub fn event_history(history: EventHistoryDescription) -> Self {
        Self::EventHistory { history, scope: None }
    }

    pub fn envelope(&self) -> SourceObservationEnvelope<'_> {
        match self {
            Self::Snapshot { snapshot, .. } => SourceObservationEnvelope::StateSnapshot(snapshot),
            Self::PagedSnapshot { snapshot, .. } => SourceObservationEnvelope::PagedSnapshot(snapshot),
            Self::Activity { snapshot, .. } => SourceObservationEnvelope::Activity(snapshot),
            Self::SampleHistory { header, .. } => SourceObservationEnvelope::SampleHistory(header),
            Self::EventHistory { history, .. } => SourceObservationEnvelope::EventHistory(history),
            Self::CollectorConnection(description) => SourceObservationEnvelope::CollectorConnection(description),
            Self::DerivedDiagnosis(description) => SourceObservationEnvelope::DerivedDiagnosis(description),
            Self::Diagnostics(description) => SourceObservationEnvelope::Diagnostics(description),
            Self::QueryHistory(description) => SourceObservationEnvelope::QueryHistory(description),
        }
    }

    pub fn engine_scope(&self) -> Option<&crate::facts::EngineFact> {
        match self {
            Self::Snapshot { scope, .. }
            | Self::PagedSnapshot { scope, .. }
            | Self::Activity { scope, .. }
            | Self::SampleHistory { scope, .. }
            | Self::EventHistory { scope, .. } => scope.as_ref(),
            _ => None,
        }
    }

    pub fn engine_scope_mut(&mut self) -> Option<&mut crate::facts::EngineFact> {
        match self {
            Self::Snapshot { scope, .. }
            | Self::PagedSnapshot { scope, .. }
            | Self::Activity { scope, .. }
            | Self::SampleHistory { scope, .. }
            | Self::EventHistory { scope, .. } => scope.as_mut(),
            _ => None,
        }
    }

    pub fn snapshot_header(&self) -> Option<&SnapshotCaptureHeader> {
        match self {
            Self::Snapshot { header, .. } => header.as_ref(),
            _ => None,
        }
    }

    pub fn activity_header(&self) -> Option<&ActivityCaptureHeader> {
        match self {
            Self::Activity { header, .. } => header.as_ref(),
            _ => None,
        }
    }

    pub fn source_read_header(&self) -> Option<&SourceReadHeader> {
        match self {
            Self::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), scope: None, .. }
            | Self::PagedSnapshot { header: Some(PagedCaptureHeader::SourceRead(header)), scope: None, .. }
            | Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } => Some(header),
            _ => None,
        }
    }

    pub fn focused_blocking_result(&self) -> Option<(&ActivitySnapshotDescription, &ActivityBlockingFocusResult)> {
        match self {
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some((snapshot, result))
            }
            _ => None,
        }
    }

    pub fn activity_blocking_result(&self) -> Option<&ActivityBlockingFocusResult> {
        match self {
            Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => Some(result),
            Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(_)), scope: Some(scope), .. } => {
                scope.metadata_lock_context().map(|ctx| &ctx.request)
            }
            _ => None,
        }
    }

    pub fn metadata_lock_context(
        &self,
    ) -> Option<(&ActivitySnapshotDescription, &SourceReadHeader, &MetadataLockContextDescription)> {
        match self {
            Self::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(header)),
                scope: Some(scope),
            } => scope.metadata_lock_context().map(|ctx| (snapshot, header, ctx)),
            _ => None,
        }
    }

    pub fn focused_request_memory_result(
        &self,
    ) -> Option<(&StateSnapshotDescription, &ActivityRequestMemoryFocusResult)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    pub fn maintenance_progress_result(&self) -> Option<(&StateSnapshotDescription, &FocusedRequestResult)> {
        match self {
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: None,
                        result,
                    })),
                scope: None,
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    pub fn current_request_work_result(
        &self,
    ) -> Option<(CurrentRequestWorkProfile, &StateSnapshotDescription, &FocusedRequestResult)> {
        match self {
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: Some(profile),
                        result,
                    })),
                scope: None,
            } => Some((*profile, snapshot, result)),
            _ => None,
        }
    }

    pub fn local_resource_writable(&self) -> Option<(&StateSnapshotDescription, bool)> {
        match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::LocalResource { database_writable }),
                scope: None,
            } => Some((snapshot, *database_writable)),
            _ => None,
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(&result.focus)
            }
            Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(_)), scope: Some(scope), .. } => {
                scope.scope_activity_focus()
            }
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
                ..
            } => Some(&result.focus),
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork { result, .. })),
                scope: None,
                ..
            } => result.focus.as_deref(),
            Self::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_activity_focus(),
            _ => None,
        }
    }

    pub fn diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        match self {
            Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(DiagnosticFocus::Blocking { focus: Box::new(result.focus.clone()) })
            }
            Self::Snapshot {
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: Some(_),
                        result,
                    })),
                scope: None,
                ..
            } => result
                .focus
                .as_deref()
                .map(|focus| DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus.clone()) }),
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
                ..
            } => Some(DiagnosticFocus::RequestMemory { focus: Box::new(result.focus.clone()) }),
            Self::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_diagnostic_focus(),
            _ => None,
        }
    }

    pub fn collection(&self) -> TelemetryCollection {
        match self {
            Self::QueryHistory(_) => TelemetryCollection::QueryHistory,
            Self::SampleHistory { .. } => TelemetryCollection::ResourceHistory,
            Self::EventHistory { .. } => TelemetryCollection::DeadlockHistory,
            Self::Activity { .. } => TelemetryCollection::Activity,
            Self::Snapshot { snapshot, header: None, scope: Some(scope) } => scope.snapshot_collection(snapshot),
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { .. })),
                ..
            } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestMemory),
            Self::Snapshot {
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: None, ..
                    })),
                ..
            } => TelemetryCollection::Snapshot(SnapshotDataset::MaintenanceProgress),
            Self::Snapshot {
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: Some(_), ..
                    })),
                ..
            } => TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestWork),
            Self::Diagnostics(_) => TelemetryCollection::Diagnostics,
            Self::DerivedDiagnosis(_) => TelemetryCollection::DerivedDiagnosis,
            Self::CollectorConnection(_) => TelemetryCollection::CollectorConnections,
            Self::Snapshot { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
            Self::PagedSnapshot { snapshot, .. } => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    /// The same retained-window semantics serve ordinary and explicitly scoped readable-member histories.
    pub fn sample_history(&self) -> Option<&SampleHistoryDescription> {
        match self {
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), .. } => Some(history),
            _ => None,
        }
    }

    pub fn sample_header(&self) -> Option<&SampleHistoryHeader> {
        match self {
            Self::SampleHistory { header, .. } => Some(header),
            _ => None,
        }
    }

    pub fn range(&self) -> Result<TelemetryRange> {
        if let Some(header) = self.source_read_header() {
            return Ok(TelemetryRange::Focused { key: header.focus_key.clone() });
        }
        Ok(match self {
            Self::QueryHistory(history) => TelemetryRange::NativeInterval { interval: history.interval.clone() },
            Self::SampleHistory { header, scope } => {
                if scope.as_ref().is_some_and(|scope| !scope.is_sample_history_scope(header))
                    || (matches!(header, SampleHistoryHeader::BoundedSource { .. }) && scope.is_none())
                {
                    return Err(CollectionStop::InvalidPage.error());
                }
                TelemetryRange::TimeWindow { from: header.from().to_owned(), until: header.until().to_owned() }
            }
            Self::EventHistory { history, scope } => {
                if scope.is_some() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                TelemetryRange::TimeWindow { from: history.from.clone(), until: history.until.clone() }
            }
            Self::Activity { header: None, .. } => TelemetryRange::Current,
            Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                TelemetryRange::Focused { key: result.focus.key()? }
            }
            Self::Activity { header: Some(ActivityCaptureHeader::SourceRead(header)), .. } => {
                TelemetryRange::Focused { key: header.focus_key.clone() }
            }
            Self::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
                ..
            } => TelemetryRange::Focused { key: result.focus.key()? },
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork { result, .. })),
                scope: None,
            } => match &result.focus {
                Some(focus) => TelemetryRange::Focused { key: focus.key()? },
                None => TelemetryRange::TimeWindow {
                    from: snapshot.observed_from.clone(),
                    until: snapshot.observed_until.clone(),
                },
            },
            Self::Diagnostics(description) => TelemetryRange::Focused { key: description.work_key()? },
            Self::DerivedDiagnosis(description) => TelemetryRange::Focused { key: description.analysis_id.clone() },
            Self::CollectorConnection(description) => {
                TelemetryRange::Focused { key: description.snapshot_sha256.clone() }
            }
            Self::Snapshot { header: None, scope: Some(scope), .. } => match scope.scope_focus_key()? {
                Some(key) => TelemetryRange::Focused { key },
                None => TelemetryRange::Current,
            },
            Self::Snapshot { header: Some(_), scope: Some(_), .. } => {
                return Err(CollectionStop::InvalidPage.error());
            }
            Self::Snapshot { .. } | Self::PagedSnapshot { .. } => TelemetryRange::Current,
        })
    }

    pub fn accepts_sample(&self, at: &str) -> bool {
        let (from, until) = match self {
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } => {
                (history.from.as_str(), history.until.as_str())
            }
            Self::SampleHistory { header, scope: Some(scope) } if scope.is_valid_sample_header(header) => {
                (header.from(), header.until())
            }
            _ => return false,
        };
        let parse = |value: &str| DateTime::parse_from_rfc3339(value).ok();
        matches!((parse(from), parse(at), parse(until)), (Some(from), Some(at), Some(until)) if from <= at && at < until)
    }

    /// A valid original may contain only a bounded prefix. Retaining that original does not permit a
    /// history scheduler to skip the unread suffix. This says nothing about native publication freshness.
    pub fn can_advance_history_window(&self) -> bool {
        match self {
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } => {
                history.covers_request()
            }
            Self::SampleHistory { header: header @ SampleHistoryHeader::Retained(history), scope: Some(scope) } => {
                scope.is_valid_sample_header(header) && history.covers_request()
            }
            Self::SampleHistory {
                header: header @ SampleHistoryHeader::BoundedSource { coverage, .. },
                scope: Some(scope),
            } => {
                scope.is_valid_sample_header(header)
                    && coverage.state == crate::SourceState::Collected
                    && coverage.complete_scope
                    && coverage.stopped.is_none()
            }
            Self::EventHistory { scope: None, .. } => true,
            _ => false,
        }
    }

    pub fn native_coverage_state(&self) -> Result<Option<crate::SourceState>> {
        match self {
            Self::EventHistory { history, scope: None } if history.unavailable_error.is_some() => {
                Ok(Some(crate::SourceState::Unavailable))
            }
            Self::EventHistory { scope: Some(_), .. } => Err(CollectionStop::InvalidPage.error()),
            Self::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope: None } => {
                Err(CollectionStop::InvalidPage.error())
            }
            Self::SampleHistory { header, scope: Some(scope) } => scope.sample_coverage_state(header).map(Some),
            _ => self.snapshot().map(StateSnapshotDescription::coverage_state).transpose(),
        }
    }

    pub fn covers_request(&self) -> bool {
        match self {
            Self::DerivedDiagnosis(description) => description.is_valid(),
            Self::CollectorConnection(description) => description.is_valid(),
            Self::Snapshot { header: Some(_), scope: Some(_), .. } => false,
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::LocalResource { .. }), scope: None } => {
                local_resource_header_is_valid(snapshot)
            }
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { execution, settings_context }),
                scope: None,
            } => super::snapshot_acquisition::completed_header_is_valid(snapshot, execution, settings_context.as_ref()),
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), scope: None } => {
                snapshot.is_valid()
                    && header.question.accepts_dataset(snapshot.dataset)
                    && valid_digest(&header.focus_key)
                    && SourceReadExecutionScope::from_context(header.question, &header.execution).is_ok()
                    && same_time(&snapshot.observed_from, &header.execution.observed_from)
                    && same_time(&snapshot.observed_until, &header.execution.observed_until)
            }
            Self::QueryHistory(history) => history.is_valid(),
            Self::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None } => {
                history.covers_request()
            }
            Self::SampleHistory { header: SampleHistoryHeader::BoundedSource { .. }, scope: None } => false,
            Self::SampleHistory { header, scope: Some(scope) } => scope.sample_covers_request(header),
            // This proves a complete retained-source read; historical completeness is a separate explicit fact.
            Self::EventHistory { scope: None, .. } => true,
            Self::EventHistory { scope: Some(_), .. } => false,
            Self::Activity { snapshot, header: None, scope: None } => snapshot.is_valid(),
            Self::Activity { header: None, scope: Some(_), .. } => false,
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), scope } => {
                result.is_valid_header(snapshot)
                    && scope.as_ref().is_none_or(|scope| scope.is_valid_focused_blocking_scope(snapshot, result))
            }
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope } => {
                scope.as_ref().is_some_and(|scope| scope.is_valid_activity_source_read_header(snapshot, header))
                    && valid_digest(&header.focus_key)
                    && SourceReadExecutionScope::from_context(header.question, &header.execution).is_ok()
                    && same_time(&snapshot.observed_from, &header.execution.observed_from)
                    && same_time(&snapshot.observed_until, &header.execution.observed_until)
            }
            Self::Snapshot { snapshot, header: None, scope: Some(scope) } => {
                scope.snapshot_scope_covers_request(snapshot)
            }
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: None,
                        result,
                    })),
                scope: None,
            } => snapshot.dataset == SnapshotDataset::MaintenanceProgress && result.is_valid_header(snapshot),
            Self::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork {
                        profile: Some(profile),
                        result,
                    })),
                scope: None,
            } => {
                snapshot.dataset == SnapshotDataset::CurrentRequestWork
                    && result.is_valid_header(snapshot)
                    && result.focus.as_deref().is_none_or(|focus| profile.accepts_focus(focus))
            }
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
            } => {
                snapshot.is_valid()
                    && result.is_valid()
                    && snapshot.dataset == SnapshotDataset::CurrentRequestMemory
                    && snapshot.records as usize
                        == result.peers.len() + usize::from(result.membership == RequestMemoryMembership::Observed)
                    && snapshot.observed_from == result.observed_from
                    && snapshot.observed_until == result.observed_until
            }
            Self::Diagnostics(description) => description.is_valid(),
            Self::Snapshot { snapshot, header: None, scope: None } => {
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
            Self::PagedSnapshot { .. } => false,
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

    pub fn paged_snapshot(&self) -> Option<&PagedSnapshotDescription> {
        match self.envelope() {
            SourceObservationEnvelope::PagedSnapshot(snapshot) => Some(snapshot),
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
            SourceObservationEnvelope::SampleHistory(header) => {
                count(TelemetryStream::ResourceSamples) == u64::from(header.expected_records())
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
        let SourceObservation::SampleHistory { header, scope: Some(scope) } = &self.observation else {
            return None;
        };
        let SampleHistoryHeader::BoundedSource { coverage, .. } = header else {
            return None;
        };
        scope.is_valid_sample_scope(self, header).then_some(coverage.records)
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
                if !matches!(self.observation, SourceObservation::PagedSnapshot { .. })
                    && !matches!(&self.observation, SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some()) =>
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
            SourceCompletion::Snapshot {
                snapshot,
                header: Some(SnapshotCompletionHeader::SourceRead { execution }),
            } => {
                let SourceObservation::PagedSnapshot {
                    snapshot: declared,
                    header: Some(PagedCaptureHeader::SourceRead(initial)),
                    scope: None,
                } = &self.observation
                else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !declared.accepts_completion(&snapshot)
                    || !initial.question.accepts_dataset(snapshot.dataset)
                    || !SourceReadExecutionScope::from_context(initial.question, &initial.execution)?
                        .matches_context(&execution)
                    || !same_time(&initial.execution.observed_from, &execution.observed_from)
                    || ObservationBounds::new(&initial.execution.observed_until, &execution.observed_until).is_none()
                {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation =
                    SourceObservation::source_read(snapshot, initial.question, initial.focus_key.clone(), execution);
                if !completed.partition_is_consistent() || !completed.observation.covers_request() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::Snapshot {
                snapshot,
                header: Some(SnapshotCompletionHeader::Acquisition { execution, settings_context }),
            } => super::snapshot_acquisition::complete(self, snapshot, execution, settings_context).map(Some),
            SourceCompletion::Snapshot {
                snapshot,
                header: Some(SnapshotCompletionHeader::LocalResource { execution }),
            } => {
                let SourceObservation::PagedSnapshot { snapshot: declared, header: None, scope: None } =
                    &self.observation
                else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                let Some(database_writable) = execution.database_writable else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !snapshot.dataset.is_mssql_database_catalog()
                    || !super::mssql::supports_database_local_catalog_owner(self.target.engine())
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
                completed.observation = SourceObservation::local_resource(snapshot, database_writable);
                if !completed.partition_is_consistent() {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Some(completed))
            }
            SourceCompletion::Snapshot { snapshot, header: None } => {
                let SourceObservation::PagedSnapshot { snapshot: declared, header: None, scope: None } =
                    &self.observation
                else {
                    return Err(CollectionStop::InvalidPage.error());
                };
                if !declared.accepts_completion(&snapshot) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::plain_snapshot(snapshot);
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
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(header)),
                scope: Some(scope),
            },
            CollectionSelection::SourceRead { focus, execution: expected },
        ) = (&self.observation, &request.selection)
        {
            let Some(result) = scope.metadata_lock_context() else {
                return false;
            };
            return focus.question == header.question
                && focus.question == SourceReadQuestion::MetadataLockContext
                && focus.metadata_lock_request() == Some(&result.request.focus)
                && focus.key().ok().as_ref() == Some(&header.focus_key)
                && scope.is_valid_activity_source_read_source(self, snapshot, header)
                && self.observation.covers_request()
                && expected.accepts_question(focus.question)
                && expected.matches_context(&header.execution)
                && expected.matches_target(&self.target)
                && expected.partition() == &self.partition
                && snapshot.coverage.source == self.source
                && snapshot.observations <= request.budget.max_snapshot_rows;
        }
        if let CollectionSelection::SourceRead { focus, execution: expected } = &request.selection {
            let (dataset, observed_rows, header, valid) = match &self.observation {
                SourceObservation::Snapshot {
                    snapshot,
                    header: Some(SnapshotCaptureHeader::SourceRead(header)),
                    scope: None,
                } => (snapshot.dataset, snapshot.records, header, self.observation.covers_request()),
                SourceObservation::PagedSnapshot {
                    snapshot,
                    header: Some(PagedCaptureHeader::SourceRead(header)),
                    scope: None,
                } => (snapshot.dataset, 0, header, snapshot.is_valid()),
                _ => return false,
            };
            return valid
                && header.question == focus.question
                && focus.question.accepts_dataset(dataset)
                && focus.key().ok().as_ref() == Some(&header.focus_key)
                && expected.accepts_question(focus.question)
                && expected.matches_context(&header.execution)
                && expected.matches_target(&self.target)
                && self.partition == SourcePartition::Target
                && observed_rows <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                ..
            },
            CollectionSelection::Activity { focus: Some(focus) },
        ) = (&self.observation, &request.selection)
        {
            return self.observation.covers_request()
                && result.is_valid_source(self, snapshot)
                && &result.focus == focus.as_ref()
                && request.subject == CollectionSubject::Database
                && snapshot.coverage.source == self.source
                && snapshot.observations <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::Activity { snapshot, header: None, scope: None },
            CollectionSelection::Activity { focus: None },
        ) = (&self.observation, &request.selection)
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
        if let SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) } = &self.observation {
            return scope.matches_selection_scope(self, snapshot, request);
        }
        if let (
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestMemory { result })),
                scope: None,
            },
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestMemory,
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            },
        ) = (&self.observation, &request.selection)
        {
            return self.observation.covers_request()
                && &result.focus == focus.as_ref()
                && focus.matches_capture_scope(self)
                && request.subject == CollectionSubject::Database
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::Snapshot {
                snapshot,
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader::RequestWork { profile, result })),
                scope: None,
            },
            CollectionSelection::Snapshot {
                dataset,
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            },
        ) = (&self.observation, &request.selection)
            && ((*dataset == SnapshotDataset::MaintenanceProgress && profile.is_none())
                || (*dataset == SnapshotDataset::CurrentRequestWork && profile.is_some()))
        {
            return self.observation.covers_request()
                && result.is_valid_source(self, snapshot)
                && result.focus.as_deref() == Some(focus.as_ref())
                && request.subject == CollectionSubject::Database
                && focus.target.telemetry_id().ok() == self.target.telemetry_id().ok()
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::Snapshot {
                snapshot,
                header:
                    None | Some(SnapshotCaptureHeader::Acquisition { .. } | SnapshotCaptureHeader::LocalResource { .. }),
                scope: None,
            },
            CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None },
        ) = (&self.observation, &request.selection)
        {
            return self.observation.covers_request()
                && snapshot.dataset == *dataset
                && snapshot.records <= request.budget.max_snapshot_rows;
        }
        if let (
            SourceObservation::PagedSnapshot {
                snapshot,
                header: None | Some(PagedCaptureHeader::Acquisition { .. }),
                scope: None,
            },
            CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None },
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
                (history.interval.from.as_str(), history.interval.until.as_str(), history.is_valid())
            }
            (
                SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None },
                TelemetryCollection::ResourceHistory,
            ) => (history.from.as_str(), history.until.as_str(), history.is_valid()),
            (SourceObservation::SampleHistory { header, scope: Some(scope) }, TelemetryCollection::ResourceHistory) => {
                (
                    header.from(),
                    header.until(),
                    scope.is_valid_sample_scope(self, header)
                        && header.expected_records() <= request.budget.max_snapshot_rows,
                )
            }
            (SourceObservation::EventHistory { history, scope: None }, TelemetryCollection::DeadlockHistory) => {
                (history.from.as_str(), history.until.as_str(), history.is_valid())
            }
            _ => return false,
        };
        valid
            && !self.source.is_empty()
            && self.target.is_valid()
            && TelemetryRange::TimeWindow { from: start.to_owned(), until: end.to_owned() }.canonical().ok()
                == expected.ok()
    }
}

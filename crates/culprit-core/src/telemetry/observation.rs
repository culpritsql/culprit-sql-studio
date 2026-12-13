//! A native interval, retained samples and event/counter semantics are different contracts.
use crate::telemetry::NativeDataset;
#[cfg(test)]
export_bindings!(SnapshotSelectionFocus, CollectionSelection, CollectionDescription,);

use crate::telemetry::MetadataLockContextReceipt;

use super::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityRequestFocus, ActivityWaitFocus,
    CurrentRequestWorkProfile, Deserialize, DiagnosticFocus, DiagnosticScope, FocusedRecipeKind, FocusedRequestResult,
    NativeSettingsContext, PagedSnapshotDescription, RecipeSelector, Result, Serialize, SnapshotCompletionHeader,
    SnapshotDataset, SourceCompletion, SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion,
    StateSnapshotDescription, TS, same_time,
};
use culprit_model::{
    CaptureIdentity,
    error_detail::CollectionStop,
    runtime_measurement::NativeMeasurementKey,
    time::{ObservationBounds, SourceContinuity},
};
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionTarget, DiagnosticCaptureRef, SourcePartition,
    derived_diagnosis::DerivedDiagnosisDescription,
};

mod bindings;
mod request_match;

pub type TelemetryCollection = culprit_protocol::TelemetryCollection<SnapshotDataset>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum SnapshotSelectionFocus {
    Request(Box<ActivityRequestFocus>),
    Wait(Box<ActivityWaitFocus>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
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
                    (dataset, Some(source), None, None, None)
                        if !SourceReadQuestion::reserves_source(TelemetryCollection::Snapshot(*dataset), source) =>
                    {
                        Some(RecipeSelector::Source {
                            collection: TelemetryCollection::Snapshot(*dataset),
                            source: std::borrow::Cow::Owned(source.clone()),
                        })
                    }
                    (SnapshotDataset::Native(NativeDataset::Mssql(dataset)), None, Some(focus), None, partition) => {
                        super::state::mssql::focused_recipe(*dataset, focus, partition.as_ref())
                            .map(RecipeSelector::Focused)
                    }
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

use culprit_protocol::QueryHistoryDescription;
use culprit_protocol::SampleHistoryHeader;

pub type DiagnosticCaptureDescription = culprit_protocol::DiagnosticCaptureDescription<DiagnosticScope>;

pub type FocusedSnapshotHeader =
    culprit_protocol::FocusedSnapshotHeader<CurrentRequestWorkProfile, FocusedRequestResult>;
pub type SnapshotCaptureHeader =
    culprit_protocol::SnapshotCaptureHeader<NativeSettingsContext, CurrentRequestWorkProfile, FocusedRequestResult>;
pub type PagedCaptureHeader = culprit_protocol::PagedCaptureHeader<NativeSettingsContext>;
pub type ActivityCaptureHeader = culprit_protocol::ActivityCaptureHeader<ActivityBlockingFocusResult>;

/// Native type bindings. The protocol owns observation shape, capture windows and file counts.
pub type SourceObservation = culprit_protocol::source_observation::SourceObservation<
    SnapshotDataset,
    NativeSettingsContext,
    CurrentRequestWorkProfile,
    FocusedRequestResult,
    ActivityBlockingFocusResult,
    DiagnosticScope,
    crate::facts::EngineFact,
>;
pub type SourceObservationEnvelope<'a> =
    culprit_protocol::source_observation::SourceObservationEnvelope<'a, SnapshotDataset, DiagnosticScope>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct CollectionDescription {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: String,
    pub observation: SourceObservation,
    pub continuity: SourceContinuity,
}
impl CollectionDescription {
    pub fn accepts_blocking_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        if self != frame.source() {
            return false;
        }
        if let Some((_, focus)) = self.observation.focused_blocking_result() {
            return frame.accepts_focused_blocking(focus);
        }
        self.metadata_lock_context().is_some_and(|(_, _, context)| context.accepts_frame(frame))
    }

    pub fn activity_blocking_result(&self) -> Option<&ActivityBlockingFocusResult> {
        match &self.observation {
            SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(result)
            }
            SourceObservation::Activity {
                header: Some(ActivityCaptureHeader::SourceRead(_)),
                scope: Some(scope),
                ..
            } => scope.activity_blocking_result(),
            _ => None,
        }
    }

    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        match &self.observation {
            SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(&result.focus)
            }
            SourceObservation::Activity {
                header: Some(ActivityCaptureHeader::SourceRead(_)),
                scope: Some(scope),
                ..
            } => scope.scope_activity_focus(),

            SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                scope: None,
                ..
            } => result.focus.as_deref(),
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_activity_focus(),
            _ => None,
        }
    }

    pub fn diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        match &self.observation {
            SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(DiagnosticFocus::Blocking { focus: Box::new(result.focus.clone()) })
            }
            SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), result })),
                scope: None,
                ..
            } => result
                .focus
                .as_deref()
                .map(|focus| DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus.clone()) }),

            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_diagnostic_focus(),
            _ => None,
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.target.engine())
    }

    /// Bind an unadorned completed snapshot to its declared read. The capture name and
    /// registered read key can differ, so the owner supplies the key together with its scope.
    pub(crate) fn declared_snapshot<Scope>(
        &self,
        dataset: SnapshotDataset,
        bind: impl FnOnce(Option<&crate::facts::EngineFact>) -> Result<(culprit_model::SourceId, Scope)>,
    ) -> Result<culprit_protocol::CollectionDescriptionFields<Scope>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope } = &self.observation else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        if snapshot.dataset != dataset || matches!(self.target, CollectionTarget::ConfiguredConnection(_)) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let (source, scope) = bind(scope.as_ref())?;
        let description = culprit_protocol::CollectionDescriptionFields {
            target: self.target.clone(),
            partition: self.partition.clone(),
            source,
            observation: snapshot.observation_frame()?,
            continuity: self.continuity.clone(),
            scope,
        };
        description.validate()?;
        Ok(description)
    }

    /// Expected `TelemetryStream::ResourceSamples` row count for a completed resource-sample capture.
    pub fn resource_sample_records(&self) -> Option<u32> {
        let SourceObservation::SampleHistory { header, scope: Some(scope) } = &self.observation else {
            return None;
        };
        let SampleHistoryHeader::BoundedSource { coverage, .. } = header else {
            return None;
        };
        scope.source_history(self, header).is_some().then_some(coverage.records)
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
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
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
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                };
                if !initial.accepts_completion(&history) {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::QueryHistory(*history);
                if !completed.partition_is_consistent() || !completed.observation.covers_request() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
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
                    scope: Some(_),
                } = &self.observation
                else {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                };
                let question = self
                    .observation
                    .source_read_question()
                    .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
                if !declared.accepts_completion(&snapshot)
                    || !question.accepts_dataset(snapshot.dataset)
                    || !SourceReadExecutionScope::from_context(question, &initial.execution)?
                        .matches_context(&execution)
                    || !same_time(&initial.execution.observed_from, &execution.observed_from)
                    || ObservationBounds::new(&initial.execution.observed_until, &execution.observed_until).is_none()
                {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                let mut completed = self.clone();
                completed.observation =
                    SourceObservation::source_read(snapshot, question, initial.focus_key.clone(), execution);
                if !completed.partition_is_consistent() || !completed.observation.covers_request() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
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
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                };
                let Some(database_writable) = execution.database_writable else {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                };
                if !matches!(
                    super::state::local_resource_read(&snapshot),
                    Some(super::state::LocalResourceRead::Catalog)
                ) || !culprit_mssql::read_sources::owns_local_catalog_partition(&self.target, &execution.partition)
                    || self.target.database().is_none()
                    || !declared.accepts_completion(&snapshot)
                    || !execution.has_qualified_local_owner()
                    || self.target != execution.target
                    || self.partition != execution.partition
                    || !same_time(&snapshot.observed_from, &execution.observed_from)
                    || !same_time(&snapshot.observed_until, &execution.observed_until)
                {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::local_resource(snapshot, database_writable);
                if !completed.partition_is_consistent() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                Ok(Some(completed))
            }
            SourceCompletion::Snapshot { snapshot, header: None } => {
                let SourceObservation::PagedSnapshot { snapshot: declared, header: None, scope: None } =
                    &self.observation
                else {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                };
                if !declared.accepts_completion(&snapshot) {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                let mut completed = self.clone();
                completed.observation = SourceObservation::plain_snapshot(snapshot);
                if !completed.partition_is_consistent() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                Ok(Some(completed))
            }
            SourceCompletion::Verified => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }

    pub fn query_history(&self) -> Option<&QueryHistoryDescription> {
        match &self.observation {
            SourceObservation::QueryHistory(history) => Some(history),
            _ => None,
        }
    }

    /// Observation time bounds `(from, until)` when this source carries a native time window.
    pub fn observation_window(&self) -> Option<(&str, &str)> {
        match &self.observation {
            SourceObservation::Snapshot { snapshot, .. } => {
                Some((snapshot.observed_from.as_str(), snapshot.observed_until.as_str()))
            }
            SourceObservation::PagedSnapshot { snapshot, .. } => {
                Some((snapshot.observed_from.as_str(), snapshot.observed_from.as_str()))
            }
            SourceObservation::Activity { snapshot, .. } => {
                Some((snapshot.observed_from.as_str(), snapshot.observed_until.as_str()))
            }
            SourceObservation::SampleHistory { header, .. } => Some((header.from(), header.until())),
            SourceObservation::EventHistory { history, .. } => Some((history.from.as_str(), history.until.as_str())),
            SourceObservation::QueryHistory(history) => {
                Some((history.interval.from.as_str(), history.interval.until.as_str()))
            }
            SourceObservation::CollectorConnection(_)
            | SourceObservation::DerivedDiagnosis(_)
            | SourceObservation::Diagnostics(_) => None,
        }
    }
}

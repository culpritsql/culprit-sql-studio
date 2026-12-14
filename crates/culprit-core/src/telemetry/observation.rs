//! A native interval, retained samples and event/counter semantics are different contracts.
#[cfg(test)]
export_bindings!(CollectionDescription,);

use crate::telemetry::MetadataLockContextReceipt;

use super::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityRequestFocus, CurrentRequestWorkProfile, Deserialize,
    DiagnosticFocus, DiagnosticScope, FocusedRequestResult, NativeSettingsContext, PagedSnapshotDescription, Result,
    Serialize, SnapshotCompletionHeader, SnapshotDataset, SourceCompletion, SourceReadExecutionScope, SourceReadFocus,
    StateSnapshotDescription, TS,
};
use culprit_model::{error_detail::CollectionStop, runtime_measurement::NativeMeasurementKey, time::SourceContinuity};
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionTarget, SourcePartition, derived_diagnosis::DerivedDiagnosisDescription,
};

impl culprit_protocol::collection_selection::SelectedRead<super::NativeDataset> for SourceReadFocus {
    type Execution = SourceReadExecutionScope;

    fn matches_execution(&self, subject: &culprit_protocol::CollectionSubject, execution: &Self::Execution) -> bool {
        *subject == execution.subject()
            && self.is_valid()
            && execution.accepts_question(self.question)
            && execution.matches_target(&self.target)
    }

    fn collection(&self) -> TelemetryCollection {
        self.question.collection()
    }
}

#[cfg(test)]
mod acquisition_tests;
mod bindings;
mod request_match;

pub type SnapshotInput =
    culprit_protocol::collection_selection::SnapshotInput<super::ActivityObservation, crate::facts::EngineFact>;
pub type CollectionSelection = culprit_protocol::collection_selection::CollectionSelection<
    super::NativeDataset,
    super::ActivityObservation,
    crate::facts::EngineFact,
    SourceReadFocus,
    SourceReadExecutionScope,
>;

pub type SnapshotSelectionFocus = culprit_protocol::activity::SnapshotSelectionFocus<super::ActivityObservation>;

pub type TelemetryCollection = culprit_protocol::TelemetryCollection<SnapshotDataset>;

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

    fn require_consistent_partition(&self) -> Result<()> {
        if !self.partition_is_consistent() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }

    /// A live reader can report an owner change. It must validate a successful
    /// completion before handing its source inventory to the caller.
    pub(crate) fn finish_page(
        mut self,
        snapshot: StateSnapshotDescription,
        header: Option<SnapshotCompletionHeader>,
    ) -> Result<SourceCompletion> {
        self.require_consistent_partition()?;
        let Some(observation) =
            self.observation.completed_snapshot(&self.target, &self.partition, snapshot, header.clone())?
        else {
            return Ok(SourceCompletion::Changed);
        };
        self.observation = observation;
        self.require_consistent_partition()?;
        let SourceObservation::Snapshot { snapshot, .. } = self.observation else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        Ok(SourceCompletion::Snapshot { snapshot, header })
    }

    /// A supplied final snapshot is a positive claim. A changed owner cannot
    /// substantiate it, even when a live recheck could have reported that change.
    pub fn completed(&self, completion: SourceCompletion) -> Result<Option<Self>> {
        self.require_consistent_partition()?;
        let observation = match completion {
            SourceCompletion::Changed => return Ok(None),
            SourceCompletion::Verified if !self.observation.requires_completion() => return Ok(Some(self.clone())),
            SourceCompletion::Verified => {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            SourceCompletion::QueryHistory(history) => self.observation.completed_history(*history)?,
            SourceCompletion::Snapshot { snapshot, header } => self
                .observation
                .completed_snapshot(&self.target, &self.partition, snapshot, header)?
                .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?,
        };
        let completed = Self {
            target: self.target.clone(),
            partition: self.partition.clone(),
            source: self.source.clone(),
            continuity: self.continuity.clone(),
            observation,
        };
        completed.require_consistent_partition()?;
        Ok(Some(completed))
    }

    pub fn query_history(&self) -> Option<&QueryHistoryDescription> {
        match &self.observation {
            SourceObservation::QueryHistory(history) => Some(history),
            _ => None,
        }
    }

    /// Observation time bounds `(from, until)` when this source carries a native time window.
    pub fn observation_window(&self) -> Option<(&str, &str)> {
        self.observation.envelope().observation_window()
    }
}

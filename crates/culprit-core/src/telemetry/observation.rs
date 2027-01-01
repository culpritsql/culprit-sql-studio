//! A native interval, retained samples and event/counter semantics are different contracts.
#[cfg(test)]
export_bindings!(CollectionDescription,);

use culprit_protocol::{
    activity::AskedChain,
    blocking::own_lock::{LockQuestion, LockRead},
    source_observation::{SampleScope, ScopeProof},
};

use super::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityRequestFocus, Deserialize, DiagnosticFocus,
    DiagnosticScope, EngineFocus, FocusedRequestResult, NativeSettingsContext, Result, Serialize,
    SnapshotCompletionHeader, SnapshotDataset, SourceCompletion, SourceReadExecutionScope, SourceReadFocus,
    StateSnapshotDescription, TS,
};
use culprit_model::{
    error_detail::CollectionStop,
    runtime_measurement::NativeMeasurementKey,
    time::{ObservationBounds, SourceContinuity},
};
use culprit_protocol::{ActivitySnapshotDescription, CollectionTarget, SourcePartition, SourceReadHeader};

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

pub type SnapshotCaptureHeader = culprit_protocol::SnapshotCaptureHeader<NativeSettingsContext, FocusedRequestResult>;
pub type PagedCaptureHeader = culprit_protocol::PagedCaptureHeader<NativeSettingsContext>;
pub type ActivityCaptureHeader = culprit_protocol::ActivityCaptureHeader<ActivityBlockingFocusResult>;

/// Native type bindings. The protocol owns observation shape, capture windows and file counts.
pub type SourceObservation = culprit_protocol::source_observation::SourceObservation<
    SnapshotDataset,
    NativeSettingsContext,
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
    /// The header of what one read saw. Nothing proves what happened between two reads, and every capture says so.
    pub fn of_read(
        target: CollectionTarget,
        partition: SourcePartition,
        source: impl Into<String>,
        observation: SourceObservation,
    ) -> Self {
        Self { target, partition, source: source.into(), observation, continuity: SourceContinuity::Unverified }
    }

    /// When the server that was read started, if it said it. An answer to a question says nothing about it.
    pub fn server_started_at(&self) -> Option<&culprit_model::UtcInstant> {
        match self.observation.activity() {
            Some(poll) => poll.server_started_at(),
            None => self.observation.snapshot()?.server_started_at(),
        }
    }

    /// When a look at what the server has now was made.
    pub(in crate::telemetry) fn looked_at(&self) -> Option<culprit_model::UtcInstant> {
        let at = match self.observation.activity() {
            Some(poll) => &poll.at,
            None => &self.observation.snapshot()?.observed_until,
        };
        culprit_model::UtcInstant::parse(at).ok()
    }

    /// Whether the copy of the database that was read said that it's the only one that takes writes.
    pub(in crate::telemetry) fn is_from_only_writer(&self) -> bool {
        match self.observation.activity() {
            Some(poll) => poll.coverage.only_writer,
            None => self.observation.snapshot().is_some_and(StateSnapshotDescription::is_from_only_writer),
        }
    }

    /// Whether the server said that its database only can be read. It can be a replica, a snapshot, or set to read-only.
    pub(crate) fn only_can_be_read(&self) -> bool {
        let writable = match self.observation.activity() {
            Some(poll) => poll.database_writable,
            None => self.observation.local_resource_writable().map(|(_, writable)| writable),
        };
        writable == Some(false)
    }

    pub fn accepts_blocking_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        if self != frame.source() {
            return false;
        }
        if let Some((_, focus)) = self.observation.focused_blocking_result() {
            return frame.accepts_focused_blocking(focus);
        }
        self.own_lock_read().is_some_and(|(read, _)| read.accepts_lock_frame(frame))
    }

    pub fn activity_blocking_result(&self) -> Option<&ActivityBlockingFocusResult> {
        self.observation
            .focused_blocking_result()
            .map(|(_, result)| result)
            .or_else(|| self.own_lock_read().map(|(_, asked)| asked))
    }

    /// A read of sessions for an engine's own question, with what the engine recorded about it.
    pub fn asked_sessions(
        &self,
    ) -> Option<(&ActivitySnapshotDescription, &SourceReadHeader, &crate::facts::EngineFact)> {
        match &self.observation {
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(header)),
                scope: Some(scope),
            } => Some((snapshot, header, scope)),
            _ => None,
        }
    }

    /// The engine's own read of who queues for a lock, and what it found out about the request it was asked about.
    pub(crate) fn own_lock_read(&self) -> Option<(&crate::facts::EngineFact, &ActivityBlockingFocusResult)> {
        let (_, _, scope) = self.asked_sessions()?;
        Some((scope, scope.asked_lock_wait()?))
    }

    /// The read that recorded the locks of this capture. `None` if it wasn't about one request that waits.
    pub(crate) fn lock_read(&self) -> Option<LockRead<'_>> {
        let snapshot = self.observation.activity()?;
        let (result, question) = match self.observation.focused_blocking_result() {
            Some((_, result)) => (result, LockQuestion::WhoBlocksWhom),
            None => (self.own_lock_read()?.1, LockQuestion::OwnOfEngine),
        };
        Some(LockRead {
            target: &self.target,
            bounds: ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?,
            asked: &result.focus.original.key,
            statement: result.focus.statement_identity.as_ref(),
            question,
        })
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
                header: Some(SnapshotCaptureHeader::FocusedRequest { result }),
                scope: None,
                ..
            } => result.focus.as_deref(),
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.scope_activity_focus(),
            _ => None,
        }
    }

    pub fn diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        match &self.observation {
            // The others of the chain stand only in the request.
            SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
                Some(DiagnosticFocus::Blocking { focus: Box::new(result.focus.clone()), chain: AskedChain::none() })
            }
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest { result }),
                scope: None,
            } if snapshot.dataset == SnapshotDataset::CurrentRequestWork => result
                .focus
                .as_deref()
                .map(|focus| DiagnosticFocus::CurrentRequestWork { focus: Box::new(focus.clone()) }),

            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => {
                EngineFocus::of_answer(scope).map(DiagnosticFocus::Engine)
            }
            _ => None,
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.target.engine())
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
        self.is_partition_qualified() && self.query_history().is_some_and(|history| history.accepts_measurement(key))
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

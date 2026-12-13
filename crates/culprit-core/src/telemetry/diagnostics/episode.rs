//! Episode lifecycle, evidence joins and the questions eligible for a later observation.
use super::{
    ActivityCondition, ActivityRequestFocus, ActivityWaitFocus, CollectionTarget, DiagnosticEpisode, DiagnosticFocus,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticScope, DiagnosticSignal, ObservationBounds,
    PageWaitWriterFocus, Result, SourceReadStages, SourceState, invalid, valid_digest,
};
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::NativeDiagnosticReport;
use crate::telemetry::{identity::activity_receipt_scope_id, source_read::MAX_SOURCE_READ_STAGES};
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_protocol::diagnostic_revision::{RevisionEpisode, RevisionEvidence};
use culprit_protocol::{DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle};

fn episode_id(scope: &DiagnosticScope, signal: &DiagnosticSignal, evidence: &DiagnosticEvidenceRef) -> Result<String> {
    culprit_protocol::capture_digest(&("diagnostic-episode-v1", scope.key()?, signal, evidence.key()?))
}

impl DiagnosticEpisode {
    pub fn is_valid(&self) -> bool {
        self.envelope_is_valid()
            && self.source_reads.is_valid()
            && self.source_reads.iter().all(|stage| stage.matches_episode(self))
    }

    fn envelope_is_valid(&self) -> bool {
        valid_digest(&self.id)
            && self.investigation_event.as_deref().is_none_or(valid_digest)
            && self.scope.is_valid()
            && self.signal.is_valid()
            && self.client_output_source_matches()
            && self.task_point_is_consistent()
            && self.original_point_is_consistent()
            && culprit_protocol::diagnostic_revision::revision_number(&self.revision).is_some()
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at).is_some()
            && self.references_match_signal()
            && self.expected_id().is_ok_and(|expected| expected == self.id)
            && self.analysis_is_consistent()
            && self.recovery_is_consistent()
    }

    fn references_match_signal(&self) -> bool {
        [&self.first, &self.latest].into_iter().chain(self.peak.iter()).all(|reference| {
            reference.source_scope_id == self.first.source_scope_id
                && reference.is_valid()
                && self.signal.matches_reference(reference)
        })
    }

    fn analysis_is_consistent(&self) -> bool {
        (self.analysis != DiagnosticAnalysisStatus::Analyzed || self.report.is_some())
            && (!matches!(self.analysis, DiagnosticAnalysisStatus::Deferred | DiagnosticAnalysisStatus::Unresolved)
                || self.issue.is_some())
            && self.report.as_ref().is_none_or(|report| {
                report.is_valid()
                    && report.original_verdict().is_none_or(|verdict| verdict.applies_to(&self.signal))
                    && matches!(
                        (&self.signal, report),
                        (DiagnosticSignal::OriginalObservation { .. }, DiagnosticReport::OriginalObservation { .. })
                            | (DiagnosticSignal::LockWait { .. }, DiagnosticReport::Blocking { .. })
                            | (
                                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }),
                                DiagnosticReport::Native(NativeDiagnosticReport::PageWait { .. })
                            )
                            | (
                                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }),
                                DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters { .. })
                            )
                            | (
                                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }),
                                DiagnosticReport::Native(NativeDiagnosticReport::PageTaskHolders { .. })
                            )
                            | (
                                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }),
                                DiagnosticReport::Native(NativeDiagnosticReport::RequestMemory { .. })
                            )
                            | (
                                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }),
                                DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { .. })
                            )
                            | (
                                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                                DiagnosticReport::CurrentRequestWork { .. }
                            )
                    )
            })
    }

    fn recovery_is_consistent(&self) -> bool {
        match (&self.lifecycle, &self.recovery) {
            (DiagnosticLifecycle::Resolved, Some(proof)) => self.accepts_recovery_receipt(proof),
            (DiagnosticLifecycle::Active | DiagnosticLifecycle::Uncertain, None) => true,
            _ => false,
        }
    }

    /// The saved episode and a reopened source must agree on what can end this incident.
    pub(super) fn accepts_recovery_receipt(&self, proof: &DiagnosticRecoveryProof) -> bool {
        if self.signal.is_capture_point()
            || !self.scope.partition.is_qualified()
            || !proof.qualifies(&self.first)
            || proof.capture().capture == self.latest.capture
            || self.peak.as_ref().is_some_and(|peak| proof.capture().capture == peak.capture)
        {
            return false;
        }
        let has_native_epoch = self.scope.native_epoch.is_some();
        match proof {
            DiagnosticRecoveryProof::ObservedHealthySubject { observation, observed_at, .. } => {
                self.signal.generation_bound_subject() == Some(&observation.native_key)
                    && ObservationBounds::new(&self.last_seen_at, observed_at).is_some()
            }
            DiagnosticRecoveryProof::ReplicationGaugeReturned { point, observed_at, .. } => {
                has_native_epoch
                    && ObservationBounds::new(&self.last_seen_at, observed_at).is_some()
                    && self.signal.replication_pressure().is_some_and(|trigger| trigger.accepts_recovery(point))
            }
            DiagnosticRecoveryProof::CompleteScope { .. } => {
                has_native_epoch
                    && self.signal.generation_bound_subject().is_none()
                    && self.signal.replication_pressure().is_none()
            }
            DiagnosticRecoveryProof::FocusedParticipantGone { .. } => {
                has_native_epoch
                    && matches!(self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }))
            }
        }
    }

    fn client_output_source_matches(&self) -> bool {
        if !matches!(self.signal, DiagnosticSignal::ClientResultOutput { .. }) {
            return true;
        }
        // The native prerequisite of a later source read is validated when that receipt is reopened.
        self.report.is_none()
            && self.source_reads.len() <= MAX_SOURCE_READ_STAGES
            && activity_receipt_scope_id(&self.scope).as_deref() == Some(self.first.source_scope_id.as_str())
    }

    pub fn start(
        scope: DiagnosticScope,
        signal: DiagnosticSignal,
        observed_at: String,
        evidence: DiagnosticEvidenceRef,
    ) -> Result<Self> {
        let id = episode_id(&scope, &signal, &evidence)?;
        let lifecycle =
            if signal.is_capture_point() { DiagnosticLifecycle::Uncertain } else { DiagnosticLifecycle::Active };
        let value = Self {
            id,
            scope,
            signal,
            revision: "1".into(),
            lifecycle,
            analysis: DiagnosticAnalysisStatus::Pending,
            report: None,
            source_reads: SourceReadStages::new(),
            issue: None,
            first_seen_at: observed_at.clone(),
            last_seen_at: observed_at,
            first: evidence.clone(),
            peak: None,
            latest: evidence,
            recovery: None,
            investigation_event: None,
        };
        if !value.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(value)
    }
    pub fn expected_id(&self) -> Result<String> {
        episode_id(&self.scope, &self.signal, &self.first)
    }
    /// Bind a focused question to this episode's native participant, statement, resource and original scope.
    /// The caller separately authenticates the focus's original row through its exact evidence receipt.
    pub fn matches_page_wait_focus(&self, focus: &ActivityWaitFocus) -> bool {
        self.is_valid()
            && focus.is_valid()
            && matches!(&self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { key, statement_identity, resource })
                if *key == focus.participant().original.key
                    && statement_identity.as_ref() == Some(&focus.participant().statement_identity)
                    && *resource == focus.resource)
            && self.scope.source == focus.participant().source
            && self.scope.native_epoch.as_deref() == Some(focus.participant().epoch.as_str())
            && self.scope.partition == focus.participant().partition
            && self.scope.target.same_resource(&focus.participant().target)
            && self.first.source_scope_id == focus.participant().parent.source_scope_id
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at)
                .is_some_and(|bounds| bounds.contains(&focus.participant().original_observed_at))
    }
    pub fn matches_focus(&self, focus: &DiagnosticFocus) -> bool {
        match focus {
            DiagnosticFocus::RecordedExecution { focus } => {
                self.is_valid()
                    && focus.is_valid()
                    && self.scope == focus.scope
                    && self.first == focus.parent
                    && self.signal.recorded_execution_selector() == Some(focus.selector())
            }
            DiagnosticFocus::SourceRead { focus } => {
                self.is_valid()
                    && self
                        .source_reads
                        .get_focus(focus)
                        .is_some_and(|stage| stage.focus == **focus && stage.matches_episode(self))
            }
            DiagnosticFocus::Blocking { focus } => self.matches_blocking_focus(focus),
            DiagnosticFocus::CurrentRequestWork { focus } => self.matches_current_request_work_focus(focus),
            DiagnosticFocus::Mssql(focus) => self.matches_mssql_focus(focus),
        }
    }
    pub fn matches_page_wait_writer_focus(&self, focus: &PageWaitWriterFocus) -> bool {
        self.matches_page_wait_focus(&focus.waiter)
            && focus.is_valid()
            && match &self.report {
                Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWait { observation, .. })) => {
                    *observation == focus.page
                }
                Some(DiagnosticReport::Native(NativeDiagnosticReport::PageWaitWriters {
                    page, candidates, ..
                })) => {
                    page.as_ref() == &focus.page
                        && candidates.iter().eq(focus.candidates.iter().map(|candidate| &candidate.parent))
                }
                _ => false,
            }
    }
    pub fn matches_request_memory_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_request_memory_focus()
            && matches!(&self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { key, statement_identity })
                if *key == focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
    }
    pub fn matches_compilation_admission_focus(&self, focus: &ActivityRequestFocus) -> bool {
        self.matches_request_origin(focus)
            && focus.is_compilation_admission_focus()
            && matches!(&self.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { key, statement_identity })
                if *key == focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
    }
    pub(in crate::telemetry) fn matches_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        self.is_valid() && self.matches_recorded_request_origin(focus)
    }
    /// Stage validation reuses the native-origin comparisons without recursively validating the episode.
    pub(in crate::telemetry) fn matches_recorded_request_origin(&self, focus: &ActivityRequestFocus) -> bool {
        focus.is_valid()
            && self.signal.activity_key() == Some(&focus.original.key)
            && self.scope.source == focus.source
            && self.scope.native_epoch.as_deref() == Some(focus.epoch.as_str())
            && self.scope.partition == focus.partition
            && self.scope.target.same_resource(&focus.target)
            && self.first.source_scope_id == focus.parent.source_scope_id
            && ObservationBounds::new(&self.first_seen_at, &self.last_seen_at)
                .is_some_and(|bounds| bounds.contains(&focus.original_observed_at))
    }
    pub fn retained_in_checkpoint(&self) -> bool {
        let owed = self.has_owed_question();
        if self.signal.is_capture_point() { owed } else { self.lifecycle != DiagnosticLifecycle::Resolved || owed }
    }
}

impl culprit_protocol::CheckpointEpisode for DiagnosticEpisode {
    fn checkpoint_identity(&self) -> Option<(&str, &CollectionTarget)> {
        (self.is_valid() && self.retained_in_checkpoint()).then_some((&self.id, &self.scope.target))
    }

    fn visit_checkpoint_originals<'a>(&'a self, receipts: &mut RevisionEvidence<'a>) -> Result<()> {
        self.visit_originals(None, receipts)
    }
}

/// Only positive evidence is admitted from partial input; unknown visibility cannot clear older episodes.
pub fn diagnostic_baseline_can_resolve(
    scope: &DiagnosticScope,
    source_state: SourceState,
    complete_scope: bool,
) -> bool {
    scope.is_valid()
        && scope.native_epoch.is_some()
        && scope.partition.is_qualified()
        && complete_scope
        && matches!(source_state, SourceState::Collected | SourceState::Empty)
}

//! One selected metadata-ticket question preserves candidates and the native pending-edge limitation.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, MysqlAnswer, MysqlPrerequisite,
    Result, SourceReadFocus,
};
use crate::blocking::MetadataQueueEvidence;
use crate::telemetry::MetadataLockContextReceipt;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityCaptureHeader, ActivityFrameEvidence, ActivityFrameRow, ActivityRequestFocus, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticSignal, MetadataLockContextDescription, SourceObservation,
    SourceReadAnswer, SourceReadExecutionScope, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
    TelemetryRecord,
};
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_protocol::{ActivitySnapshotDescription, SourceReadHeader};
use culprit_protocol::{DiagnosticCaptureRef, MAX_BLOCKING_PARTICIPANTS};
use std::collections::BTreeSet;

impl SourceObservation {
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
}

impl ActivityRequestFocus {
    pub fn is_metadata_lock_focus(&self) -> bool {
        self.is_blocking_focus()
            && culprit_mysql_knowledge::source_question::is_selected_metadata_wait(
                &self.target.engine(),
                &self.source,
                &self.original.key,
                &self.statement_identity,
                self.original.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
            )
    }
}
impl SourceReadFocus {
    pub fn for_metadata_lock_request(request: ActivityRequestFocus) -> Result<Self> {
        let focus = Self {
            basis: Box::new(request.parent.clone()),
            target: request.target.clone(),
            question: SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
            prerequisite: SourceReadPrerequisite::Mysql(MysqlPrerequisite::ObservedMetadataLockWait {
                request: Box::new(request),
            }),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(focus)
    }
    pub fn metadata_lock_request(&self) -> Option<&ActivityRequestFocus> {
        if self.question != SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext) || !self.is_valid() {
            return None;
        }
        let SourceReadPrerequisite::Mysql(MysqlPrerequisite::ObservedMetadataLockWait { request }) = &self.prerequisite
        else {
            return None;
        };
        (request.parent == *self.basis && request.target == self.target).then_some(request)
    }
    pub(in crate::telemetry::source_read) fn from_metadata_lock_activity(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if episode.source_reads.get(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)).is_some()
            || reference != &episode.first
            || !matches!(episode.signal, DiagnosticSignal::LockWait { .. })
        {
            return Ok(None);
        }
        let TelemetryRecord::Activity(original) = &row.record else {
            return Ok(None);
        };
        reference.validate_canonical_record(source, &row.record)?;
        if reference.capture != row.capture
            || reference.batch_id != row.batch_id
            || reference.payload_sha256 != row.payload_sha256()?
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(request) = episode.original_request_focus(source, original, reference)? else {
            return Ok(None);
        };
        if !request.is_metadata_lock_focus() {
            return Ok(None);
        }
        Ok(Some(Self::for_metadata_lock_request(request)?))
    }
}
pub type MetadataLockContextAnswer =
    culprit_mysql_knowledge::source_question::MetadataLockContextAnswer<MetadataQueueEvidence>;

pub fn reopen_mysql_metadata_lock_answer(
    focus: &SourceReadFocus,
    original_source: &CollectionDescription,
    original: &ExportedRecord,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
    rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
) -> Result<MetadataLockContextAnswer> {
    let request = focus.metadata_lock_request().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let Some((snapshot, header, result)) = source.observation.metadata_lock_context() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let focus_key = &header.focus_key;
    let execution = &header.execution;
    let scope = SourceReadExecutionScope::from_context(focus.question, execution)?;
    if !focus.matches_basis(original_source, original, &scope)
        || !source.partition_is_consistent()
        || !source.observation.covers_request()
        || *focus_key != focus.key()?
        || &result.request.focus != request
        || !capture.is_valid()
        || capture.capture == focus.basis.capture
        || source.captured_range()?.scope_id != capture.source_scope_id
        || rows.len() != snapshot.observations as usize
        || rows.len() > MAX_BLOCKING_PARTICIPANTS as usize
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let mut references = BTreeSet::new();
    let mut borrowed = Vec::new();
    for (ordinal, (reference, row)) in rows.iter().enumerate() {
        reference.validate_canonical_record(source, &row.record)?;
        if reference.row_ordinal != ordinal as u32
            || reference.capture_ref() != *capture
            || reference.capture != row.capture
            || reference.batch_id != row.batch_id
            || reference.payload_sha256 != row.payload_sha256()?
            || !references.insert(reference.key()?)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let TelemetryRecord::Activity(observation) = &row.record else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        borrowed.push(ActivityFrameRow { observation, reference: Some(*reference) });
    }
    let frame = ActivityFrameEvidence::new(source, &borrowed, true)?;
    if !result.accepts_frame(&frame) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let answer = MetadataLockContextAnswer {
        basis: focus.basis.as_ref().clone(),
        basis_context: focus.original_context(original_source)?,
        result: capture.clone(),
        result_context: execution.as_ref().clone(),
        source_state: snapshot.coverage.state,
        observations: rows.iter().map(|(reference, _)| (*reference).clone()).collect(),
        evidence: crate::blocking::metadata_queue(&frame)?,
    };
    if !answer.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(answer)
}

impl culprit_mysql_knowledge::source_question::MetadataLockQueueEvidence for MetadataQueueEvidence {
    fn reports_no_pending_blocker_edges(&self) -> bool {
        self.status == MetadataQueueStatus::Unavailable
            && self.cascades.is_empty()
            && self.issues.contains(&MetadataQueueIssue::PendingBlockerNotExposed)
            && self.candidates.len() <= MAX_BLOCKING_PARTICIPANTS as usize
            && self.candidates.iter().all(|candidate| candidate.is_valid())
    }
}

impl DiagnosticEpisode {
    pub fn complete_metadata_lock_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !self.is_valid()
            || !self.needs_question(&intent.focus)
            || !intent.matches_episode(self)
            || !intent.matches_result_source(source)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = reopen_mysql_metadata_lock_answer(focus, original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(Box::new(answer)))),
            },
        )
    }
}

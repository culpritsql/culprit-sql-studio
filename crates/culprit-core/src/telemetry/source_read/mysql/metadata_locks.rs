//! One selected metadata-ticket question preserves candidates and the native pending-edge limitation.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, MysqlPrerequisite, Result,
    SourceReadFocus,
};
use crate::blocking::MetadataQueueEvidence;
use crate::telemetry::MetadataLockContextReceipt;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityCaptureHeader, ActivityFrameEvidence, ActivityFrameRow, ActivityRequestFocus, DiagnosticSignal,
    MetadataLockContextDescription, SourceObservation, SourceReadPrerequisite, SourceReadQuestion, TelemetryRecord,
};
use culprit_mysql_knowledge::source_question::MysqlMetadataLockFocus;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_protocol::{ActivitySnapshotDescription, SourceReadHeader};
use culprit_protocol::{DiagnosticCaptureRef, MAX_BLOCKING_PARTICIPANTS};

impl CollectionDescription {
    pub fn metadata_lock_context(
        &self,
    ) -> Option<(&ActivitySnapshotDescription, &SourceReadHeader, &MetadataLockContextDescription)> {
        match &self.observation {
            SourceObservation::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(header)),
                scope: Some(scope),
            } => scope.metadata_lock_context().map(|ctx| (snapshot, header, ctx)),
            _ => None,
        }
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
        let Some(request) = episode.request_from_activity_export(source, reference, row)? else {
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
    let Some((_, _, result)) = source.metadata_lock_context() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if rows.len() > MAX_BLOCKING_PARTICIPANTS as usize {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let response = focus.read_result(
        SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext),
        original_source,
        original,
        source,
        capture,
        rows,
    )?;
    let borrowed = response
        .rows
        .verified()
        .map(|row| {
            let row = row?;
            let TelemetryRecord::Activity(observation) = row.record else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            Ok(ActivityFrameRow { observation, reference: Some(row.reference) })
        })
        .collect::<Result<Vec<_>>>()?;
    let frame = ActivityFrameEvidence::new(source, &borrowed, true)?;
    if !result.accepts_frame(&frame) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let read = response.receipts;
    let answer = MetadataLockContextAnswer {
        basis: read.basis,
        basis_context: read.basis_context,
        result: read.result,
        result_context: read.result_context,
        source_state: read.source_state,
        observations: rows.iter().map(|(reference, _)| (*reference).clone()).collect(),
        evidence: crate::blocking::metadata_queue(&frame)?,
    };
    if !answer.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(answer)
}

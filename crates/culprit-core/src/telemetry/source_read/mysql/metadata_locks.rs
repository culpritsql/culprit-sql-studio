//! One selected metadata-ticket question preserves candidates and the native pending-edge limitation.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, MysqlPrerequisite, Result,
    SourceReadFocus,
};
use crate::blocking::MetadataQueueEvidence;
use crate::telemetry::MetadataLockContextReceipt;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{
    ActivityCaptureHeader, ActivityFrameEvidence, ActivityFrameRow, ActivityRequestFocus,
    MetadataLockContextDescription, SourceObservation, SourceReadPrerequisite, SourceReadQuestion, TelemetryRecord,
};
use culprit_mysql_knowledge::source_question::MetadataLockSelection;
use culprit_mysql_knowledge::source_question::MysqlMetadataLockFocus;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_protocol::{ActivitySnapshotDescription, SourceReadHeader};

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

impl culprit_mysql_knowledge::source_question::MetadataLockSelection<crate::telemetry::ActivityObservation>
    for SourceReadFocus
{
    fn metadata_lock_request(&self) -> Option<&ActivityRequestFocus> {
        if self.question != SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext) || !self.is_valid() {
            return None;
        }
        let SourceReadPrerequisite::Mysql(MysqlPrerequisite::ObservedMetadataLockWait { request }) = &self.prerequisite
        else {
            return None;
        };
        (request.parent == *self.basis && request.target == self.target).then_some(request)
    }
}

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn matches_mysql_activity_scope(
        &self,
        scope: &crate::facts::EngineFact,
    ) -> bool {
        scope.metadata_lock_context().is_some_and(|result| self.metadata_lock_request() == Some(&result.request.focus))
    }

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
    pub(in crate::telemetry::source_read) fn from_metadata_lock_activity(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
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

impl SourceReadResponse<'_> {
    pub(in crate::telemetry::source_read) fn matches_metadata_lock(
        self,
        answer: &MetadataLockContextAnswer,
        complete: bool,
    ) -> Result<bool> {
        if self.rows.declared() as usize != answer.observations.len() {
            return Ok(false);
        }
        if complete {
            return Ok(self.metadata_lock_answer()? == *answer);
        }
        // A sparse read still proves the header count and its visible ordinals.
        for row in self.rows.verified() {
            let row = row?;
            if !matches!(row.record, TelemetryRecord::Activity(_)) || !answer.matches_sparse_ordinal(row.reference) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn metadata_lock_answer(self) -> Result<MetadataLockContextAnswer> {
        let declared = self.rows.declared();
        let source = self.rows.source();
        let Some((_, _, result)) = source.metadata_lock_context() else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let mut borrowed = Vec::new();
        let mut observations = Vec::new();
        for row in self.rows.verified() {
            let row = row?;
            let TelemetryRecord::Activity(observation) = row.record else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            observations.push(row.reference.clone());
            borrowed.push(ActivityFrameRow { observation, reference: Some(row.reference) });
        }
        let frame = ActivityFrameEvidence::new(source, &borrowed, true)?;
        if !result.accepts_frame(&frame) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        MetadataLockContextAnswer::from_receipts(
            self.receipts,
            declared,
            observations,
            crate::blocking::metadata_queue(&frame)?,
        )
    }
}

//! One selected metadata-ticket question preserves candidates and the native pending-edge limitation.
use crate::blocking::MetadataQueueEvidence;
use crate::facts::EngineFact;
use crate::telemetry::MetadataLockContextReceipt;
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{
    ActivityCaptureHeader, ActivityFrameEvidence, ActivityFrameRow, ActivityObservation, ActivityRequestFocus,
    CollectionDescription, MetadataLockContextDescription, SourceObservation, SourceReadFocus, SourceReadPrerequisite,
    TelemetryRecord,
};
use culprit_model::Result;
use culprit_mysql_knowledge::source_question::{MetadataLockScope, MetadataLockSelection};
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

impl MetadataLockSelection<ActivityObservation> for SourceReadFocus {
    fn metadata_lock_request(&self) -> Option<&ActivityRequestFocus> {
        let SourceReadPrerequisite::Mysql(proof) = &self.prerequisite else { return None };
        self.is_valid().then(|| proof.request())
    }
}

impl MetadataLockScope<ActivityObservation> for EngineFact {
    fn locked_request(&self) -> Option<&ActivityRequestFocus> {
        self.metadata_lock_context().map(|result| &result.request.focus)
    }
}

pub type MetadataLockContextAnswer =
    culprit_mysql_knowledge::source_question::MetadataLockContextAnswer<MetadataQueueEvidence>;

impl SourceReadResponse<'_> {
    pub(super) fn matches_metadata_lock(self, answer: &MetadataLockContextAnswer, complete: bool) -> Result<bool> {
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

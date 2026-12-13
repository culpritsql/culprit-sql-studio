//! A selected ticket cohort admits native candidates without inventing blocking reachability.
use crate::blocking::NativeLockEvidence;
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityEvidence, ActivityFrameEvidence, ActivityObservation, CollectionDescription,
};
use culprit_model::identity::FocusedRequestMembership;
use culprit_mysql_knowledge::metadata_locks::MysqlMetadataLockPoint;
use culprit_mysql_knowledge::source_question::MysqlMetadataLockFocus;
use culprit_protocol::ActivitySnapshotDescription;
use std::collections::BTreeSet;

pub type MetadataLockContextDescription =
    culprit_mysql_knowledge::metadata_locks::MetadataLockContextDescription<ActivityBlockingFocusResult>;

pub trait MetadataLockContextReceipt {
    fn is_valid_header(&self, snapshot: &ActivitySnapshotDescription) -> bool;
    fn is_valid_source(&self, source: &CollectionDescription, snapshot: &ActivitySnapshotDescription) -> bool;
    fn accepts_row(&self, row: &ActivityObservation) -> bool;
    fn point<'a>(&self, frame: &'a ActivityFrameEvidence<'_>) -> Option<&'a MysqlMetadataLockPoint>;
    fn accepts_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool;
}

impl MetadataLockContextReceipt for MetadataLockContextDescription {
    fn is_valid_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.request.is_valid_header(snapshot)
            && self.request.focus.is_metadata_lock_focus()
            && self.validates_cohort(
                snapshot.observations,
                (self.request.membership == FocusedRequestMembership::Observed)
                    .then_some(&self.request.focus.original.key),
            )
    }
    fn is_valid_source(&self, source: &CollectionDescription, snapshot: &ActivitySnapshotDescription) -> bool {
        self.is_valid_header(snapshot)
            && self.request.is_valid_source(source, snapshot)
            && source.target.engine() == culprit_portable_roster::engine_ids::MYSQL
    }
    fn accepts_row(&self, row: &ActivityObservation) -> bool {
        self.request.accepts_row(row) && self.cohort.contains(&row.key)
    }
    fn point<'a>(&self, frame: &'a ActivityFrameEvidence<'_>) -> Option<&'a MysqlMetadataLockPoint> {
        let row = frame.row(&self.request.focus.original.key)?.observation;
        let mut points = row.wait.iter().flat_map(|wait| wait.resources.iter().flatten()).filter_map(|lock| match lock
            .native
            .as_deref()
        {
            Some(NativeLockEvidence::MysqlMetadata(point)) => Some(point.as_ref()),
            _ => None,
        });
        let point = points.next()?;
        points.next().is_none().then_some(point)
    }
    fn accepts_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        if !self.is_valid_source(frame.source(), frame.native())
            || frame.rows().any(|row| !self.accepts_row(row.observation))
        {
            return false;
        }
        if !frame.read_complete() {
            return true;
        }
        if self.request.membership != FocusedRequestMembership::Observed {
            return frame.rows().next().is_none();
        }
        let Some(point) = self.point(frame).filter(|point| point.is_valid_for(&self.request.focus.original.key)) else {
            return false;
        };
        let rows = frame.rows().map(|row| row.observation).collect::<Vec<_>>();
        let reached =
            ActivityEvidence::context_for_frame(frame, &BTreeSet::from([self.request.focus.original.key.clone()]));
        rows.len() == self.cohort.len()
            && rows.iter().all(|row| reached.contains(&row.key) || point.accepts_actor(&row.key))
    }
}

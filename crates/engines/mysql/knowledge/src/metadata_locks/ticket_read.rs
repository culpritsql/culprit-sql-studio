//! The read of everybody who has a ticket for one table. A frame without one of them, or with a stranger, is refused.
use super::{
    MetadataLockContextDescription, MysqlMetadataLockPoint,
    queue::{self, MetadataQueueCandidate},
};
use crate::{facts::MysqlFact, invalid};
use culprit_model::{Result, identity::FocusedRequestMembership};
use culprit_protocol::{
    activity::{
        ActivityBlockingFocusResult, ActivityEvidence, ActivityFrameEvidence, ActivityFrameSource, ActivityLock,
        RequestPoint, RequestSession,
    },
    blocking::{own_lock::OwnLockRead, queue::MetadataQueueEvidence},
    own_rows::Lends,
};
use std::collections::BTreeSet;

impl<N, L> MetadataLockContextDescription<ActivityBlockingFocusResult<RequestPoint<N, L>>>
where
    N: RequestSession,
    L: ActivityLock + Lends<MysqlMetadataLockPoint>,
    RequestPoint<N, L>: Clone,
{
    /// The tickets that the read recorded beside the request it was asked about.
    pub fn point<'a, Source>(
        &self,
        frame: &'a ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Option<&'a MysqlMetadataLockPoint> {
        let row = frame.row(&self.request.focus.original.key)?.observation;
        let locks = row.wait.iter().flat_map(|wait| wait.resources.iter().flatten());
        let mut points = locks.filter_map(|lock| lock.native.as_deref()?.lend());
        let point = points.next()?;
        points.next().is_none().then_some(point)
    }

    pub fn accepts_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool {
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

    /// Who may stand in the queue. It fails if the frame isn't this read's.
    pub fn queue<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<MetadataQueueEvidence<MetadataQueueCandidate>> {
        if !self.accepts_frame(frame) {
            return Err(invalid());
        }
        let place = frame.blocking_frame();
        queue::explain(
            self.point(frame),
            self.request.request_end,
            frame.read_complete(),
            frame.is_qualified() && frame.context().has_qualified_local_owner(),
            place.index,
            place.scope_id,
        )
    }
}

impl<N, L, Row, Read> OwnLockRead<N, L> for MysqlFact<Row, Read, ActivityBlockingFocusResult<RequestPoint<N, L>>>
where
    N: RequestSession,
    L: ActivityLock + Lends<MysqlMetadataLockPoint>,
    RequestPoint<N, L>: Clone,
{
    type Lock = MysqlMetadataLockPoint;

    fn asked(&self) -> Option<&ActivityBlockingFocusResult<RequestPoint<N, L>>> {
        self.metadata_lock_context().map(|context| &context.request)
    }

    fn accepts_frame<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.accepts_frame(frame))
    }

    fn queue<Source: ActivityFrameSource<RequestPoint<N, L>>>(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<MetadataQueueEvidence<MetadataQueueCandidate>> {
        self.metadata_lock_context().ok_or_else(invalid)?.queue(frame)
    }
}

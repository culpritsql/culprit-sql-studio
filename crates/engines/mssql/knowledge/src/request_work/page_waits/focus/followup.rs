//! Bind the selected page question to the exact native response. An unavailable
//! response keeps its original question. A mismatched row is never an empty result.
use super::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus};
use crate::{
    facts::MssqlFact,
    request_work::page_waits::{holders::PageTaskHolderObservation, writers::PageWaitWriterObservation},
};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, RequestPoint, RequestSession},
};
use serde::Serialize;

pub enum PageFollowup<'a, Request> {
    Writers { focus: &'a PageWaitWriterFocus<Request>, observation: Option<&'a PageWaitWriterObservation<Request>> },
    Holders { focus: &'a PageTaskHolderFocus<Request>, observation: Option<&'a PageTaskHolderObservation<Request>> },
}

impl<N: RequestSession, L: ActivityLock, Source, Row, Session> MssqlFact<RequestPoint<N, L>, Source, Row, Session>
where
    RequestPoint<N, L>: Serialize,
{
    pub fn page_followup<'a>(
        &'a self,
        context: &NativeReadContext,
        point: Option<&'a Self>,
    ) -> Option<PageFollowup<'a, RequestPoint<N, L>>> {
        match self {
            Self::PageWaitWritersScope { focus, .. } => {
                let observation = match point {
                    Some(Self::PageWaitWriters(row)) if focus.accepts_observation(context, row) => Some(row.as_ref()),
                    None if focus.is_valid() => None,
                    _ => return None,
                };
                Some(PageFollowup::Writers { focus, observation })
            }
            Self::PageTaskHoldersScope { focus, .. } => {
                let observation = match point {
                    Some(Self::PageTaskHolders(row)) if focus.accepts_observation(context, row) => Some(row.as_ref()),
                    None if focus.is_valid() => None,
                    _ => return None,
                };
                Some(PageFollowup::Holders { focus, observation })
            }
            _ => None,
        }
    }
}

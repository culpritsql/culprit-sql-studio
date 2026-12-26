//! Bind the selected page question to the exact native response. An unavailable
//! response keeps its original question. A mismatched row is never an empty result.
use super::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus};
use crate::{
    authority::invalid,
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource, RequestIn, SnapshotSample},
    },
    request_work::page_waits::{holders::PageTaskHolderObservation, writers::PageWaitWriterObservation},
};
use culprit_model::Result;
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, RequestPoint, RequestSession},
};
use serde::Serialize;

pub enum PageFollowup<'a, Request> {
    Writers { focus: &'a PageWaitWriterFocus<Request>, observation: Option<&'a PageWaitWriterObservation<Request>> },
    Holders { focus: &'a PageTaskHolderFocus<Request>, observation: Option<&'a PageTaskHolderObservation<Request>> },
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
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

/// The question of a capture about one page, with its answer. A row of another read refuses the capture.
pub fn recorded_followup<'a, Source: OwnSource>(
    source: &'a Source,
    row: Option<&'a Source::Row>,
) -> Result<(NativeReadContext, PageFollowup<'a, RequestIn<Source::Row>>)>
where
    RequestIn<Source::Row>: Serialize,
{
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let Some(scope) = scope else { return invalid() };
    let context = source.operational_context()?;
    if !source.covers_request() {
        return invalid();
    }
    let answer: Option<&FactIn<Source::Row>> = match row {
        Some(row) => match row.native_fact() {
            Some(fact) => Some(fact),
            None => return invalid(),
        },
        None => None,
    };
    scope.page_followup(&context, answer).map_or_else(invalid, |followup| Ok((context, followup)))
}

//! A caller-supplied waiter may narrow a historical request selection, but may
//! never substitute an Activity frame for the one the page capture declared.
use super::Lookup;
use crate::{
    facts::MssqlFact,
    request_work::page_waits::{focus::ActivityWaitFocusResult, invalid},
};
use culprit_model::{ActivityScopeBasis, ObservationBounds, Result};
use culprit_protocol::{
    DiagnosticCaptureRef, NativeReadContext,
    activity::{
        ActivityFrameEvidence, ActivityFrameSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession,
    },
};

impl<Request, Source, Row, Session> MssqlFact<Request, Source, Row, Session> {
    /// An intake selector only. The reader separately authenticates the header and every returned row.
    pub fn page_activity_parent(&self) -> Option<DiagnosticCaptureRef> {
        match self {
            Self::FocusedPageWaitScope { result } => Some(result.focus.participant().parent.capture_ref()),
            Self::PageWaitTargetsScope { original_activity, .. } => original_activity.clone(),
            _ => None,
        }
    }

    pub fn page_wait_focus_result(&self) -> Option<&ActivityWaitFocusResult<Request>> {
        match self {
            Self::FocusedPageWaitScope { result } => Some(result),
            _ => None,
        }
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row, Session> MssqlFact<RequestPoint<N, L>, Source, Row, Session>
where
    Source: ActivityFrameSource<RequestPoint<N, L>>,
    Source::Record: From<RequestPoint<N, L>>,
    RequestPoint<N, L>: Clone + PartialEq,
{
    pub fn page_activity_lookup<'a>(
        &'a self,
        source: &Source,
        context: &NativeReadContext,
        waiter: Option<&'a ActivityRequestFocus<RequestPoint<N, L>>>,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> Result<Lookup<'a>> {
        if source.target_partition() != (&context.target, &context.partition) {
            return Err(invalid());
        }
        let resource = match self {
            Self::FocusedPageWaitScope { result } => {
                let bounds =
                    ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
                if Some(result.focus.participant()) != waiter
                    || !bounds.contains(&result.observed_from)
                    || !bounds.contains(&result.observed_until)
                {
                    return Err(invalid());
                }
                Some(&result.focus.resource)
            }
            Self::PageWaitTargetsScope { original_activity: Some(parent), .. } => {
                if context.target.engine() != crate::ID
                    || context.target.database().is_none()
                    || !frame.belongs_to(parent)
                    || !context.matches_earlier_scope(frame.context())
                    || waiter.is_some_and(|request| !request.parent.belongs_to(parent))
                {
                    return Err(invalid());
                }
                None
            }
            // An unpaired snapshot has no task roster. The caller can still
            // supply an explicit, independently authenticated waiter.
            Self::PageWaitTargetsScope { original_activity: None, .. } if waiter.is_some() => None,
            _ => return Err(invalid()),
        };
        let Some(waiter) = waiter else { return Ok(Lookup::Tasks) };
        validate_waiter(source, context, waiter, frame)?;
        Ok(Lookup::Focused { waiter: &waiter.original.key, resource })
    }
}

fn validate_waiter<N: RequestSession, L: ActivityLock, Source>(
    source: &Source,
    context: &NativeReadContext,
    waiter: &ActivityRequestFocus<RequestPoint<N, L>>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
) -> Result<()>
where
    Source: ActivityFrameSource<RequestPoint<N, L>>,
    Source::Record: From<RequestPoint<N, L>>,
    RequestPoint<N, L>: Clone + PartialEq,
{
    if waiter.original.scope != ActivityScopeBasis::RequestDatabase
        || !waiter.matches_capture_scope(source)
        || ObservationBounds::new(&waiter.original_observed_at, &context.observed_until).is_none()
        || !waiter.matches_parent(frame.source(), &waiter.original, &waiter.parent)
        || !frame.belongs_to(&waiter.parent.capture_ref())
    {
        return Err(invalid());
    }
    match frame.row(&waiter.original.key) {
        Some(row) => {
            let receipt = row.reference.ok_or_else(invalid)?;
            if !waiter.matches_parent(frame.source(), row.observation, receipt) {
                return Err(invalid());
            }
        }
        None => {
            if frame.read_complete() || waiter.parent.row_ordinal >= frame.native().observations {
                return Err(invalid());
            }
            // Validate the copy against the original receipt. An unread row cannot supply owner context.
            waiter.parent.validate_canonical_record(frame.source(), &Source::Record::from(waiter.original.clone()))?;
        }
    }
    Ok(())
}

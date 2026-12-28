//! A caller-supplied waiter may narrow a historical request selection, but may
//! never substitute an Activity frame for the one the page capture declared.
use super::Lookup;
use crate::{
    dataset::MssqlDataset,
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource, RequestIn, SnapshotSample as _},
    },
    request_work::page_waits::{
        MAX_PAGE_WAIT_OBSERVATIONS, PageWaitObservation,
        focus::{ActivityWaitFocusResult, page_fits_source},
        invalid,
    },
};
use culprit_model::{ActivityScopeBasis, ObservationBounds, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DatasetFields, NativeReadContext,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityFrameSource, ActivityLock, ActivityRequestFocus,
        RequestPoint, RequestSession,
    },
};

pub enum PageWaitActivityEvidence<'a, Source, Request> {
    Focused {
        source: &'a Source,
        original: &'a ActivityRequestFocus<Request>,
        frame: &'a ActivityFrameEvidence<'a, Request, Source>,
    },
    Tasks {
        source: &'a Source,
        frame: &'a ActivityFrameEvidence<'a, Request, Source>,
    },
}

impl<Source, Request> Clone for PageWaitActivityEvidence<'_, Source, Request> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Source, Request> Copy for PageWaitActivityEvidence<'_, Source, Request> {}

impl<'a, Source, Request> PageWaitActivityEvidence<'a, Source, Request> {
    pub fn frame(self) -> &'a ActivityFrameEvidence<'a, Request, Source> {
        match self {
            Self::Focused { frame, .. } | Self::Tasks { frame, .. } => frame,
        }
    }
}

pub fn focused_page_wait<Source: OwnSource>(
    source: &Source,
) -> Option<&ActivityWaitFocusResult<RequestIn<Source::Row>>> {
    let snapshot = source.operational_header()?;
    let fact: &FactIn<Source::Row> = source.lend()?;
    let result = fact.page_wait_focus_result()?;
    fact.snapshot_scope_covers_request(snapshot).then_some(result)
}

pub fn check_captured_scope<Source: OwnSource + ActivityFocusSource>(
    description: &Source,
) -> Result<Option<&ActivityWaitFocusResult<RequestIn<Source::Row>>>> {
    let focused = if description.operational_header().is_some() {
        let scope: Option<&FactIn<Source::Row>> = description.lend();
        scope.and_then(MssqlFact::page_wait_focus_result)
    } else {
        None
    };
    if focused.is_some_and(|result| !result.focus.matches_capture_scope(description)) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(focused)
}

pub fn unpack_captured_pages<'a, Source: OwnSource + 'a>(
    description: &Source,
    focused: Option<&ActivityWaitFocusResult<RequestIn<Source::Row>>>,
    rows: &[&'a Source::Row],
) -> Result<Vec<&'a PageWaitObservation<RequestIn<Source::Row>>>> {
    let integrity = || locate_error!(DeliveryProblem::Integrity.error());
    rows.iter()
        .map(|&row| {
            let Some(MssqlFact::PageWait(observation)) = row.native_fact() else {
                return Err(integrity());
            };
            // The authenticated source binds shared authority, original request scope and native bounds together.
            if !page_fits_source(observation, description)
                || focused.is_some_and(|result| !result.accepts_observation(observation))
            {
                return Err(integrity());
            }
            Ok(observation.as_ref())
        })
        .collect()
}

impl<'a, Source> PageWaitActivityEvidence<'a, Source, RequestIn<Source::Row>>
where
    Source: OwnSource + ActivityFrameSource<RequestIn<Source::Row>>,
    Source::Record: From<RequestIn<Source::Row>>,
    RequestIn<Source::Row>: Clone + PartialEq,
{
    /// The caller has already compared the supplied capture header and the declared parent.
    pub fn from_frame(
        source: &'a Source,
        frame: &'a ActivityFrameEvidence<'a, RequestIn<Source::Row>, Source>,
    ) -> Self {
        match focused_page_wait(source) {
            Some(result) => Self::Focused { source, original: result.focus.participant(), frame },
            None => Self::Tasks { source, frame },
        }
    }

    /// Storage authenticates the supplied capture, including an empty or partial body, before this comparison.
    pub fn validate(self) -> Result<()> {
        self.lookup().map(drop)
    }

    fn lookup(self) -> Result<Lookup<'a>> {
        let (source, original, frame) = match self {
            Self::Focused { source, original, frame } => (source, Some(original), frame),
            Self::Tasks { source, frame } => (source, None, frame),
        };
        let snapshot = source.operational_header().ok_or_else(invalid)?;
        if snapshot.dataset != DatasetFields::Native(MssqlDataset::PageWaitTargets.into()) || !source.covers_request() {
            return Err(invalid());
        }
        let scope: &FactIn<Source::Row> = source.lend().ok_or_else(invalid)?;
        scope.page_activity_lookup(source, &source.operational_context()?, original, frame)
    }

    /// Keep source membership and native receipt authentication at the capture boundary.
    /// The SQL Server owner interprets only the admitted rows and their original request.
    pub fn admit(self, pages: &[&PageWaitObservation<RequestIn<Source::Row>>]) -> Result<Lookup<'a>> {
        let lookup = self.lookup()?;
        if pages.len() > MAX_PAGE_WAIT_OBSERVATIONS {
            return Err(invalid());
        }
        let source = match self {
            Self::Focused { source, .. } | Self::Tasks { source, .. } => source,
        };
        let snapshot = source.operational_header().ok_or_else(invalid)?;
        let focused = focused_page_wait(source);
        for page in pages {
            let source_accepted = snapshot.sources.iter().any(|coverage| {
                coverage.source == page.source && coverage.records <= snapshot.records && coverage.admits_row()
            });
            if !source_accepted
                || !page_fits_source(page, source)
                || focused.is_some_and(|result| !result.accepts_observation(page))
                || matches!(self, Self::Focused { original, .. } if !page.matches_waiter(original))
            {
                return Err(invalid());
            }
        }
        Ok(lookup)
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn page_wait_focus_result(&self) -> Option<&ActivityWaitFocusResult<Request>> {
        match self {
            Self::FocusedPageWaitScope { result } => Some(result),
            _ => None,
        }
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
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

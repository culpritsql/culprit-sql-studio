//! A selected page population and its later writer or holder question retain different
//! receipts. Bind the native result to the same selection used to open the reader.
use super::MssqlFact;
use crate::{
    dataset::MssqlDataset,
    request_work::page_waits::{
        PageWaitObservation,
        budget::{record_limit, writer_record_limit},
        capture::{ActivityRequestSelector, PagePopulation, PagePopulationSelection, PageWaitFocusCheck},
        focus::{PageFollowup, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
    row::invalid_data,
};
use culprit_model::{Result, serialization::json_size};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, DiagnosticCaptureRef, NativeReadContext, SourcePartition,
    activity::{ActivityLock, ActivityWaitFocus, AskedChain, RequestPoint, RequestSession, SnapshotSelectionFocus},
};
use serde::Serialize;

pub enum PageSelection<'a, Request> {
    Population,
    Paired {
        activity: &'a DiagnosticCaptureRef,
        original: &'a NativeReadContext,
        requests: &'a [ActivityRequestSelector],
    },
    Focused {
        focus: &'a ActivityWaitFocus<Request>,
        waiters: Option<&'a AskedChain>,
        partition: Option<&'a SourcePartition>,
    },
    Holders(&'a PageTaskHolderFocus<Request>),
    Writers(&'a PageWaitWriterFocus<Request>),
}

impl<'a, Request> PageSelection<'a, Request> {
    pub fn population_target(
        dataset: MssqlDataset,
        input: Option<(&'a SnapshotSelectionFocus<Request>, Option<&'a SourcePartition>)>,
    ) -> Option<Self> {
        if dataset != MssqlDataset::PageWaitTargets {
            return None;
        }
        match input {
            None => Some(Self::Population),
            Some((SnapshotSelectionFocus::Wait { focus, waiters }, partition)) => {
                Some(Self::Focused { focus, waiters: waiters.as_ref(), partition })
            }
            _ => None,
        }
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn page_target(&self, dataset: MssqlDataset) -> Option<PageSelection<'_, Request>> {
        self.selection_recipe_kind(culprit_protocol::DatasetFields::Native(dataset))?;
        match self {
            Self::PageWaitTasksSelection { activity, original_context, original_requests } => {
                Some(PageSelection::Paired { activity, original: original_context, requests: &original_requests.named })
            }
            Self::PageTaskHoldersSelection(focus) => Some(PageSelection::Holders(focus)),
            Self::PageWaitWritersSelection(focus) => Some(PageSelection::Writers(focus)),
            _ => None,
        }
    }
}

/// The scope of a read about pages, and the row about a request that it couldn't follow.
type ScopeAndCheck<Request, Source, Row> = (MssqlFact<Request, Source, Row>, Option<PageWaitObservation<Request>>);

impl<N: RequestSession, L: ActivityLock> PageSelection<'_, RequestPoint<N, L>> {
    pub fn population(self, subject: &CollectionSubject) -> Result<PagePopulation> {
        match self {
            Self::Population => PagePopulation::admit(subject, None, PagePopulationSelection::None),
            Self::Paired { original, requests, .. } => {
                PagePopulation::admit(subject, None, PagePopulationSelection::Paired { original, requests })
            }
            Self::Focused { focus, waiters, partition } => PagePopulation::focused(subject, partition, focus, waiters),
            _ => Err(invalid_data()),
        }
    }

    /// The scope of the read, and the row that a check adds when it couldn't follow the request to its page.
    pub fn population_scope<Source, Row>(
        self,
        context: &NativeReadContext,
        check: Option<PageWaitFocusCheck>,
    ) -> Result<ScopeAndCheck<RequestPoint<N, L>, Source, Row>>
    where
        N: Clone,
        L: Clone,
    {
        let original_activity = match (self, check) {
            (Self::Population, None) => None,
            (Self::Paired { activity, original, .. }, None) => {
                if !context.matches_earlier_scope(original) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                Some(activity.clone())
            }
            (Self::Focused { focus, waiters, .. }, Some(mut check)) => {
                let page = check.page_alone(focus);
                return Ok((MssqlFact::FocusedPageWaitScope { result: Box::new(check.bind(focus, waiters)?) }, page));
            }
            _ => return Err(invalid_data()),
        };
        let database_writable = context.database_writable;
        Ok((MssqlFact::PageWaitTargetsScope { database_writable, original_activity }, None))
    }

    pub fn followup_scope<Source, Row>(
        self,
        context: &NativeReadContext,
        point: &MssqlFact<RequestPoint<N, L>, Source, Row>,
        budget: &CollectionBudget,
    ) -> Result<MssqlFact<RequestPoint<N, L>, Source, Row>>
    where
        N: Clone + Serialize,
        L: Clone + Serialize,
    {
        let database_writable = context.database_writable;
        let scope = match self {
            Self::Holders(focus) => {
                MssqlFact::PageTaskHoldersScope { focus: Box::new(focus.clone()), database_writable }
            }
            Self::Writers(focus) => {
                MssqlFact::PageWaitWritersScope { focus: Box::new(focus.clone()), database_writable }
            }
            _ => return Err(CollectionStop::InvalidPage.error()),
        };
        match scope.page_followup(context, Some(point)) {
            Some(PageFollowup::Holders { observation: Some(row), .. }) => json_size(row, record_limit(budget)),
            Some(PageFollowup::Writers { observation: Some(row), .. }) => json_size(row, writer_record_limit(budget)),
            _ => return Err(CollectionStop::InvalidPage.error()),
        }
        .map_err(|_| CollectionStop::ByteLimit.error())?;
        Ok(scope)
    }
}

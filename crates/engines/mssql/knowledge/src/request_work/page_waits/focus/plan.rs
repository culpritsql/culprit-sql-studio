//! A mapped page can nominate an explicit parallel task or a possible writer roster.
//! The caller authenticates the page receipt and the original frame independently.
use super::{PageCapture, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus};
use crate::request_work::page_waits::{PageWaitObservation, invalid, writers::PageWaitWriterRequest};
use crate::{request_work::participant::Place, rights};
use culprit_model::{ObservationBounds, Result, error::SourceRefusal};
use culprit_protocol::{
    DiagnosticEvidenceRef, SourcePartition,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityLock, ActivityRequestFocus, ActivityWaitFocus,
        RequestPoint, RequestSession,
    },
    collector_fleet::{DiagnosticAnalysisIssue as Issue, MissingIdentity},
    diagnostic_revision::FocusPlan,
};

impl<N: RequestSession, L: ActivityLock> PageTaskHolderFocus<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    pub fn plan(
        source: &impl PageCapture<RequestPoint<N, L>>,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> Result<FocusPlan<Self>> {
        let Some(task) = &page.task_wait else { return Ok(FocusPlan::NotRequired) };
        if !page.supports_task_holders(source.target_partition().0) {
            return Ok(FocusPlan::Unavailable(if page.hides_task_page() {
                Issue::Refused { refusal: SourceRefusal::missing_right(rights::PAGE_OWNER.named) }
            } else {
                Issue::Unsupported
            }));
        }
        let participant = match coordinator(source, page, frame)? {
            FocusPlan::Ready(participant) => *participant,
            FocusPlan::Unavailable(issue) => return Ok(FocusPlan::Unavailable(issue)),
            FocusPlan::NotRequired => return Ok(FocusPlan::NotRequired),
        };
        let focus = Self {
            participant,
            page: reference.clone(),
            address: page.observed_address.ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            task: task.clone(),
            target: page.target_known_in(source.target_partition().0).cloned().map(Box::new),
            original_observed_until: page.observed_until.clone(),
        };
        if !focus.matches_page(source, page, reference) || !focus.matches_activity_frame(frame) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(FocusPlan::Ready(Box::new(focus)))
    }
}

/// The request of the original frame whose task the page row names.
pub(crate) fn coordinator<N: RequestSession, L: ActivityLock>(
    source: &impl PageCapture<RequestPoint<N, L>>,
    page: &PageWaitObservation<RequestPoint<N, L>>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
) -> Result<FocusPlan<ActivityRequestFocus<RequestPoint<N, L>>>>
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    let (target, partition) = source.target_partition();
    if !frame.read_complete() {
        return Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable));
    }
    if !frame.context().has_qualified_local_owner()
        || !partition.is_qualified_for(target)
        || !matches!(partition, SourcePartition::InstanceLocal { .. })
    {
        let owner = &frame.context().partition;
        let part = owner.missing_part().or(partition.missing_part());
        return Ok(part.unwrap_or(MissingIdentity::Member).into());
    }
    let role = source.observed_role()?;
    // Only a database has a role.
    if target.database().is_some() && (frame.native().database_writable.is_none() || role.is_none()) {
        return Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable));
    }
    if frame.context().target != *target
        || frame.context().partition != *partition
        || frame.native().database_writable != role
        || ObservationBounds::new(&frame.native().observed_until, &page.observed_from).is_none()
    {
        return Ok(FocusPlan::Unavailable(Issue::SourceChanged));
    }
    let Some((original, parent)) = frame.established_row(&page.request.key) else {
        let saved = frame.row(&page.request.key).is_some_and(|row| row.reference.is_some());
        return Ok(if saved { MissingIdentity::Session } else { MissingIdentity::Original }.into());
    };
    if frame.native().epoch.is_none() {
        return Ok(MissingIdentity::Epoch.into());
    }
    let Some(statement) = &original.statement_identity else {
        return Ok(MissingIdentity::Statement.into());
    };
    if source.activity_receipt().is_some_and(|expected| !parent.belongs_to(expected)) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let Some(page_statement) = page.waiting_statement() else {
        return Ok(MissingIdentity::Statement.into());
    };
    if !Place::of(target).is_some_and(|place| place.is_of(original)) || page_statement != statement {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(match ActivityRequestFocus::from_original(frame.source(), original, parent)? {
        Ok(participant) => FocusPlan::Ready(Box::new(participant)),
        Err(part) => part.into(),
    })
}

impl<N: RequestSession, L: ActivityLock> PageWaitWriterFocus<RequestPoint<N, L>>
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    pub fn plan(
        source: &impl PageCapture<RequestPoint<N, L>>,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
        original: &ActivityWaitFocus<RequestPoint<N, L>>,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> Result<FocusPlan<Self>> {
        if let Err(issue) = Self::eligibility(source, page, original) {
            return Ok(FocusPlan::Unavailable(issue));
        }
        let participant = original.participant();
        // The text of the statement couldn't be read, for example because its procedure is encrypted.
        if page.statement_identity.is_none() && participant.statement_identity.is_some() {
            return Ok(MissingIdentity::Statement.into());
        }
        if !frame.context().partition.is_qualified_for(&frame.context().target)
            || frame.capture_ref().is_some_and(|capture| capture != participant.parent.capture_ref())
            || frame.context().target != participant.target
            || frame.context().partition != participant.partition
            || frame.source_name() != participant.source
            || frame.native().epoch != participant.epoch
            || frame.native().database_writable != participant.database_writable
            || frame.native().at != participant.original_observed_at
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let key = &participant.original.key;
        let Some(waiter) = frame.row(key) else {
            return if frame.read_complete() {
                Err(culprit_model::locate_error!(invalid()))
            } else {
                Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable))
            };
        };
        if !waiter.reference.is_some_and(|receipt| original.matches_parent(frame.source(), waiter.observation, receipt))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let candidates = PageWaitWriterRequest::select(
            key,
            participant.original.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice()),
            frame.rows().filter_map(|row| Some((row.observation, row.reference?))),
        );
        // Only a waiter without a statement can leave the roster empty. The page itself is already reported.
        if candidates.is_empty() {
            return Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable));
        }
        let focus = Self {
            waiter: original.clone(),
            page: reference.clone(),
            address: page.observed_address.ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            target: page.target.clone().ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            candidates,
        };
        if !focus.matches_page(source, page, reference) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(FocusPlan::Ready(Box::new(focus)))
    }
}

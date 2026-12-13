//! A mapped page can nominate an explicit parallel task or a possible writer roster.
//! The caller authenticates the page receipt and the original frame independently.
use super::{PageActivityFrame, PageCapture, holders::PageTaskHolderFocus, writers::PageWaitWriterFocus};
use crate::request_work::page_waits::{PageWaitObservation, invalid, writers::PageWaitWriterRequest};
use culprit_model::{ActivityScopeBasis, ObservationBounds, Result};
use culprit_protocol::{
    DiagnosticEvidenceRef, SourcePartition,
    activity::{ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession},
    collector_fleet::DiagnosticAnalysisIssue as Issue,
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
        frame: &impl PageActivityFrame<RequestPoint<N, L>>,
    ) -> Result<FocusPlan<Self>> {
        let Some(task) = &page.task_wait else { return Ok(FocusPlan::NotRequired) };
        let (target, partition) = source.target_partition();
        if !page.supports_task_holders(target) {
            return Ok(FocusPlan::Unavailable(Issue::Unsupported));
        }
        let activity = frame.page_activity();
        if !activity.read_complete {
            return Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable));
        }
        if !activity.context.has_qualified_local_owner()
            || !partition.is_qualified_for(target)
            || !matches!(partition, SourcePartition::InstanceLocal { .. })
        {
            return Ok(FocusPlan::Unavailable(Issue::MissingNativeIdentity));
        }
        let role = source.observed_role()?;
        if activity.native.database_writable.is_none() || role.is_none() {
            return Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable));
        }
        if activity.context.target != *target
            || activity.context.partition != *partition
            || activity.native.database_writable != role
            || ObservationBounds::new(&activity.native.observed_until, &page.observed_from).is_none()
        {
            return Ok(FocusPlan::Unavailable(Issue::SourceChanged));
        }
        let Some((original, parent)) = activity.established_request(&page.request.key) else {
            return Ok(FocusPlan::Unavailable(Issue::MissingNativeIdentity));
        };
        let (Some(statement), Some(_)) = (&original.statement_identity, &activity.native.epoch) else {
            return Ok(FocusPlan::Unavailable(Issue::MissingNativeIdentity));
        };
        if source.activity_receipt().is_some_and(|expected| *expected != parent.capture_ref()) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(page_statement) = page.statement_identity.as_ref() else {
            return Ok(FocusPlan::Unavailable(Issue::MissingNativeIdentity));
        };
        if original.scope != ActivityScopeBasis::RequestDatabase || page_statement != statement {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(participant) = ActivityRequestFocus::from_original(frame.activity_source(), original, parent)? else {
            return Ok(FocusPlan::Unavailable(Issue::MissingNativeIdentity));
        };
        let focus = Self {
            participant,
            page: reference.clone(),
            address: page.observed_address.ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            task: task.clone(),
            target: page.target.clone().ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            original_observed_until: page.observed_until.clone(),
        };
        if !focus.matches_page(source, page, reference) || !focus.matches_activity_frame(frame) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(FocusPlan::Ready(Box::new(focus)))
    }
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
        frame: &impl PageActivityFrame<RequestPoint<N, L>>,
    ) -> Result<FocusPlan<Self>> {
        if let Err(issue) = Self::eligibility(source, page, original) {
            return Ok(FocusPlan::Unavailable(issue));
        }
        let activity = frame.page_activity();
        let participant = original.participant();
        if !activity.context.partition.is_qualified_for(&activity.context.target)
            || activity
                .references
                .values()
                .next()
                .is_some_and(|receipt| receipt.capture_ref() != participant.parent.capture_ref())
            || activity.context.target != participant.target
            || activity.context.partition != participant.partition
            || activity.source != participant.source
            || activity.native.epoch.as_ref() != Some(&participant.epoch)
            || activity.native.database_writable != participant.database_writable
            || activity.native.at != participant.original_observed_at
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let requests = activity.index.by_key();
        let key = &participant.original.key;
        let Some(&waiter) = requests.get(key) else {
            return if activity.read_complete {
                Err(culprit_model::locate_error!(invalid()))
            } else {
                Ok(FocusPlan::Unavailable(Issue::EvidenceUnavailable))
            };
        };
        if !activity
            .references
            .get(key)
            .is_some_and(|receipt| original.matches_parent(frame.activity_source(), waiter, receipt))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let candidates = PageWaitWriterRequest::select(
            key,
            participant.original.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice()),
            requests.iter().filter_map(|(key, &row)| Some((row, *activity.references.get(key)?))),
        );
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

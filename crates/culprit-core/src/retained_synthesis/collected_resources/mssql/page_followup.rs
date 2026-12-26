//! A missing warehouse body preserves the original question and the native source state.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, SourceOutcome};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::{ActivityObservation, NativeDataset};
use culprit_model::{Roster, error_detail::DeliveryProblem, locate_error};
use culprit_mssql::request_work::page_waits::{
    focus::{self, PageFollowup},
    report::{
        holders::{PageTaskHolderReport, explain_task_holders},
        writers::{PageWaitWriterReport, explain_writers},
    },
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::NativeReadContext;

fn selected(
    capture: &EvidenceCapture,
    dataset: MssqlDataset,
) -> Result<(NativeReadContext, PageFollowup<'_, ActivityObservation>, SourceOutcome)> {
    let input = CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(dataset)))?;
    let (context, answer) = focus::recorded_followup(capture.source(), input.single_row()?)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok((context, answer, input.outcome()?))
}

pub fn page_task_holders_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<PageTaskHolderReport>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    page_task_holders(capture)
}

pub fn page_task_holders(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<PageTaskHolderReport>> {
    let (context, PageFollowup::Holders { focus, observation }, outcome) =
        selected(capture, MssqlDataset::PageTaskHolders)?
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    let report = explain_task_holders(focus, &context, observation, Some(&outcome))?;
    Ok(capture.with_report(report))
}

pub fn page_wait_writers(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<PageWaitWriterReport>> {
    let (context, PageFollowup::Writers { focus, observation }, outcome) =
        selected(capture, MssqlDataset::PageWaitWriters)?
    else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    let owner = roster.require(&context.target.engine())?;
    let report = explain_writers(focus, &context, observation, Some(&outcome), owner)?;
    Ok(capture.with_report(report))
}

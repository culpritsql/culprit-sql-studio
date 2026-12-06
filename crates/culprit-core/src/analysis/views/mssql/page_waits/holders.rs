//! Bind validated page-task-holder observations to the owner's pure holder report renderer.
use crate::{SourceOutcome, SourceState, page_wait_report::PageTaskHolderReport, telemetry::*};
use culprit_model::{Error, Result, locate_error, t};
use culprit_mssql::request_work::page_waits::report::holders::render_report;

pub fn explain_task_holders(
    focus: &PageTaskHolderFocus,
    context: &NativeReadContext,
    observation: Option<&PageTaskHolderObservation>,
    source: Option<&SourceOutcome>,
) -> Result<PageTaskHolderReport> {
    if !focus.is_valid()
        || !context.has_qualified_local_owner()
        || context.target != focus.participant.target
        || context.partition != focus.participant.partition
        || context.database_writable != focus.participant.database_writable
        || source.is_some_and(|source| {
            !matches!(&focus.page.native_key,
            NativeRecordIdentity::Operational { source: expected, .. } if **expected == *source.source)
        })
        || observation.is_some_and(|row| !focus.accepts_observation(context, row))
        || observation.is_some()
            && source.is_some_and(|source| {
                matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable)
            })
    {
        return Err(locate_error!(Error::invalid(t!("view.page_holders.invalid"))));
    }
    Ok(render_report(focus.page.clone(), focus.key()?, observation, source))
}

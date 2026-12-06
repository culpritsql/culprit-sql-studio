//! Bind page-wait observations and original Activity receipts to the owner's pure page-wait interpreter.
use std::collections::BTreeSet;

use crate::{
    PageWaitActivityEvidence, PageWaitBlockingParticipation, PageWaitReport, SourceOutcome,
    page_wait_blocking_participation,
    page_wait_report::{PageWaitRecordedIncident, PageWaitRecordedRequest},
    telemetry::{
        ActivityEvidence, ActivityFrameEvidence, ActivityFrameRow, DefinitionPayload, PageWaitObservation,
        SourceObservation,
    },
};
use culprit_model::{Result, locate_error};
use culprit_mssql::request_work::page_waits::report::{self as owner, explain_observations};

mod holders;
pub use holders::explain_task_holders;
mod writers;
pub use writers::explain_writers;

/// Native scans and authenticated readback call the same pure explanation over their original bounded rows.
/// Source availability is independent from the ability to retrieve those rows, including an empty population.
pub fn explain(
    observations: &[&PageWaitObservation],
    source: Option<&SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'_>>,
    engine: crate::EngineAccess,
) -> Result<PageWaitReport> {
    if let Some(activity) = activity {
        activity.validate()?;
        engine.require_owner(activity.frame().source().target.engine())?;
    }
    let grammar = engine.grammar();
    let collect_refused = matches!(activity, Some(PageWaitActivityEvidence::Tasks { .. }));
    explain_observations(
        observations,
        source,
        || {
            let incident = activity.map(|activity| recorded_incident(activity, grammar)).transpose()?.flatten();
            let refused = if collect_refused {
                ActivityEvidence::observed_session_generation_refusals_for_profile(
                    observations.iter().map(|page| &page.request),
                    crate::engines::native_policy::mssql(),
                )?
            } else {
                BTreeSet::new()
            };
            Ok((incident, refused))
        },
        |observation, refused_generations| {
            let blocking = match activity {
                Some(PageWaitActivityEvidence::Focused { source, original, frame }) => {
                    page_wait_blocking_participation(source, observation, original, frame)?
                }
                Some(PageWaitActivityEvidence::Tasks { .. }) => PageWaitBlockingParticipation::task_unresolved(),
                None => PageWaitBlockingParticipation::unavailable(),
            };
            let recorded = activity
                .filter(|_| !refused_generations.contains(&observation.request.key.session))
                .map(|activity| {
                    activity
                        .recorded_task_request(observation)?
                        .map(|row| recorded_request(activity.frame(), row, grammar))
                        .transpose()
                })
                .transpose()?
                .flatten();
            Ok((blocking, recorded))
        },
    )
}

fn recorded_incident(
    activity: PageWaitActivityEvidence<'_>,
    grammar: &crate::dialect::GrammarProfile,
) -> Result<Option<PageWaitRecordedIncident>> {
    let PageWaitActivityEvidence::Focused { source, .. } = activity else { return Ok(None) };
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
        ..
    } = &source.observation
    else {
        return Ok(None);
    };
    let Some(row) = activity.recorded_original()? else { return Ok(None) };
    let PageWaitRecordedRequest { original, observed_at, request, sql, client } =
        recorded_request(activity.frame(), row, grammar)?;
    Ok(Some(PageWaitRecordedIncident {
        original,
        observed_at,
        request,
        resource: result.focus.resource.clone(),
        sql,
        client,
    }))
}

fn recorded_request(
    frame: &ActivityFrameEvidence<'_>,
    row: ActivityFrameRow<'_>,
    grammar: &crate::dialect::GrammarProfile,
) -> Result<PageWaitRecordedRequest> {
    // The evidence owner selected this actual canonical row. Neither a focus copy nor a later requester lends SQL.
    let original = row.reference.ok_or_else(|| locate_error!(owner::invalid()))?.clone();
    let sql = match &row.observation.statement {
        DefinitionPayload::Available { text, .. } => DefinitionPayload::sql_with_grammar(text, grammar),
        unavailable @ DefinitionPayload::Unavailable { .. } => unavailable.clone(),
    };
    Ok(PageWaitRecordedRequest {
        original,
        observed_at: frame.native().at.clone(),
        request: row.observation.key.clone(),
        sql,
        client: row.observation.client.clone(),
    })
}

#[cfg(test)]
pub(crate) mod tests;

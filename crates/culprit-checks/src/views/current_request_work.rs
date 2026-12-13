//! One original request and its native measurements. No later statement may supply missing SQL.
use culprit_check_kit::request_work::RequestWorkDetails;
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::{
    NativeReadContext,
    reports::current_request_work_report::CurrentRequestWorkEntry,
    request_work::{RequestWorkEvidence, RequestWorkPoint},
};

pub fn entry(
    context: &NativeReadContext,
    work: &impl RequestWorkEvidence,
    observation_key: String,
    details: RequestWorkDetails,
) -> Result<CurrentRequestWorkEntry> {
    let point = RequestWorkPoint::for_database(context, work)
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.current_request_work.invalid"))))?;
    let title =
        details.title.unwrap_or_else(|| t!("view.current_request_work.entry.title", session = &point.actor.session.id));
    Ok(CurrentRequestWorkEntry {
        observation_key,
        observed_at: point.observed_at.to_owned(),
        actor: point.actor.clone(),
        database: point.database.to_owned(),
        scope: point.scope,
        statement_identity: point.statement_identity.clone(),
        statement: point.statement.clone(),
        title,
        explanation: details.explanation,
        metrics: details.metrics,
        investigation: details.investigation,
        verify: details.verify,
    })
}

//! Explain SQL Server's follow-up answers from reopened captures and verified receipts.

use super::{
    MssqlAnswer, followups::LendsFollowups, prerequisite::MssqlPrerequisite, relational_input::RelationalInputSelection,
};
use crate::{
    activity::session_context::MssqlSessionContext,
    facts::{
        MssqlFact,
        snapshot::{OwnRow, OwnSource},
    },
};
use culprit_model::{Error, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityLock, RequestPoint, RequestSession},
    derived_diagnosis::explanation::IncidentExplanation,
    own_explanations::{ExplainsAnswers, Reopened, ReopenedCapture as _, ReportsCachedPlans},
    own_followups::FollowupRecord as _,
    own_rows::{HostSource, Lends},
};
mod rows;
use rows::AnswerRows;

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

fn verified_rows<'r, Host>(result: Host::Original<'r>) -> Result<AnswerRows<'r, Host::Capture>>
where
    Host: ReportsCachedPlans,
    Host::Capture: OwnSource,
{
    let entries = result
        .rows()?
        .into_iter()
        .map(|(receipt, record)| {
            let row = Host::operational_row(record).ok_or_else(|| locate_error!(invalid()))?;
            Ok((receipt, row))
        })
        .collect::<Result<Vec<_>>>()?;
    AnswerRows::checked(result.source(), entries, result.is_complete())
}

fn row_of<'r, Host, Own, T: 'r>(
    result: Host::Original<'r>,
    reference: &DiagnosticEvidenceRef,
    select: impl FnOnce(&'r Own) -> Option<&'r T>,
) -> Result<Option<&'r T>>
where
    Host: ReportsCachedPlans,
    Host::Capture: HostSource,
    <Host::Capture as HostSource>::Row: Lends<Own>,
    Own: 'r,
{
    let Some(record) = result.record(reference)? else { return Ok(None) };
    Host::operational_row(record)
        .and_then(Lends::lend)
        .and_then(select)
        .map(Some)
        .ok_or_else(|| locate_error!(invalid()))
}

fn own_fact_of<'r, Host, Own: 'r>(
    result: Host::Original<'r>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<&'r Own>>
where
    Host: ReportsCachedPlans,
    Host::Fact: Lends<Own>,
{
    let Some(record) = result.record(reference)? else { return Ok(None) };
    record.own_fact().and_then(Lends::lend).map(Some).ok_or_else(|| locate_error!(invalid()))
}

fn while_readable<'r, Record>(
    record: impl Fn(&DiagnosticEvidenceRef) -> Result<Option<Record>>,
    rows: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
    explain: impl FnOnce() -> IncidentExplanation,
) -> Result<IncidentExplanation> {
    for row in rows {
        if record(row)?.is_none() {
            return Ok(IncidentExplanation::default());
        }
    }
    Ok(explain())
}

impl<Host, N, L: ActivityLock, Source, Row> ExplainsAnswers<Host> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    Host: ReportsCachedPlans<Capture = Source> + LendsFollowups<Self, N, L>,
    Source: OwnSource<Row = Row>,
    Row: OwnRow<Source = Source, Session = N, Lock = L>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    fn explain(
        answer: &MssqlAnswer,
        reopened: &Reopened<'_, Host, MssqlPrerequisite<RequestPoint<N, L>>, MssqlAnswer>,
    ) -> Result<IncidentExplanation> {
        let (result, roster) = (reopened.read, reopened.roster);
        let record = |reference: &DiagnosticEvidenceRef| result.record(reference);
        match answer {
            MssqlAnswer::TemporaryResources(answer) => {
                let report = verified_rows::<Host>(result)?.task_space(roster)?;
                answer.explained_from(report, |row| row_of::<Host, Self, _>(result, row, Self::task_space))
            }
            MssqlAnswer::QueryCompilation(answer) => verified_rows::<Host>(result)?.compilation(answer, roster, record),
            MssqlAnswer::RecentCompilations(answer) => {
                while_readable(record, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::LogRate(answer) => {
                while_readable(record, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::WorkerStarvation(answer) => row_of::<Host, Self, _>(result, &answer.point, |fact| {
                if let Self::MssqlWorkerStarvation(point) = fact { Some(point.as_ref()) } else { None }
            })?
            .map_or_else(|| Ok(IncidentExplanation::default()), |point| answer.retained_explanation(point)),
            MssqlAnswer::RelationalInputs(answer) => {
                let RelationalInputSelection::Observed { observation, .. } = &answer.selection else {
                    return Ok(IncidentExplanation::default());
                };
                let Some(record) = result.record(observation)? else {
                    return Ok(IncidentExplanation::default());
                };
                Host::with_cached_plan(result.source(), record, roster, |reopened_plan| {
                    answer.explain_cached_fact(
                        result.source(),
                        reopened_plan.fact.and_then(Lends::lend),
                        reopened_plan.view,
                        reopened_plan.limitations,
                    )
                })
            }
            MssqlAnswer::CurrentExecutionProfile(answer) => {
                row_of::<Host, Self, _>(result, &answer.observation, |fact| {
                    if let Self::MssqlCurrentExecutionProfile(point) = fact { Some(point.as_ref()) } else { None }
                })?
                .map_or_else(|| Ok(IncidentExplanation::default()), |point| answer.retained_explanation(point))
            }
            MssqlAnswer::OutputGrantRetention(answer) => {
                verified_rows::<Host>(result)?.output_grant(reopened.proof, answer, roster)
            }
            MssqlAnswer::StatementDefinitions(answer) => {
                answer.explained_from(|row| own_fact_of::<Host, Self>(result, row))
            }
        }
    }
}

#[cfg(test)]
mod tests;

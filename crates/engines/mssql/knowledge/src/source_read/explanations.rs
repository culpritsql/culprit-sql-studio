//! Explain SQL Server's follow-up answers from reopened captures and verified receipts.

use super::{
    MssqlAnswer,
    followups::LendsFollowups,
    output_grant::OutputGrantRetentionAnswer,
    prerequisite::MssqlPrerequisite,
    query_compilation::{QueryCompilationAnswer, QueryCompilationSelection},
    relational_input::RelationalInputSelection,
    temporary::TemporaryResourceAnswer,
};
use crate::{
    activity::session_context::MssqlSessionContext,
    dataset::MssqlDataset,
    facts::{MssqlFact, snapshot::SnapshotSample as _},
    read_sources::query_store::QUERY_COMPILATION,
    request_work::task_space::report as task_space_report,
};
use culprit_model::{
    Error, Result, Roster, SourceOutcome, StateSourceCoverage, coverage::read_outcome, engine_access::EngineAccess,
    error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticEvidenceRef,
    activity::{ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::{CapturedPopulation as _, HeaderSource as _},
    derived_diagnosis::explanation::IncidentExplanation,
    own_explanations::{ExplainsAnswers, Reopened, ReopenedCapture as _, ReportsCachedPlans},
    own_followups::FollowupRecord as _,
    own_rows::{HostRow, HostSource, Lends, LendsMut, StoredRow as _},
};

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

fn sole_coverage<Source: HostSource>(source: &Source) -> Result<&StateSourceCoverage> {
    let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
    if !header.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let [coverage] = header.sources.as_slice() else {
        return Err(locate_error!(invalid()));
    };
    Ok(coverage)
}

type VerifiedEntry<'r, Host> =
    (DiagnosticEvidenceRef, &'r <<Host as culprit_protocol::own_followups::FollowupHost>::Capture as HostSource>::Row);

fn verified_entries<'r, Host>(result: Host::Original<'r>) -> Result<Vec<VerifiedEntry<'r, Host>>>
where
    Host: ReportsCachedPlans,
    Host::Capture: HostSource,
{
    let source = result.source();
    let entries = result
        .rows()?
        .into_iter()
        .map(|(receipt, record)| {
            let row = Host::operational_row(record).ok_or_else(|| locate_error!(invalid()))?;
            Ok((receipt, row))
        })
        .collect::<Result<Vec<_>>>()?;
    source.validate_population(entries.iter().map(|(_, row)| *row), result.is_complete())?;
    Ok(entries)
}

fn verified_observations<'r, Host>(
    result: Host::Original<'r>,
    name: &str,
) -> Result<(SourceOutcome, Vec<&'r <Host::Capture as HostSource>::Row>)>
where
    Host: ReportsCachedPlans,
    Host::Capture: HostSource,
{
    let source = result.source();
    let header = source.operational_header().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let coverage = header.sources.iter().find(|entry| entry.source == name).ok_or_else(|| locate_error!(invalid()))?;
    let entries = verified_entries::<Host>(result)?;
    let matching = entries.iter().filter(|(_, row)| row.sample().source.as_str() == name).count();
    let outcome = read_outcome(coverage, matching, result.is_complete())?;
    Ok((outcome, entries.into_iter().map(|(_, row)| row).collect()))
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

fn while_readable<'r, Host: ReportsCachedPlans>(
    result: Host::Original<'_>,
    rows: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
    explain: impl FnOnce() -> IncidentExplanation,
) -> Result<IncidentExplanation> {
    for row in rows {
        if result.record(row)?.is_none() {
            return Ok(IncidentExplanation::default());
        }
    }
    Ok(explain())
}

impl<Host, N, L: ActivityLock, Source, Row> ExplainsAnswers<Host> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    Host: ReportsCachedPlans<Capture = Source> + LendsFollowups<Self, N, L>,
    Source: HostSource<Row = Row, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<Self>,
    Row: HostRow<Source = Source, Session = N, Lock = L> + Lends<Self> + LendsMut<Self>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    fn explain(
        answer: &MssqlAnswer,
        reopened: &Reopened<'_, Host, MssqlPrerequisite<RequestPoint<N, L>>, MssqlAnswer>,
    ) -> Result<IncidentExplanation> {
        let (result, roster) = (reopened.read, reopened.roster);
        match answer {
            MssqlAnswer::TemporaryResources(answer) => Self::explain_temporary::<Host>(result, answer, roster),
            MssqlAnswer::QueryCompilation(answer) => Self::explain_query_compilation::<Host>(result, answer, roster),
            MssqlAnswer::RecentCompilations(answer) => {
                while_readable::<Host>(result, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::LogRate(answer) => {
                while_readable::<Host>(result, answer.result_rows(), || answer.retained_explanation())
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
                Self::explain_output_grant::<Host>(reopened.proof, result, answer, roster)
            }
            MssqlAnswer::StatementDefinitions(answer) => {
                answer.explained_from(|row| own_fact_of::<Host, Self>(result, row))
            }
        }
    }
}

impl<N, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    fn explain_temporary<Host>(
        result: Host::Original<'_>,
        answer: &TemporaryResourceAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation>
    where
        Host: ReportsCachedPlans<Capture = Source> + LendsFollowups<Self, N, L>,
        Source: HostSource<Row = Row, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<Self>,
        Row: HostRow<Source = Source, Session = N, Lock = L> + Lends<Self> + LendsMut<Self>,
    {
        let source = result.source();
        let (target, _) = source.target_partition();
        if !matches!(target, CollectionTarget::Database(db) if db.engine == crate::ID) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let owner = roster.require(&target.engine())?;
        EngineAccess::admitted(owner).require_owner(&crate::ID)?;
        let header = source.operational_header().ok_or_else(|| locate_error!(invalid()))?;
        if header.dataset != DatasetFields::Native(MssqlDataset::TaskSpace.into()) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        let coverage = sole_coverage(source)?;
        let entries = verified_entries::<Host>(result)?;
        let tasks = entries
            .iter()
            .map(|(_, row)| row.native_fact().and_then(Self::task_space).ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<Vec<_>>>()?;
        let outcome = read_outcome(coverage, tasks.len(), result.is_complete())?;
        let context = source.operational_context()?;
        let report = task_space_report::explain_capture(&tasks, &outcome, &context)?;
        answer.explained_from(report, |row| row_of::<Host, Self, _>(result, row, Self::task_space))
    }

    fn explain_query_compilation<Host>(
        result: Host::Original<'_>,
        answer: &QueryCompilationAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation>
    where
        Host: ReportsCachedPlans<Capture = Source> + LendsFollowups<Self, N, L>,
        Source: HostSource<Row = Row, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<Self>,
        Row: HostRow<Source = Source, Session = N, Lock = L> + Lends<Self> + LendsMut<Self>,
    {
        let (outcome, observations) = verified_observations::<Host>(result, QUERY_COMPILATION.id)?;
        let context = result.source().operational_context()?;
        let engine = EngineAccess::admitted(roster.require(&context.target.engine())?);
        let selected_present = match &answer.selection {
            QueryCompilationSelection::Observed { observation, .. } => result.record(observation)?.is_some(),
            _ => true,
        };
        answer.explain_reopened(&context, &observations, &outcome, selected_present, engine)
    }

    fn explain_output_grant<Host>(
        proof: &MssqlPrerequisite<RequestPoint<N, L>>,
        result: Host::Original<'_>,
        answer: &OutputGrantRetentionAnswer,
        roster: &Roster,
    ) -> Result<IncidentExplanation>
    where
        Host: ReportsCachedPlans<Capture = Source> + LendsFollowups<Self, N, L>,
        Source: HostSource<Row = Row, NativeDataset: From<MssqlDataset> + PartialEq + Copy> + Lends<Self>,
        Row: HostRow<Source = Source, Session = N, Lock = L> + Lends<Self> + LendsMut<Self>,
    {
        let source = result.source();
        let coverage = sole_coverage(source)?;
        let entries = verified_entries::<Host>(result)?;
        answer.explain_reopened(proof, source, coverage, result.is_complete(), &entries, roster)
    }
}

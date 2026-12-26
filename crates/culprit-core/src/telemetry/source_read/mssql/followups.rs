//! When SQL Server's questions are due, and what justifies them.
use super::MssqlPrerequisite;
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::DiagnosticOriginalRow;
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, Result,
    TelemetryRecord, invalid,
};
use culprit_model::locate_error;
use culprit_mssql::{
    diagnostic_report::MssqlDiagnosticReport,
    diagnostic_signal::MssqlDiagnosticSignal,
    operations::transactions::MssqlCleanupHorizon,
    query_store::{compilation::MssqlQueryCompilation, failure},
    request_work::participant::MssqlRequestFocus,
    source_read::{current_work::CurrentWorkSelection, prerequisite::selection::ReadTrigger, questions_about},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    CollectionTarget, LocalResourceReadScope,
    own_focus::AskingIncident,
    own_followups::{
        CauseQuestions, FollowupCapture, FollowupCause, FollowupIncident, FollowupRecord, FoundRequest, Nomination,
        OwnFollowups,
    },
    own_rows::Lends,
    source_observation::CollectionSource,
    source_read::FollowupOrigin,
};

type Found<'a> = (FoundRequest<'a, crate::telemetry::ActivityObservation>, CurrentWorkSelection<'a>);

pub(super) fn own_fact(record: &TelemetryRecord) -> Option<&MssqlFact> {
    record.own_fact()?.lend()
}

pub(super) fn compilation(fact: &MssqlFact) -> Option<&MssqlQueryCompilation> {
    if let MssqlFact::MssqlQueryCompilation(point) = fact { Some(point) } else { None }
}

pub(super) fn cleanup(fact: &MssqlFact) -> Option<&MssqlCleanupHorizon> {
    if let MssqlFact::MssqlCleanupHorizon(horizon) = fact { Some(horizon) } else { None }
}

/// What the incident found out so far that one of SQL Server's questions can start from.
fn trigger(incident: &DiagnosticEpisode) -> Option<ReadTrigger<'_>> {
    if let Some(cause) = incident.cause() {
        return ReadTrigger::from_cause(cause);
    }
    if let Some(condition) = incident.own_condition() {
        return ReadTrigger::from_original(condition.lend()?);
    }
    let wait: &MssqlDiagnosticSignal = AskingIncident::<_, _, MssqlDiagnosticReport>::own_signal(incident)?;
    match AskingIncident::<_, MssqlDiagnosticSignal, _>::own_answer(incident) {
        Some(MssqlDiagnosticReport::CompilationAdmission { report }) => ReadTrigger::from_wait(wait, Some(report)),
        None if incident.is_unanswered() => ReadTrigger::from_wait(wait, None),
        _ => None,
    }
}

/// The request in this row of its counters, if the row says enough for the question.
fn selected_work<'a>(
    question: MssqlQuestion,
    source: &'a CollectionDescription,
    record: &'a TelemetryRecord,
) -> Result<Option<Found<'a>>> {
    let Some(point) = own_fact(record).and_then(MssqlFact::current_request_work) else { return Ok(None) };
    let Some(found) = source.found_request(record)? else { return Ok(None) };
    let selection = CurrentWorkSelection::from_plan(question, found.read_until, &point.work.current_plan)?;
    Ok(selection.map(|selection| (found, selection)))
}

/// A request that has run for long, from the row that shows what it's at work on.
fn work_proof(
    question: MssqlQuestion,
    incident: &DiagnosticEpisode,
    source: &CollectionDescription,
    (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
) -> Result<Option<Nomination<MssqlPrerequisite>>> {
    let Some((found, selection)) = selected_work(question, source, &row.record)? else { return Ok(None) };
    let request = found.request;
    if !FollowupIncident::is_about(incident, request) || request.partition.native_epoch().is_none() {
        return Err(locate_error!(invalid()));
    }
    reference.validate_export(source, row)?;
    let scope = AskingIncident::<_, MssqlDiagnosticSignal, MssqlDiagnosticReport>::scope(incident);
    Ok(Some(Nomination {
        basis: request.parent.clone(),
        target: scope.target.clone(),
        proof: MssqlPrerequisite::from_selected_work(reference, request, selection),
    }))
}

/// The row in which a poll saw a request wait for its client, if that request can still be named.
fn client_proof(
    incident: &DiagnosticEpisode,
    source: &CollectionDescription,
    row: (&DiagnosticEvidenceRef, &ExportedRecord),
) -> Result<Option<Nomination<MssqlPrerequisite>>> {
    let request = incident.request_in(source, row)?;
    let Some(request) = request.filter(MssqlRequestFocus::waits_for_its_client) else { return Ok(None) };
    let found = Nomination::of_request(request, |request| MssqlPrerequisite::ObservedClientOutputWait { request });
    let justified = trigger(incident).is_some_and(|trigger| trigger.accepts(&found.proof));
    justified.then_some(Some(found)).ok_or_else(|| locate_error!(invalid()))
}

impl OwnFollowups<IncidentJournal> for MssqlFact {
    type Proof = MssqlPrerequisite;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<MssqlQuestion> {
        questions_about(cause)
    }

    fn nominate(question: MssqlQuestion, incident: &DiagnosticEpisode) -> Option<MssqlPrerequisite> {
        trigger(incident)?.nominate(question)
    }

    fn origin(question: MssqlQuestion, incident: &DiagnosticEpisode) -> Option<FollowupOrigin<'_>> {
        trigger(incident)?.followup(question)
    }

    fn from_input(
        question: MssqlQuestion,
        origin: FollowupOrigin<'_>,
        incident: &DiagnosticEpisode,
        source: &CollectionDescription,
        row: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MssqlPrerequisite>>> {
        match origin {
            FollowupOrigin::Report(_) => work_proof(question, incident, source, row),
            FollowupOrigin::First => client_proof(incident, source, row),
            FollowupOrigin::Continuation => Err(locate_error!(invalid())),
        }
    }

    fn asked(proof: &MssqlPrerequisite) -> MssqlQuestion {
        proof.question()
    }

    fn matches_original(
        proof: &MssqlPrerequisite,
        (basis, target): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        if let Some(original) = record.activity() {
            return proof.matches_activity(source, original, target, basis);
        }
        if let Some(runs) = record.runs() {
            let engine = source.target_partition().0.engine();
            let failure = failure::from_runtime(&engine, source.source_name(), runs);
            return source.incident_history().is_some()
                && failure.is_some_and(|failure| proof.matches_failure(&failure));
        }
        let boundary = own_fact(record).and_then(cleanup).and_then(|horizon| horizon.oldest_confirmed.as_deref());
        let condition = source.own_condition(record);
        condition
            .as_ref()
            .and_then(Lends::lend)
            .is_some_and(|condition| proof.matches_original_condition(condition, boundary))
    }

    fn matches_input(
        proof: &MssqlPrerequisite,
        (basis, original_source, original): (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let Some(actor) = original.activity() else { return false };
        if let MssqlPrerequisite::CompilationAdmission { observation } = proof {
            let asked: Option<&MssqlFact> = source.lend();
            let (Some(MssqlFact::FocusedCompilationAdmissionScope { result }), Ok(context)) =
                (asked, original_source.read_context())
            else {
                return false;
            };
            return LocalResourceReadScope::from_context(&context).is_ok()
                && result.matches_original_request(original_source.source_name(), &context, actor)
                && source.answers_about(observation, rows);
        }
        let [row] = rows else { return false };
        let Ok(Some(found)) = source.found_request(row.record) else { return false };
        found.request.matches_parent(original_source, actor, basis) && Self::nominated_by(proof, source, row)
    }

    fn nominated_by(
        proof: &MssqlPrerequisite,
        source: &CollectionDescription,
        row: &DiagnosticOriginalRow<'_>,
    ) -> bool {
        let Ok(Some((found, selection))) = selected_work(proof.question(), source, row.record) else { return false };
        *proof == MssqlPrerequisite::from_selected_work(row.reference, found.request, selection)
            && row.reference.validate_canonical_record(source, row.record).is_ok()
    }

    fn fits_incident(proof: &MssqlPrerequisite, basis: &DiagnosticEvidenceRef, incident: &DiagnosticEpisode) -> bool {
        let request = proof.recorded_execution_request();
        proof.matches_episode_basis(basis, incident.first())
            && request.is_none_or(|request| FollowupIncident::is_about(incident, request))
            && trigger(incident).is_some_and(|trigger| trigger.accepts(proof))
    }

    fn matches_scope(_: &MssqlPrerequisite, _: &EngineFact) -> bool {
        false
    }

    /// The rows of the query by its number, and any that isn't about a query, so that the answer refuses it.
    fn keeps(proof: &MssqlPrerequisite, record: &TelemetryRecord) -> bool {
        let compiled = own_fact(record).and_then(compilation);
        proof.result_query().zip(compiled).is_none_or(|(query, compiled)| compiled.identity.query_id == query.query_id)
    }
}

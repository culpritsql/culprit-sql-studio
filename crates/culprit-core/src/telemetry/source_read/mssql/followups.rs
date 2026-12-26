//! When SQL Server's questions are due, and what justifies them.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, Result, invalid,
};
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticSignal};
use culprit_model::waits::WaitMechanism;
use culprit_mssql::source_read::from_observed_wait;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
    own_followups::{Nomination, OwnFollowups},
    source_read::FollowupOrigin,
};

impl OwnFollowups<IncidentJournal> for MssqlFact {
    type Proof = MssqlPrerequisite;

    fn awaited(episode: &DiagnosticEpisode) -> Option<MssqlQuestion> {
        let DiagnosticSignal::ClientResultOutput { .. } = &episode.signal else { return None };
        let output = WaitMechanism::ClientResultOutput;
        from_observed_wait(output.class(), Some(output))
    }

    fn nominate(question: MssqlQuestion, episode: &DiagnosticEpisode) -> Option<MssqlPrerequisite> {
        episode.mssql_read_trigger()?.nominate(question)
    }

    fn origin(question: MssqlQuestion, episode: &DiagnosticEpisode) -> Option<FollowupOrigin<'_>> {
        episode.mssql_read_trigger()?.followup(question)
    }

    fn from_input(
        question: MssqlQuestion,
        origin: FollowupOrigin<'_>,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        row: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MssqlPrerequisite>>> {
        match origin {
            FollowupOrigin::Report(_) => episode.current_work_proof(question, source, row),
            FollowupOrigin::First => episode.output_wait_proof(source, row),
            FollowupOrigin::Continuation => Err(culprit_model::locate_error!(invalid())),
        }
    }

    fn asked(proof: &MssqlPrerequisite) -> MssqlQuestion {
        proof.question()
    }

    fn original_context(proof: &MssqlPrerequisite, original: &CollectionDescription) -> Result<NativeReadContext> {
        match proof {
            MssqlPrerequisite::ObservedQueryHistoryFailure { .. }
            | MssqlPrerequisite::ObservedWorkerQueue
            | MssqlPrerequisite::ObservedStatements { .. } => original.source_read_context(),
            MssqlPrerequisite::ObservedCleanupBoundary { .. } => original.snapshot_read_context(),
            _ => original.activity_read_context(),
        }
    }

    fn matches_original(
        proof: &MssqlPrerequisite,
        original: (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        source.has_mssql_original(proof, original, record)
    }

    fn matches_input(
        proof: &MssqlPrerequisite,
        original: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        source.has_mssql_input(proof, original, rows)
    }

    fn fits_incident(proof: &MssqlPrerequisite, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        let request = proof.recorded_execution_request();
        proof.matches_episode_basis(basis, &episode.first)
            && request.is_none_or(|request| episode.matches_recorded_request_origin(request))
            && episode.mssql_read_trigger().is_some_and(|trigger| trigger.accepts(proof))
    }

    fn matches_scope(_: &MssqlPrerequisite, _: &EngineFact) -> bool {
        false
    }

    fn keeps(proof: &MssqlPrerequisite, record: &TelemetryRecord) -> bool {
        proof.result_query().is_none_or(|query| record.is_compilation_candidate(query))
    }
}

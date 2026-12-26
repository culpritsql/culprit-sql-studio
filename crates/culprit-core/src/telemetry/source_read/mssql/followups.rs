//! When SQL Server's questions are due, and what justifies them.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, Result,
    SourceReadStages, invalid,
};
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticSignal, EngineSignal};
use culprit_model::waits::WaitMechanism;
use culprit_mssql::{facts::MssqlFact, source_read::from_observed_wait};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
    own_followups::{Nomination, OwnFollowups, OwnProof},
    source_read::FollowupOrigin,
};

impl OwnFollowups<IncidentJournal> for MssqlFact<(), (), ()> {
    type Proof = MssqlPrerequisite;

    fn awaited(episode: &DiagnosticEpisode) -> Option<MssqlQuestion> {
        match &episode.signal {
            DiagnosticSignal::ClientResultOutput { .. } => {
                let output = WaitMechanism::ClientResultOutput;
                from_observed_wait(output.class(), Some(output))
            }
            DiagnosticSignal::Engine(EngineSignal::Mssql(signal)) => signal.unenrolled_wait_question(),
            _ => None,
        }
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
}

impl OwnProof<IncidentJournal> for MssqlPrerequisite {
    fn original_context(&self, original: &CollectionDescription) -> Result<NativeReadContext> {
        original.mssql_prerequisite_context(self)
    }

    fn matches_original(
        &self,
        original: (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        source.has_mssql_original(self, original, record)
    }

    fn matches_input(
        &self,
        original: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        source.has_mssql_input(self, original, rows)
    }

    fn fits_incident(&self, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        self.matches_episode_basis(basis, &episode.first)
            && self.recorded_execution_request().is_none_or(|request| episode.matches_recorded_request_origin(request))
            && episode.mssql_read_trigger().is_some_and(|trigger| trigger.accepts(self))
    }

    fn follows(&self, _: &SourceReadStages) -> bool {
        true
    }

    fn is_due(&self, _: &DiagnosticEpisode, _: u32) -> bool {
        true
    }

    fn matches_scope(&self, _: &crate::facts::EngineFact) -> bool {
        false
    }

    fn keeps(&self, record: &TelemetryRecord) -> bool {
        self.result_query().is_none_or(|query| record.is_compilation_candidate(query))
    }
}

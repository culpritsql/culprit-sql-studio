//! A result-output request can ask about its reservation; the answer never identifies a slow client or network cause.
use super::MssqlPrerequisite;
use crate::facts::MssqlFact;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::source_read::{VerifiedRead, invalid};
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, ExecutionGrantObservation, ExportedRecord,
    SourceReadFocus, SourceReadPrerequisite,
};
use culprit_model::error::Result;
use culprit_mssql::request_work::memory::MAX_REQUEST_MEMORY_OBSERVATIONS;
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    own_followups::{AnswerFact, Nomination},
};

impl SourceReadFocus {
    pub fn output_request(&self) -> Option<&ActivityRequestFocus> {
        let SourceReadPrerequisite::Mssql(proof) = &self.prerequisite else { return None };
        proof.output_wait_request().filter(|_| self.is_valid())
    }
}

impl DiagnosticEpisode {
    /// The row in which a poll saw a request wait for its client, if that request can still be named.
    pub(super) fn output_wait_proof(
        &self,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MssqlPrerequisite>>> {
        let request = self.request_from_activity_export(source, reference, row)?;
        let Some(request) = request.filter(RequestFocusPolicy::is_output_memory_focus) else { return Ok(None) };
        let found = Nomination::of_request(request, |request| MssqlPrerequisite::ObservedClientOutputWait { request });
        let justified = self.mssql_read_trigger().is_some_and(|trigger| trigger.accepts(&found.proof));
        justified.then_some(Some(found)).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}

pub(super) fn output_grant(read: VerifiedRead<'_>, proof: &MssqlPrerequisite) -> Result<OutputGrantRetentionAnswer> {
    let request = proof.output_wait_request().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let grants = grant_rows(&read)?;
    OutputGrantRetentionAnswer::from_grants(read.receipts, request, &grants)
}

pub(super) fn grant_rows<'a>(read: &VerifiedRead<'a>) -> Result<Vec<AnswerFact<'a, ExecutionGrantObservation>>> {
    read.facts_up_to(MAX_REQUEST_MEMORY_OBSERVATIONS, |fact| {
        if let MssqlFact::ExecutionGrant(grant) = fact { Some(&**grant) } else { None }
    })
}

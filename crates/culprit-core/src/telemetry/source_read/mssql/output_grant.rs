//! A result-output request can ask about its reservation; the answer never identifies a slow client or network cause.
use super::MssqlPrerequisite;
use crate::telemetry::NativeDataset;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, ExportedRecord, SnapshotDataset, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::{error::Result, waits::WaitMechanism};
use culprit_mssql::request_work::memory::MAX_REQUEST_MEMORY_OBSERVATIONS;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql::source_read::output_grant::{OutputGrantRetentionAnswer, OutputRequest};
use culprit_mssql::source_read::prerequisite::selection::ReadTrigger;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::source_read::ReadQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

impl DiagnosticEpisode {
    /// A shared result-output wait is evidence of delivery, not permission to inspect
    /// another engine's memory grants. Check the question owner before nomination.
    pub(in crate::telemetry::source_read) fn output_grant_question(&self) -> Option<SourceReadQuestion> {
        let output = WaitMechanism::ClientResultOutput;
        culprit_mssql::source_read::from_observed_wait(output.class(), Some(output))
            .map(SourceReadQuestion::Mssql)
            .filter(|question| question.admission_owner() == Some(self.scope.target.engine()))
    }
}

fn output_wait_context(request: &ActivityRequestFocus) -> OutputRequest<'_> {
    OutputRequest {
        receipt: &request.parent,
        origin: request.request_origin(),
        elapsed_ms: request.original.wait.as_ref().and_then(|wait| wait.elapsed_ms.as_deref()),
    }
}

impl SourceReadFocus {
    pub fn output_request(&self) -> Option<&ActivityRequestFocus> {
        if self.question != SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention) || !self.is_valid() {
            return None;
        }
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) = &self.prerequisite
        else {
            return None;
        };
        (request.parent == *self.basis && request.target == self.target).then_some(request)
    }
    /// The existing episode/request envelope owner validates the original native generations and row receipt.
    pub(in crate::telemetry::source_read) fn from_output_activity(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(trigger @ ReadTrigger::ClientOutput { .. }) = episode.mssql_read_trigger() else {
            return Ok(None);
        };
        if episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)).is_some()
            || reference != &episode.first
        {
            return Ok(None);
        }
        let Some(request) = episode.request_from_activity_export(source, reference, row)? else { return Ok(None) };
        if !request.is_output_memory_focus() {
            return Ok(None);
        }
        let prerequisite = MssqlPrerequisite::ObservedClientOutputWait { request: Box::new(request) };
        if !trigger.accepts(&prerequisite) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let focus = Self {
            basis: Box::new(reference.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
            prerequisite: SourceReadPrerequisite::Mssql(prerequisite),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }
}
impl SourceReadFocus {
    pub fn output_grant_answer(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<OutputGrantRetentionAnswer> {
        let request = self.output_request().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let result = self.snapshot_result(
            SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
            original_source,
            original,
            source,
            capture,
        )?;
        if result.snapshot.dataset != SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))
            || rows.len() != result.snapshot.records as usize
            || rows.len() > MAX_REQUEST_MEMORY_OBSERVATIONS
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut grants = Vec::with_capacity(rows.len());
        for (receipt, row) in rows {
            let original = result.point(receipt, row)?;
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ExecutionGrant(grant),
            )) = &original.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if !crate::telemetry::request_grant_fits_source(grant, source) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            grants.push((*receipt, grant.as_ref()));
        }
        OutputGrantRetentionAnswer::from_grants(
            output_wait_context(request),
            self.original_context(original_source)?,
            capture,
            result.context,
            result.snapshot.coverage_state()?,
            &grants,
            |request| request.wait.as_ref(),
        )
    }

    pub fn matches_output_grant_answer(&self, answer: &OutputGrantRetentionAnswer) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request })
            if request.output_memory_wait().is_some() && answer.matches_request(output_wait_context(request)))
    }
}

//! A result-output request can ask about its reservation; the answer never identifies a slow client or network cause.
use super::{MssqlAnswer, MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticSignal, ExportedRecord, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadAnswer,
    SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
};
use culprit_model::ObservationBounds;
use culprit_model::error::Result;
use culprit_model::i18n::ReportText;
use culprit_mssql::request_work::memory::MAX_REQUEST_MEMORY_OBSERVATIONS;
use culprit_mssql::request_work::memory::focus::GrantPoint;
use culprit_mssql::source_read::output_grant::{OutputGrantRetentionAnswer, output_wait_ms};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
        if episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)).is_some()
            || !matches!(&episode.signal, DiagnosticSignal::ClientResultOutput { statement_identity: Some(_), .. })
            || reference != &episode.first
        {
            return Ok(None);
        }
        let TelemetryRecord::Activity(original) = &row.record else { return Ok(None) };
        if reference.capture != row.capture
            || reference.batch_id != row.batch_id
            || reference.payload_sha256 != row.payload_sha256()?
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(request) = episode.original_request_focus(source, original, reference)? else { return Ok(None) };
        if !request.is_output_memory_focus() {
            return Ok(None);
        }
        let focus = Self {
            basis: Box::new(reference.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
            prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait {
                request: Box::new(request),
            }),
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
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let scope = SourceReadExecutionScope::from_context(self.question, &header.execution)?;
        if !self.matches_basis(original_source, original, &scope)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || source.observation.source_read_question() != Some(self.question)
            || header.focus_key != self.key()?
            || snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory)
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || rows.len() != snapshot.records as usize
            || rows.len() > MAX_REQUEST_MEMORY_OBSERVATIONS
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let point = GrantPoint::new(
            request.request_origin(),
            &header.execution.observed_from,
            &header.execution.observed_until,
            None,
        )
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let mut grants = Vec::with_capacity(rows.len());
        for (ordinal, (receipt, row)) in rows.iter().enumerate() {
            if receipt.capture_ref() != *capture || receipt.row_ordinal as usize != ordinal {
                return Err(culprit_model::locate_error!(invalid()));
            }
            let original = super::original_point(source, receipt, row)?;
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ExecutionGrant(grant),
            )) = &original.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if !crate::telemetry::request_grant_fits_source(grant, source) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            grants.push(grant.as_ref());
        }
        let subject = point.subject_index(grants.iter().copied())?;
        let peers = rows
            .iter()
            .enumerate()
            .filter(|(index, _)| Some(*index) != subject)
            .map(|(_, (receipt, _))| (*receipt).clone())
            .collect();
        let answer = OutputGrantRetentionAnswer {
            basis: self.basis.as_ref().clone(),
            basis_context: self.original_context(original_source)?,
            result: capture.clone(),
            result_context: header.execution.as_ref().clone(),
            source_state: snapshot.coverage_state()?,
            subject: subject.map(|index| rows[index].0.clone()),
            peers,
            original_wait_ms: request.original.wait.as_ref().and_then(|wait| wait.elapsed_ms.clone()),
            observed_output_wait_ms: subject
                .and_then(|index| {
                    output_wait_ms(grants[index].request.as_ref().and_then(|request| request.wait.as_ref()))
                })
                .map(str::to_owned),
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }

    pub fn matches_output_grant_answer(&self, answer: &OutputGrantRetentionAnswer) -> bool {
        matches!(&self.prerequisite,SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait {request})
            if request.output_memory_wait().is_some() && request.parent==answer.basis
                && request.target == answer.basis_context.target
                && request.partition == answer.basis_context.partition
                && request.database_writable == answer.basis_context.database_writable
                && ObservationBounds::new(&answer.basis_context.observed_from, &answer.basis_context.observed_until)
                    .is_some_and(|bounds| bounds.contains(&request.original_observed_at))
                && request.original.wait.as_ref().and_then(|wait|wait.elapsed_ms.as_ref())==answer.original_wait_ms.as_ref())
    }
}
impl DiagnosticEpisode {
    pub fn complete_output_grant_read(
        &self,
        intent: &DiagnosticInvestigationIntent,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if !self.is_valid()
            || !self.needs_question(&intent.focus)
            || !intent.matches_episode(self)
            || !intent.matches_result_source(source)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let answer = focus.output_grant_answer(original_source, original, source, capture, rows)?;
        self.transition_source_read(
            focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(Box::new(answer)))),
            },
        )
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum OutputGrantRetentionStatus {
    Observed,
    NotEstablished,
    ContextUnavailable,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct OutputGrantRetentionReport {
    pub status: OutputGrantRetentionStatus,
    pub subject_key: Option<String>,
    pub memory: culprit_model::reports::memory_participants::MemoryParticipantsReport,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

//! A result-output request can ask about its reservation; the answer never identifies a slow client or network cause.
use super::{MssqlAnswer, MssqlPrerequisite, TelemetryRecord};
use crate::Result;
use crate::telemetry::MssqlDataset;
use crate::telemetry::MssqlQuestion;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEpisode, DiagnosticFocus, DiagnosticInvestigationIntent,
    DiagnosticSignal, ExecutionGrantObservation, ExportedRecord, LocalResourceReadScope,
    MAX_REQUEST_MEMORY_OBSERVATIONS, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadAnswer,
    SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
    WaitMechanism,
};
use culprit_model::ObservationBounds;
use culprit_model::i18n::ReportText;
use culprit_mssql::request_work::memory::focus::GrantPoint;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct OutputGrantRetentionAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: crate::SourceState,
    /// Exact matched native reservation, not a claim that an output wait was still present or caused a peer's wait.
    #[serde(deserialize_with = "Option::deserialize")]
    pub subject: Option<DiagnosticEvidenceRef>,
    pub peers: Vec<DiagnosticEvidenceRef>,
    /// Native current-wait duration at the original and later point. No start time or continuity is inferred.
    #[serde(deserialize_with = "Option::deserialize")]
    pub original_wait_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observed_output_wait_ms: Option<String>,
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
            return Err(crate::locate_error!(invalid()));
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
            return Err(crate::locate_error!(invalid()));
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
            return Err(crate::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }
}
impl OutputGrantRetentionAnswer {
    pub fn from_originals(
        focus: &SourceReadFocus,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let request = focus.output_request().ok_or_else(|| crate::locate_error!(invalid()))?;
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(crate::locate_error!(invalid()));
        };
        let scope = SourceReadExecutionScope::from_context(focus.question, &header.execution)?;
        if !focus.matches_basis(original_source, original, &scope)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || source.observation.source_read_question() != Some(focus.question)
            || header.focus_key != focus.key()?
            || snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory)
            || !capture.is_valid()
            || capture.capture == focus.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
            || rows.len() != snapshot.records as usize
            || rows.len() > MAX_REQUEST_MEMORY_OBSERVATIONS
        {
            return Err(crate::locate_error!(invalid()));
        }
        let point = GrantPoint::new(
            request.request_origin(),
            &header.execution.observed_from,
            &header.execution.observed_until,
            None,
        )
        .ok_or_else(|| crate::locate_error!(invalid()))?;
        let mut grants = Vec::with_capacity(rows.len());
        for (ordinal, (receipt, row)) in rows.iter().enumerate() {
            if receipt.capture_ref() != *capture || receipt.row_ordinal as usize != ordinal {
                return Err(crate::locate_error!(invalid()));
            }
            let original = super::original_point(source, receipt, row)?;
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::ExecutionGrant(grant),
            )) = &original.body
            else {
                return Err(crate::locate_error!(invalid()));
            };
            if !crate::telemetry::request_grant_fits_source(grant, source) {
                return Err(crate::locate_error!(invalid()));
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
        let answer = Self {
            basis: focus.basis.as_ref().clone(),
            basis_context: focus.original_context(original_source)?,
            result: capture.clone(),
            result_context: header.execution.as_ref().clone(),
            source_state: snapshot.coverage_state()?,
            subject: subject.map(|index| rows[index].0.clone()),
            peers,
            original_wait_ms: request.original.wait.as_ref().and_then(|wait| wait.elapsed_ms.clone()),
            observed_output_wait_ms: subject
                .and_then(|index| output_wait_ms(grants[index], source.target.engine()))
                .map(str::to_owned),
        };
        if !answer.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(answer)
    }
    pub fn is_valid(&self) -> bool {
        let Ok(scope) = LocalResourceReadScope::from_context(&self.result_context) else { return false };
        let records = self.peers.len() + usize::from(self.subject.is_some());
        let mut ordinals = BTreeSet::new();
        let mut record_ids = BTreeSet::new();
        self.basis.is_valid()
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.result.is_valid()
            && self.result.capture != self.basis.capture
            && self.result.source_scope_id != self.basis.source_scope_id
            && scope.matches_original_context(&self.basis_context)
            && ObservationBounds::new(&self.basis_context.observed_until, &self.result_context.observed_from).is_some()
            && self.peers.len() < MAX_REQUEST_MEMORY_OBSERVATIONS
            && (self.subject.is_some() || self.peers.is_empty() && self.observed_output_wait_ms.is_none())
            && self.subject.iter().chain(&self.peers).all(|reference| {
                reference.is_valid()
                    && reference.stream == TelemetryStream::OperationalSamples
                    && reference.capture_ref() == self.result
                    && (reference.row_ordinal as usize) < records
                    && ordinals.insert(reference.row_ordinal)
                    && record_ids.insert(&reference.record_id)
            })
            && [&self.original_wait_ms, &self.observed_output_wait_ms]
                .into_iter()
                .flatten()
                .all(|value| value.parse::<u64>().is_ok_and(|count| count.to_string() == *value))
            && match self.source_state {
                crate::SourceState::Collected => self.subject.is_some(),
                crate::SourceState::Partial => true,
                crate::SourceState::Empty | crate::SourceState::Unavailable | crate::SourceState::NotApplicable => {
                    self.subject.is_none()
                }
            }
    }
    pub fn matches_subject_wait(&self, grant: &ExecutionGrantObservation, engine: crate::EngineId) -> bool {
        self.observed_output_wait_ms.as_deref() == output_wait_ms(grant, engine.clone())
    }
    pub fn matches_prerequisite(&self, prerequisite: &SourceReadPrerequisite) -> bool {
        matches!(prerequisite,SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait {request})
            if request.output_memory_wait().is_some() && request.parent==self.basis
                && request.target == self.basis_context.target
                && request.partition == self.basis_context.partition
                && request.database_writable == self.basis_context.database_writable
                && ObservationBounds::new(&self.basis_context.observed_from, &self.basis_context.observed_until)
                    .is_some_and(|bounds| bounds.contains(&request.original_observed_at))
                && request.original.wait.as_ref().and_then(|wait|wait.elapsed_ms.as_ref())==self.original_wait_ms.as_ref())
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.subject.iter()).chain(&self.peers)
    }
}
fn output_wait_ms(grant: &ExecutionGrantObservation, engine: crate::EngineId) -> Option<&str> {
    grant
        .request
        .as_ref()?
        .wait
        .as_ref()
        .filter(|wait| {
            wait.native_type.as_deref().is_some_and(|native| {
                crate::engines::native_spec_for_id(&engine).native_wait_mechanism(native)
                    == Some(WaitMechanism::ClientResultOutput)
            })
        })?
        .elapsed_ms
        .as_deref()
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
        let DiagnosticFocus::SourceRead { focus } = &intent.focus else { return Err(crate::locate_error!(invalid())) };
        if !self.is_valid()
            || !self.needs_question(&intent.focus)
            || !intent.matches_episode(self)
            || !intent.matches_result_source(source)
        {
            return Err(crate::locate_error!(invalid()));
        }
        let answer =
            OutputGrantRetentionAnswer::from_originals(focus, original_source, original, source, capture, rows)?;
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
    pub memory: crate::MemoryParticipantsReport,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

#[cfg(test)]
mod tests {
    use super::{DiagnosticEvidenceRef, ExportedRecord, OutputGrantRetentionAnswer, TelemetryRecord};
    use crate::evidence::test_support::{OutputGrantCase, output_grant_original, output_grant_result};
    use crate::facts::{EngineFact, MssqlFact};
    use crate::telemetry::digest;

    #[test]
    fn output_grants_require_each_original_ordinal_and_one_distinct_native_identity_per_reservation() {
        let input = output_grant_original();
        let (source, mut rows) = output_grant_result(&input.focus, &input.execution, OutputGrantCase::Peer);
        let mut capture = input.original.capture.clone();
        capture.observation_id = "focused-output-grants".into();
        capture.revision.as_mut().unwrap().sequence = "91".into();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&source.target.engine()).unwrap();
        let manifest = digest(b"output-grant-result-manifest");
        let export = |row: &TelemetryRecord, ordinal| {
            let row = ExportedRecord::new_in(&source, &capture, row.clone(), owner).unwrap();
            let receipt = DiagnosticEvidenceRef::from_export(&source, &manifest, &row, ordinal).unwrap();
            (receipt, row)
        };
        let (subject, reservation) = export(&rows[0], 0);
        let (peer, companion) = export(&rows[1], 1);
        let answer = |receipt: &DiagnosticEvidenceRef, row: &ExportedRecord| {
            OutputGrantRetentionAnswer::from_originals(
                &input.focus,
                &input.source,
                &input.original,
                &source,
                &subject.capture_ref(),
                &[(&subject, &reservation), (receipt, row)],
            )
        };
        let mut selected = answer(&peer, &companion).unwrap();
        assert_eq!(selected.subject.as_ref(), Some(&subject));
        assert_eq!(selected.peers.as_slice(), std::slice::from_ref(&peer));
        let mut reused = peer;
        reused.row_ordinal = 0;
        assert!(answer(&reused, &companion).is_err());
        selected.peers[0] = reused;
        assert!(!selected.is_valid());

        // Distinct row receipts cannot turn a second actor into the same native reservation.
        let (first, rest) = rows.split_first_mut().unwrap();
        let [TelemetryRecord::Operational(point)] = rest else { panic!() };
        let TelemetryRecord::Operational(first) = first else { panic!() };
        let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(original))) = &first.body else {
            panic!()
        };
        let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = &mut point.body
        else {
            panic!()
        };
        grant.identity = original.identity.clone();
        point.key = grant.key().unwrap();
        let (duplicate, other) = export(&rows[1], 1);
        assert!(answer(&duplicate, &other).is_err());
        selected.peers[0] = duplicate;
        assert!(!selected.is_valid());
    }
}

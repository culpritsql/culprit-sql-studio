//! A native recovery question preserves the affected original and a separately acquired local-secondary point.
use super::{
    ActivityRequestFocus, CollectionDescription, Deserialize, DiagnosticEvidenceRef, ExportedRecord, NativeReadContext,
    Result, Serialize, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, TS, TelemetryStream, invalid,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::source_read::answer::response::SourceReadResponse;
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{ActivityCondition, DiagnosticLifecycle, NativeRecordIdentity};

impl SourceReadFocus {
    pub(super) fn from_readable_secondary(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if episode.lifecycle == DiagnosticLifecycle::Resolved
            || !matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
            || reference != &episode.first
        {
            return Ok(None);
        }
        let Some(request) = episode.request_from_activity_export(source, reference, row)? else { return Ok(None) };
        if !request.is_readable_secondary_recovery_focus() {
            return Ok(None);
        }
        let focus = Self {
            basis: Box::new(reference.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::ReadableSecondaryRecovery,
            prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader { request: Box::new(request) },
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }
    pub fn readable_secondary_request(&self) -> Option<&ActivityRequestFocus> {
        match &self.prerequisite {
            SourceReadPrerequisite::ObservedReadableSecondaryReader { request }
                if self.question == SourceReadQuestion::ReadableSecondaryRecovery && self.is_valid() =>
            {
                Some(request)
            }
            _ => None,
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct ReadableSecondaryRecoveryAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observation: Option<DiagnosticEvidenceRef>,
}
impl ReadableSecondaryRecoveryAnswer {
    pub fn from_originals(
        focus: &SourceReadFocus,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
    ) -> Result<Self> {
        let result = focus.read_result(
            SourceReadQuestion::ReadableSecondaryRecovery,
            original_source,
            original,
            source,
            capture,
            rows,
        )?;
        Self::from_response(focus, result)
    }

    pub(in crate::telemetry::source_read) fn matches_reopened_answer(
        &self,
        focus: &SourceReadFocus,
        response: SourceReadResponse<'_>,
    ) -> Result<bool> {
        if response.rows.missing_singleton() {
            return Ok(self.observation.is_some());
        }
        Ok(Self::from_response(focus, response)? == *self)
    }

    fn from_response(focus: &SourceReadFocus, result: SourceReadResponse<'_>) -> Result<Self> {
        let request = focus.readable_secondary_request().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let observation = match result.optional_point()? {
            Some((receipt, point)) => {
                let crate::ObservationBody::Engine(fact) = &point.body else {
                    return Err(culprit_model::locate_error!(invalid()));
                };
                if !fact.fits_readable_secondary_recovery_request(request, result.rows.source()) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
                Some(receipt.clone())
            }
            None => None,
        };
        let read = result.receipts;
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation,
        };
        if !answer.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(answer)
    }
    pub fn is_valid(&self) -> bool {
        self.result.follows_local_read(self.basis_context.target.engine(), &self.basis, &self.basis_context, &self.result_context)
            && self.basis.stream == TelemetryStream::ActivityObservations
            && self.basis_context.database_writable == Some(false)
            && self.result_context.database_writable == Some(false)
            && crate::telemetry::supports_readable_secondary_recovery(self.result_context.target.engine())
            && self.observation.as_ref().is_none_or(|r| r.is_valid() && r.belongs_to(&self.result)
                && r.stream == TelemetryStream::OperationalSamples && matches!(&r.native_key,
                    NativeRecordIdentity::Operational {source, ..} if source == culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE))
            && match self.source_state {
                culprit_model::coverage::SourceState::Collected => self.observation.is_some(),
                culprit_model::coverage::SourceState::Partial => true,
                _ => self.observation.is_none(),
            }
    }
    pub(crate) fn matches_window(
        &self,
        window: &culprit_protocol::secondary_recovery::RecoveryWindow<'_, ActivityRequestFocus>,
    ) -> bool {
        self.is_valid()
            && window.context() == &self.result_context
            && window.focus().parent == self.basis
            && self.observation.as_ref().is_some_and(|r| {
                window.key().is_ok_and(|key| {
                    r.native_key
                        == NativeRecordIdentity::Operational {
                            source: culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE.into(),
                            key,
                        }
                })
            })
    }

    pub fn matches_observation(&self, row: &crate::Observation) -> bool {
        row.body.engine_fact().is_some_and(|fact| fact.matches_readable_secondary_recovery_answer(self))
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.observation.iter())
    }
}

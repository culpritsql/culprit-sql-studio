//! A diagnosis uses the same local capture, canonical files and Ready transaction as every other delivered range.

use crate::collector::outbox::records::outputs;
use crate::collector::outbox::repository::CaptureTx;
use crate::collector::outbox::{Files, artifacts::ValidatedCapture, problem, repository as capture_journal};
use crate::collector::synthesis::SynthesisInput;
use culprit_core::telemetry::*;
use culprit_model::ComponentVersion;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::serialization::{JsonSizeError, json_size};
use culprit_model::{
    error_detail::{DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticCaptureRef,
    MAX_DERIVED_OUTPUT_BYTES, OutboxCaptureState, SourcePartition,
    derived_diagnosis::{DERIVED_DIAGNOSIS_SOURCE, DerivedDiagnosisDescription, MAX_DERIVED_ROWS},
};

const OUTPUT_PAGE_BYTES: u32 = 512 * 1024;
const OUTPUT_BYTES: u32 = MAX_DERIVED_OUTPUT_BYTES as u32;

impl Files {
    /// The analysis that these rules have written of this capture. One that was only begun is settled first: either recovery
    /// completes it, or it counts for nothing.
    pub(super) fn written_output(&mut self, primary: &str, policy: &str) -> Result<Option<DiagnosticCaptureRef>> {
        if !self.local_output_mutation_ready()? {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        self.journal.with_conn(|conn| outputs::written(conn, primary, policy))
    }

    pub(crate) fn commit_synthesized_output(
        &mut self,
        input: &SynthesisInput,
        diagnosis: DerivedDiagnosis,
        analyzer: &ComponentVersion,
        policy: Option<&str>,
        roster: Option<&culprit_model::Roster>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<DiagnosticCaptureRef> {
        check()?;
        json_size(&diagnosis, OUTPUT_BYTES as usize).map_err(output_size_error)?;
        let rows = input.validate_diagnosis(&diagnosis, analyzer)?;
        if let Some(roster) = roster {
            rows.admit_diagnosis(&diagnosis, roster)?;
        }
        check()?;
        if !self.local_output_mutation_ready()? {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let analysis_id = diagnosis.description.analysis_id.clone();
        let output_digest = content_digest(&diagnosis)?;
        let stored = self.journal.with_conn(|conn| outputs::lookup(conn, &analysis_id))?;
        let retry = if let Some(stored) = stored {
            if let Some(encoded) = stored.receipt {
                if stored.output_digest != output_digest {
                    return Err(locate_error!(DeliveryProblem::Conflict.error()));
                }
                let receipt: DiagnosticCaptureRef = capture_journal::decode(&encoded)?;
                if !receipt.is_valid() || receipt.capture.observation_id != stored.observation_id {
                    return Err(locate_error!(integrity()));
                }
                return Ok(receipt);
            }
            let capture = self.journal.capture(&stored.observation_id)?;
            if matches!(capture.state, OutboxCaptureState::Ready | OutboxCaptureState::Capturing) {
                return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
            }
            Some(stored.observation_id)
        } else {
            None
        };
        let request = CollectionRequest {
            subject: match &input.primary().source().target {
                CollectionTarget::Database(_) => CollectionSubject::Database,
                CollectionTarget::ConfiguredConnection(_) => {
                    return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
                }
                CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
            },
            selection: CollectionSelection::DerivedDiagnosis { analysis_id: analysis_id.clone() },
            budget: CollectionBudget {
                page_rows: 128,
                max_snapshot_rows: MAX_DERIVED_ROWS as u32,
                page_bytes: OUTPUT_PAGE_BYTES,
                total_bytes: OUTPUT_BYTES,
                max_pages: 128,
                max_queries: 1,
                ..Default::default()
            },
        };
        let binding = self.inherited_binding(
            diagnosis.description.inputs.iter().map(|original| original.capture.capture.observation_id.clone()),
        )?;
        let primary_id = &input.primary().original().capture.observation_id;
        let reservation =
            self.reserve_local_bound(input.primary().connection(), &request, binding.as_ref(), |tx, identity| {
                outputs::enroll(tx, retry, identity, &analysis_id, primary_id, policy, &output_digest)
            })?;
        let identity = reservation.entry.identity.clone();
        let mut files = crate::collector::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            request,
            identity.clone(),
            None,
            crate::collector::outbox::saved_binding::for_capture(&reservation.entry),
        )?;
        let DerivedDiagnosis { description, incidents, findings, changes } = diagnosis;
        files.describe(CollectionDescription::of_read(
            input.primary().source().target.clone(),
            SourcePartition::Target,
            DERIVED_DIAGNOSIS_SOURCE,
            SourceObservation::DerivedDiagnosis(Box::new(description)),
        ))?;
        let streams = [
            incidents.into_iter().map(TelemetryRecord::from).collect::<Vec<_>>(),
            findings.into_iter().map(TelemetryRecord::from).collect(),
            changes.into_iter().map(TelemetryRecord::from).collect(),
        ];
        for (index, rows) in streams.into_iter().enumerate() {
            check()?;
            files.write_stream(index, &rows)?;
        }
        // Before this boundary, cancellation leaves an incomplete local artifact. Once completion is admitted,
        // recovery and the Ready transaction own its outcome; a later caller cancellation cannot undo it.
        check()?;
        files.confirm_source(SourceCompletion::Verified)?;
        if files.finish(0)?.status != CollectionStatus::Complete {
            return Err(locate_error!(integrity()));
        }
        self.finish(reservation)?;
        let encoded = self.journal.with_conn(|conn| outputs::receipt(conn, &analysis_id))?;
        capture_journal::decode(&encoded)
    }
}

fn content_digest(diagnosis: &DerivedDiagnosis) -> Result<String> {
    // Analyzer, rules, approved display labels and origin are bound by the validated analysis ID. Of the input captures it
    // has only the names, so their digests count here.
    // Destructure exhaustively so adding description fields requires an explicit replay-identity decision.
    let DerivedDiagnosisDescription {
        analysis_id,
        analyzer: _,
        rules_version: _,
        language: _,
        display: _,
        recorded_at: _,
        observed_from,
        observed_until,
        judged_read_from,
        judged_read_until,
        inputs,
        origin: _,
        input_read_complete,
        counts,
        output_coverage,
        finding_evaluations,
        change_evaluations,
        context_issues,
        left_out,
    } = &diagnosis.description;
    let mut buffer = crate::collector::durable_fs::LimitedBuffer::new(OUTPUT_BYTES as usize);
    serde_json::to_writer(
        &mut buffer,
        &(
            analysis_id,
            observed_from,
            observed_until,
            judged_read_from,
            judged_read_until,
            inputs,
            input_read_complete,
            counts,
            output_coverage,
            finding_evaluations,
            change_evaluations,
            context_issues,
            left_out,
            &diagnosis.incidents,
            &diagnosis.findings,
            &diagnosis.changes,
        ),
    )
    .map_err(|_| locate_error!(if buffer.exceeded() { DeliveryProblem::Capacity.error() } else { integrity() }))?;
    Ok(digest(&buffer.into_bytes()))
}

fn output_size_error(error: JsonSizeError) -> culprit_model::Error {
    match error {
        JsonSizeError::LimitExceeded => locate_error!(DeliveryProblem::Capacity.error()),
        JsonSizeError::Serialization => locate_error!(integrity()),
    }
}

pub(crate) fn complete_output(tx: &CaptureTx<'_>, validated: &ValidatedCapture) -> Result<()> {
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let SourceObservation::DerivedDiagnosis(description) = &source.observation else { return Ok(()) };
    let receipt = DiagnosticCaptureRef {
        capture: validated.manifest.capture.clone(),
        manifest_sha256: validated.manifest_sha.clone().into(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    outputs::complete(tx, &description.analysis_id, &receipt)?;
    // Existing archive-owned derived pins keep referenced originals until this diagnosis is archived.
    for input in &description.inputs {
        capture_journal::pin(
            tx,
            &capture_journal::pins::derived_owner(&receipt.capture.observation_id),
            &input.capture.capture.observation_id,
        )?;
    }
    Ok(())
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output;

    /// Its ID names the captures that it read, so the same analysis of an exchanged one still has the same ID.
    #[test]
    fn an_analysis_of_an_exchanged_capture_is_not_the_one_that_is_saved() {
        let (_, saved) = derived_diagnosis_output(false, false);
        for position in 0..saved.description.inputs.len() {
            let mut exchanged = saved.clone();
            exchanged.description.inputs[position].capture.manifest_sha256 = digest(b"another capture").into();
            assert_eq!(exchanged.description.expected_analysis_id().unwrap(), saved.description.analysis_id);
            assert_ne!(content_digest(&exchanged).unwrap(), content_digest(&saved).unwrap(), "input {position}");
        }
        assert_eq!(content_digest(&saved.clone()).unwrap(), content_digest(&saved).unwrap());
    }
}

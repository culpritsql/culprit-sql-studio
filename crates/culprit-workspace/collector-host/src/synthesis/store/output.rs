//! A diagnosis uses the same local capture, canonical files and Ready transaction as every other delivered range.
use crate::failure::journal_failure;
use crate::outbox::{Files, artifacts::ValidatedCapture, problem, repository as capture_journal, storage};
use crate::synthesis::SynthesisInput;
use culprit_core::telemetry::*;
use culprit_model::ComponentVersion;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::plan::{JsonSizeError, json_size};
use rusqlite::{OptionalExtension, Transaction, params};

const OUTPUT_PAGE_BYTES: u32 = 512 * 1024;
const OUTPUT_BYTES: u32 = MAX_DERIVED_OUTPUT_BYTES as u32;

struct StoredOutput {
    observation_id: String,
    output_digest: String,
    receipt: Option<String>,
}

fn enroll_output(
    tx: &Transaction<'_>,
    retry: Option<String>,
    identity: &CaptureIdentity,
    analysis_id: &str,
    primary_id: &str,
    output_digest: &str,
) -> Result<()> {
    if let Some(id) = retry {
        let removed = tx
            .execute("DELETE FROM synthesized_outputs WHERE observation_id=?1 AND result_json IS NULL", [id])
            .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
        if removed != 1 {
            return Err(locate_error!(integrity()));
        }
    }
    tx.execute(
        "INSERT INTO synthesized_outputs(analysis_id,primary_observation_id,observation_id,output_digest,result_json)
         VALUES(?1,?2,?3,?4,NULL)",
        params![analysis_id, primary_id, identity.observation_id, output_digest],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

impl Files {
    pub(super) fn synthesis_output_started(&self, primary: &str) -> Result<bool> {
        self.journal.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM synthesized_outputs WHERE primary_observation_id=?1)",
                [primary],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })
    }

    pub(crate) fn commit_synthesized_output(
        &mut self,
        input: &SynthesisInput,
        diagnosis: DerivedDiagnosis,
        analyzer: &ComponentVersion,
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
        let stored = self.journal.with_conn(|conn| {
            conn.query_row(
                "SELECT observation_id,output_digest,result_json FROM synthesized_outputs WHERE analysis_id=?1",
                [&analysis_id],
                |row| {
                    Ok(StoredOutput { observation_id: row.get(0)?, output_digest: row.get(1)?, receipt: row.get(2)? })
                },
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })?;
        let retry = if let Some(stored) = stored {
            if stored.output_digest != output_digest {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            if let Some(encoded) = stored.receipt {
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
                enroll_output(tx, retry, identity, &analysis_id, primary_id, &output_digest)
            })?;
        let identity = reservation.entry.identity.clone();
        let mut files = crate::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            request,
            identity.clone(),
            None,
            crate::outbox::saved_binding::for_capture(&reservation.entry),
        )?;
        let DerivedDiagnosis { description, incidents, findings, changes } = diagnosis;
        files.describe(CollectionDescription {
            target: input.primary().source().target.clone(),
            partition: SourcePartition::Target,
            source: DERIVED_DIAGNOSIS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::DerivedDiagnosis(Box::new(description)),
        })?;
        let streams = [
            incidents.into_iter().map(|row| TelemetryRecord::DerivedIncident(Box::new(row))).collect::<Vec<_>>(),
            findings.into_iter().map(|row| TelemetryRecord::DerivedFinding(Box::new(row))).collect(),
            changes.into_iter().map(|row| TelemetryRecord::DerivedChange(Box::new(row))).collect(),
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
        let encoded: String = self.journal.with_conn(|conn| {
            conn.query_row("SELECT result_json FROM synthesized_outputs WHERE analysis_id=?1", [&analysis_id], |row| {
                row.get(0)
            })
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })?;
        capture_journal::decode(&encoded)
    }
}

fn content_digest(diagnosis: &DerivedDiagnosis) -> Result<String> {
    // Analyzer, rules, approved display labels, input captures and origin are bound by the validated analysis ID.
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
        inputs: _,
        origin: _,
        input_read_complete,
        counts,
        output_coverage,
        finding_evaluations,
        change_evaluations,
        context_issues,
    } = &diagnosis.description;
    let mut buffer = crate::durable_fs::LimitedBuffer::new(OUTPUT_BYTES as usize);
    serde_json::to_writer(
        &mut buffer,
        &(
            analysis_id,
            observed_from,
            observed_until,
            input_read_complete,
            counts,
            output_coverage,
            finding_evaluations,
            change_evaluations,
            context_issues,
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

pub(crate) fn complete_output(tx: &Transaction<'_>, validated: &ValidatedCapture) -> Result<()> {
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let SourceObservation::DerivedDiagnosis(description) = &source.observation else { return Ok(()) };
    let receipt = DiagnosticCaptureRef {
        capture: validated.manifest.capture.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    let updated = tx.execute(
        "UPDATE synthesized_outputs SET result_json=?1 WHERE analysis_id=?2 AND observation_id=?3 AND result_json IS NULL",
        params![capture_journal::encode(&receipt)?, description.analysis_id, receipt.capture.observation_id],
    ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if updated != 1 {
        return Err(locate_error!(integrity()));
    }
    // Existing archive-owned derived pins keep referenced originals until this diagnosis is archived.
    for input in &description.inputs {
        capture_journal::pin(
            tx,
            &format!("derived:{}", receipt.capture.observation_id),
            &input.capture.capture.observation_id,
        )?;
    }
    Ok(())
}

/// Once the primary is removed it cannot be re-enrolled. The one in-flight output still owns
/// its replay receipt until the archive acknowledges that output.
pub(super) fn retire_primary(tx: &Transaction<'_>, primary_id: &str) -> Result<()> {
    let unfinished = capture_journal::selection::unfinished_id(tx)?;
    tx.execute(
        "DELETE FROM synthesized_outputs WHERE primary_observation_id=?1 AND observation_id IS NOT ?2",
        params![primary_id, unfinished],
    )
    .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

pub(super) fn primary_for_output(tx: &Transaction<'_>, output_id: &str) -> Result<Option<String>> {
    tx.query_row("SELECT primary_observation_id FROM synthesized_outputs WHERE observation_id=?1", [output_id], |row| {
        row.get(0)
    })
    .optional()
    .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(super) fn retire_output(tx: &Transaction<'_>, output_id: &str) -> Result<()> {
    tx.execute("DELETE FROM synthesized_outputs WHERE observation_id=?1", [output_id])
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    Ok(())
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

pub(crate) fn charged_bytes(conn: &rusqlite::Connection) -> Result<u64> {
    let bytes: i64 = conn.query_row(
        "SELECT coalesce(sum(length(CAST(analysis_id AS BLOB))+length(CAST(primary_observation_id AS BLOB))+length(CAST(observation_id AS BLOB))+length(CAST(output_digest AS BLOB))+length(CAST(coalesce(result_json,'') AS BLOB))+128),0) FROM synthesized_outputs",
        [], |row| row.get(0),
    ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::bytes_from_sql(bytes)
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesized_outputs(analysis_id TEXT PRIMARY KEY,primary_observation_id TEXT NOT NULL,observation_id TEXT NOT NULL UNIQUE,output_digest TEXT NOT NULL,result_json TEXT);
";

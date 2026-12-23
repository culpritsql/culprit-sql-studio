//! Controlled original grant inputs and the actual shared interpretation, kept together for consumer tests.
//! This is no live source, native-cost qualification, current business owner or exclusive-cause proof.

use culprit_workspace::fixture_admission;
#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;

use crate::capture_fixtures::grant_output::GrantOutputCase;
use crate::capture_fixtures::grant_output::grant_output_evidence;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceOutcome;
use culprit_model::{CaptureIdentity, error_detail::DeliveryProblem};
use std::{collections::BTreeMap, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    culprit_model::i18n::scope("en", generate)
}
fn generate() -> Result<(), Box<dyn std::error::Error>> {
    let mut cases = BTreeMap::new();
    for case in GrantOutputCase::ALL {
        let (source, records) = grant_output_evidence(case);
        let capture = CaptureIdentity { observation_id: "controlled-grant-output".into(), revision: None };
        let observations = records
            .into_iter()
            .map(|record| {
                let record = ExportedRecord::new(&source, &capture, record)?;
                match record.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body:
                            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                                culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                            )),
                        ..
                    }) => Ok(*grant),
                    _ => Err(DeliveryProblem::Integrity.error()),
                }
            })
            .collect::<culprit_model::error::Result<Vec<_>>>()?;
        let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        let coverage = &native.sources[0];
        let context = source.snapshot_read_context()?;
        let outcome = SourceOutcome {
            source: culprit_model::SourceId::parse(&coverage.source)?,
            state: coverage.state,
            reason: None,
        };
        let rows = observations.iter().collect::<Vec<_>>();
        let report =
            culprit_core::analysis::request_memory::RequestMemoryEvidence { context: &context, observations: &rows }
                .explain_in(
                    Some(&outcome),
                    culprit_model::engine_access::EngineAccess::admitted(
                        culprit_portable_roster::builtin_roster()
                            .require(&culprit_portable_roster::engine_ids::MSSQL)
                            .unwrap(),
                    ),
                )?;
        let evidence = RequestMemorySnapshot {
            context,
            source: coverage.source.clone(),
            observed_at: native.observed_from.clone(),
            observations,
        };
        cases.insert(case.key(), serde_json::json!({"evidence":evidence,"report":report}));
    }
    let path = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/memory-participants.sample.json")
    });
    std::fs::write(path, serde_json::to_string_pretty(&cases)? + "\n")?;
    Ok(())
}

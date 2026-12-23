//! The demo and UI controls consume the same structural artifact reader as the real desktop workflow.

use culprit_workspace::fixture_admission;
#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;

use crate::capture_fixtures::incident_history::IncidentHistoryCase;
use crate::capture_fixtures::incident_history::incident_history_evidence;
use crate::capture_fixtures::query_compilation_followup::QueryCompilationFollowupCase;
use crate::capture_fixtures::query_compilation_followup::query_compilation_followup_evidence;
use culprit_core::telemetry::*;
use culprit_model::limits::OperationGuard;
use culprit_model::{CaptureIdentity, CaptureRevision};
use culprit_protocol::TelemetryStream;
use std::{collections::BTreeMap, path::PathBuf};
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    culprit_model::i18n::scope("en", generate)
}
fn generate() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut cases = BTreeMap::new();
    let originals = [
        ("exact", IncidentHistoryCase::Many),
        ("resolved", IncidentHistoryCase::Resolved),
        ("ongoing", IncidentHistoryCase::Ongoing),
        ("uncertain", IncidentHistoryCase::Uncertain),
        ("prefix", IncidentHistoryCase::Prefix),
        ("temporary", IncidentHistoryCase::TemporaryResources),
        ("temporary_partial", IncidentHistoryCase::TemporaryResourcesPartial),
    ]
    .into_iter()
    .map(|(name, case)| (name, incident_history_evidence(case)))
    .chain(
        [
            ("compilation", QueryCompilationFollowupCase::Exact),
            ("compilation_partial", QueryCompilationFollowupCase::Partial),
            ("compilation_changed", QueryCompilationFollowupCase::Changed),
            ("compilation_unavailable", QueryCompilationFollowupCase::Unavailable),
        ]
        .into_iter()
        .map(|(name, case)| (name, query_compilation_followup_evidence(case))),
    );
    for (name, (source, rows)) in originals {
        let capture = CaptureIdentity {
            observation_id: "controlled-history-artifact".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owner".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let mut bytes = vec![];
        for record in rows.into_iter().filter(|row| row.stream() == TelemetryStream::OperationalSamples) {
            serde_json::to_writer(&mut bytes, &ExportedRecord::new(&source, &capture, record)?)?;
            bytes.push(b'\n');
        }
        let guard = OperationGuard::new(culprit_workspace::incident_history::HISTORY_IMPORT_TIMEOUT)?;
        cases.insert(name, culprit_workspace::incident_history::import_reader(bytes.as_slice(), &guard.handle())?);
    }
    let path = std::env::args_os().nth(1).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/incident-history.sample.json")
    });
    let ongoing = &cases["ongoing"].entries[0];
    let messages = culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages::for_entry(
        ongoing,
        None,
        None,
        None,
        culprit_model::message!("view.synthesis.verify"),
    );
    // The sample remains display-only. Formatter controls exercise the corresponding archive recipe.
    std::fs::write(path.with_extension("messages.json"), serde_json::to_string_pretty(&messages)? + "\n")?;
    std::fs::write(path, serde_json::to_string_pretty(&cases)? + "\n")?;
    Ok(())
}

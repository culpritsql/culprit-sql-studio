//! Every integration test file in `tests/`, as a module of this one test binary: one link (and one scan of a fresh
//! binary) for all of them, where a binary per file relinks every one after each change. A new file in `tests/` is
//! listed here, or `every_test_file_is_listed` fails.

#[path = "../../culprit-core/src/analysis/plan_fixture.rs"]
mod plan_fixture;

#[path = "support/admission.rs"]
mod fixture_admission;
use culprit_core::{
    CleanupHolder, OpenTransaction, Plan, PlanNode, PlanRelationName, ResetMarker, SnapshotDraft, SourceOutcome,
    SourceState, coverage, engine_ids, facts, source_id, sql, telemetry,
};
use culprit_model::{LocalizedText, SqlIdent};
use culprit_workspace::plan_io;

mod advice_sql;
mod analysis_evidence;
mod check_analysis;
mod observed;

#[cfg(feature = "adapter-conformance")]
mod adapter_conformance;
#[cfg(feature = "collector")]
mod collected_evidence;
#[cfg(feature = "collector")]
mod collection;
#[cfg(feature = "collector")]
mod collector_diagnostics_native;
#[cfg(feature = "collector")]
mod collector_fleet_onboarding;
#[cfg(feature = "collector")]
mod collector_outbox_capture;
#[cfg(feature = "collector")]
mod collector_outbox_file_custody;
#[cfg(feature = "collector")]
mod collector_outbox_manifest;
#[cfg(feature = "adapter-conformance")]
mod collector_outbox_recovery;
mod connection_security;
mod dashboard;
mod demo_sidecars;
mod error_words;
mod escalations;
mod evidence_publication;
mod export_words;
mod file_pickers;
mod fuzz;
mod golden;
mod history_words;
mod insight_words;
mod insights;
mod invariants;
mod keyed_redaction;
mod live_providers;
mod measurement;
mod plan_samples;
mod plan_view;
mod plans;
mod plugin;
mod population_scans;
mod provenance;
#[cfg(any(feature = "mssql", feature = "postgres", feature = "mysql"))]
mod provider_reads;
#[cfg(feature = "evidence")]
mod retained_synthesis;
mod services;
mod session_actions;
mod share;
mod sqlite_memory_failures;
mod table_growth;
mod timescale;

#[test]
fn every_test_file_is_listed() {
    let listed = include_str!("all.rs");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for entry in std::fs::read_dir(&dir).expect("tests/") {
        let path = entry.expect("an entry").path();
        let Some(name) =
            path.file_stem().and_then(|n| n.to_str()).filter(|_| path.extension().is_some_and(|e| e == "rs"))
        else {
            continue;
        };
        if name != "all" {
            assert!(
                listed.contains(&format!("\nmod {name};")),
                "tests/{name}.rs isn't listed in tests/all.rs: add `mod {name};`"
            );
        }
    }
}

mod plan_boundary;

#[path = "../../../tests/seventh_engine_proof.rs"]
mod seventh_engine_proof;

#[cfg(feature = "evidence")]
#[path = "warehouse_replay/mod.rs"]
mod warehouse_replay;

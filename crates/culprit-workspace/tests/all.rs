//! Every integration test file in `tests/`, as a module of this one test binary: one link (and one scan of a fresh
//! binary) for all of them, where a binary per file relinks every one after each change. A new file in `tests/` is
//! listed here; `dev/check-boundaries.py` refuses one that isn't.

use culprit_model::plan::fixture as plan_fixture;

use culprit_workspace::{fixture_admission, plan_io};

mod advice_sql;
mod analysis_evidence;
mod check_analysis;
#[cfg(all(feature = "evidence", feature = "mssql", feature = "sqlite"))]
mod checked_reads;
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
mod common;
pub use common::capture_fixtures;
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
#[cfg(all(feature = "collector", feature = "mssql"))]
mod read_only_route;
mod recorded_captures;
mod retained_originals;
mod retained_synthesis;
mod services;
mod session_actions;
mod share;
mod sqlite_memory_failures;
mod table_growth;
mod timescale;
mod workspace_key;

mod plan_boundary;

#[path = "../../../tests/seventh_engine_proof.rs"]
mod seventh_engine_proof;

#[cfg(feature = "evidence")]
#[path = "warehouse_replay/mod.rs"]
mod warehouse_replay;

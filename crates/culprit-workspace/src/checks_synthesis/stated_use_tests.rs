//! A capture that reaches no check says what it is collected for, and Culprit publishes that. So it has to be true.

use super::saved_source_tests::{Answer, answers};
use culprit_core::{EngineReportKind, telemetry::*, warehouse_projection::BuiltinWarehouseProjection};
use culprit_model::{EngineId, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    WarehouseProjection,
    saved_scan::{RowUse, SavedSource, ScanUse},
};
use std::collections::BTreeSet;

/// A capture, and one source of it if the answer is only about that one.
type Said = (SnapshotDataset, Option<&'static str>);

/// Culprit explains these in the same way for every engine, so no engine declares a report for them.
const REPORTED_FOR_EVERY_ENGINE: &[Said] = &[
    (SnapshotDataset::Jobs, None),
    (SnapshotDataset::MaintenanceProgress, None),
    // What a commit writes.
    (SnapshotDataset::Operational, Some("pg_stat_wal")),
    // Which copies a database has.
    (SnapshotDataset::Replication, Some("hyperscale-replica-topology")),
];

/// The analysis of another capture takes names, texts or plans from these, whatever the engine is.
const ADDS_FOR_EVERY_ENGINE: &[Said] = &[
    (SnapshotDataset::Objects, None),
    (SnapshotDataset::RetainedPlans, None),
    (SnapshotDataset::StatementDefinitions, None),
    // How often the server forgot statements, for the ranking of the others.
    (SnapshotDataset::Operational, Some("pg_stat_statements_info")),
];

/// Whether the engine declares a report that reads this.
fn has_a_report(engine: &EngineId, (dataset, source): Said) -> bool {
    let mut reports = EngineReportKind::of_captures().filter_map(EngineReportKind::saved);
    reports.any(|report| {
        let reads = |source| report.only_sources().is_none_or(|only| only.contains(&source));
        report.engine == *engine && report.datasets.contains(&dataset) && source.is_none_or(reads)
    })
}

#[test]
fn a_capture_that_no_check_reads_is_right_about_what_it_is_for() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut wrong, mut listed) = (Vec::new(), BTreeSet::new());
    let mut proven = 0;
    for engine in roster.engines() {
        let id = engine.id();
        for Answer { recipe, source, of_the_engine, rows, .. } in answers(engine) {
            let SavedSource::Snapshot(dataset) = source else { continue };
            let whole = match of_the_engine {
                ScanUse::EvidenceOnly(used_for) => Some((None, used_for)),
                _ => None,
            };
            let of_sources = rows.into_iter().filter_map(|(name, used)| match used? {
                RowUse::EvidenceOnly(used_for) => Some((Some(name), used_for)),
                RowUse::Judged(_) | RowUse::AwaitsCheck(_) => None,
            });
            for (name, used_for) in whole.into_iter().chain(of_sources) {
                let said = (dataset, name);
                let (list, declared) = match used_for {
                    EvidenceUse::Report => (REPORTED_FOR_EVERY_ENGINE, has_a_report(&id, said)),
                    EvidenceUse::OtherCaptures => {
                        (ADDS_FOR_EVERY_ENGINE, BuiltinWarehouseProjection.spill_definitions(dataset) && name.is_none())
                    }
                    EvidenceUse::Incidents | EvidenceUse::SharedResource => continue,
                };
                if let Some(place) = list.iter().position(|one| *one == said) {
                    listed.insert((used_for, place));
                } else if declared {
                    proven += 1;
                } else {
                    wrong.push(format!("{recipe} says {used_for:?} for {name:?}, and nothing like that reads it"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(proven > 0);
    assert_eq!(listed.len(), REPORTED_FOR_EVERY_ENGINE.len() + ADDS_FOR_EVERY_ENGINE.len(), "listed for nothing");
}

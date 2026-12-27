use super::{
    CollectionTarget, MeasurementScope, MeasurementValue, MssqlDataset, PerformanceCounterReport, Result, Snapshot,
    SnapshotDataset, SourceObservation, SourcePartition, SourceState, database_evidence, digest, outcome, owner,
    sample, t,
};
use crate::telemetry::{CapturedOperationalRead, RecordedOperationalRead, TelemetryRecord};
use crate::test_support::performance_counters;
use culprit_model::identity::{CaptureIdentity, CaptureRevision};
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;
use culprit_protocol::{
    DatasetFields, DiagnosticCaptureRef, captured_snapshot::CapturedSnapshotPosition, saved_report::LendsRead,
};

fn original() -> CapturedOperationalRead {
    let (description, row) = database_evidence();
    let identity = CaptureIdentity {
        observation_id: "a".repeat(32),
        revision: Some(CaptureRevision { outbox_id: "b".repeat(32), owner_epoch: "3".into(), sequence: "4".into() }),
    };
    let capture = DiagnosticCaptureRef {
        capture: identity.clone(),
        manifest_sha256: digest(b"original-immutable-manifest").into(),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    let exported = {
        let source: &crate::telemetry::CollectionDescription = &description;
        let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
        let owner = roster.require(&source.target.engine()).unwrap();
        crate::telemetry::ExportedRecord::new_in(source, &identity, TelemetryRecord::Operational(row.clone()), owner)
    }
    .unwrap();
    let positions = vec![CapturedSnapshotPosition::from_export(&exported, 0).unwrap()];
    crate::telemetry::VerifiedOperationalRead::captured(description, capture, positions, vec![row], true)
        .unwrap()
        .into_read()
}
fn analyzed(snapshot: Snapshot) -> crate::Report {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

fn snapshot(recorded: RecordedOperationalRead) -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.sources = vec![outcome(SourceState::Collected)];
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![sample()]);
    culprit_mssql::facts::scan::set_database_performance_counters(&mut snapshot, Some(recorded)).unwrap();
    snapshot
}
fn explained(read: &CapturedOperationalRead) -> Result<PerformanceCounterReport> {
    owner::explain::<crate::Observation>(
        &read.lend_read(DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters))?,
    )
}
fn captured(read: CapturedOperationalRead) -> RecordedOperationalRead {
    RecordedOperationalRead::Captured { read: Box::new(read) }
}

/// What can be wrong with a read that a scan kept.
const CAUSES: [&str; 7] = ["scope", "member", "epoch", "clock", "body", "receipt", "dataset"];

fn broken(cause: &str) -> CapturedOperationalRead {
    let mut read = original();
    match cause {
        "scope" => {
            let CollectionTarget::Database(database) = &mut read.description.target else { panic!() };
            database.database = "foreign".into();
        }
        "member" => {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut read.description.partition else {
                panic!()
            };
            member.native.id = "foreign".into();
        }
        "epoch" => read.description.partition = SourcePartition::Target,
        "clock" => {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                        ..
                    })),
            } = &mut read.description.observation
            else {
                panic!()
            };
            snapshot.observed_until = "2030-01-01T00:00:00Z".into();
        }
        "body" => {
            let crate::ObservationBody::CounterSet(set) = &mut read.observations[0].body else { panic!() };
            set.counters[0].value = MeasurementValue::count(1);
        }
        "receipt" => read.origin.positions[0].payload_sha256 = digest(b"foreign-body").into(),
        _ => {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                        ..
                    })),
            } = &mut read.description.observation
            else {
                panic!()
            };
            snapshot.dataset = SnapshotDataset::Operational;
        }
    }
    read
}

#[test]
fn saved_counter_populations_keep_distinct_original_counts_scope_and_clocks() {
    let original = original();
    let mut expected = explained(&original).unwrap();
    owner::append_historical_limitation(&mut expected.limitations);
    let mut scan = snapshot(captured(original.clone()));
    scan.server.database = "a-new-current-database".into();
    scan.identity = None;
    let report = analyzed(scan);
    assert_eq!(performance_counters(&report.sections).len(), 2);
    let shared = &performance_counters(&report.sections)[0];
    let selected = &performance_counters(&report.sections)[1];
    assert_eq!(shared.population, PerformanceCounterPopulation::SharedServer);
    assert_eq!(selected.population, PerformanceCounterPopulation::SelectedDatabase);
    assert_eq!(shared.observed_counter_rows, 2);
    assert_eq!(selected.observed_counter_rows, 1);
    assert_eq!(selected.database.as_deref(), Some("app"));
    assert_eq!(selected.context.as_ref().unwrap().native(), Some(&original.context().unwrap()));
    assert_eq!(serde_json::to_value(selected).unwrap(), serde_json::to_value(expected).unwrap());
    assert!(selected.limitations.contains(&t!("view.performance_counters.limit.historical")));
    assert!(selected.entries.iter().all(|entry| entry.scope == MeasurementScope::Database));
    assert!(shared.entries.iter().all(|entry| entry.scope == MeasurementScope::Server));
}

#[test]
fn edited_original_scope_member_epoch_clock_body_and_receipt_withdraw_only_the_selected_population() {
    for cause in CAUSES {
        let read = broken(cause);
        assert!(explained(&read).is_err(), "{cause}");
        let scan = snapshot(captured(read));
        let original_source = scan.sources[0].clone();
        let report = {
            let snapshot = scan;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(performance_counters(&report.sections).len(), 2, "{cause}");
        assert_eq!(
            report.snapshot.sources.iter().find(|source| source.source == original_source.source),
            Some(&original_source)
        );
        assert_eq!(performance_counters(&report.sections)[0].source_state, Some(SourceState::Collected));
        let unavailable = &performance_counters(&report.sections)[1];
        assert_eq!(unavailable.population, PerformanceCounterPopulation::SelectedDatabase);
        assert_eq!(unavailable.source_state, Some(SourceState::Unavailable));
        assert_eq!(unavailable.native_observations, None);
        assert!(unavailable.database.is_none() && unavailable.context.is_none() && unavailable.entries.is_empty());
        // The scan keeps what it was given, and every reader proves it for itself. A shared copy says that it was refused.
        let kept = culprit_mssql::facts::scan::database_performance_counters;
        assert!(matches!(kept(&report.snapshot), Some(RecordedOperationalRead::Captured { .. })), "{cause}");
        let shared = crate::test_support::shared(&report.snapshot);
        assert!(matches!(kept(&shared), Some(RecordedOperationalRead::Unavailable { .. })), "{cause}");
    }
}

/// Only its own section reads it. A check that wants to judge by it has to prove it first, and changes this test.
#[test]
fn no_check_of_a_scan_judges_by_the_counters_that_were_saved_beside_it() {
    let judged = |recorded: Option<RecordedOperationalRead>| {
        let mut scan = snapshot(captured(original()));
        culprit_mssql::facts::scan::set_database_performance_counters(&mut scan, recorded).unwrap();
        let report = analyzed(scan);
        assert!(!report.assessments.is_empty());
        serde_json::to_value((&report.findings, &report.assessments)).unwrap()
    };
    let without = judged(None);
    assert_eq!(judged(Some(captured(original()))), without);
    for cause in CAUSES {
        assert_eq!(judged(Some(captured(broken(cause)))), without, "{cause}");
    }
}

#[test]
fn missing_original_body_preserves_native_counts_without_zero_or_a_counter_lifetime() {
    let mut read = original();
    read.observations.clear();
    read.origin.positions.clear();
    read.read_complete = false;
    assert!(read.is_valid());
    let report = explained(&read).unwrap();
    assert_eq!(report.population, PerformanceCounterPopulation::SelectedDatabase);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.native_observations, Some(1));
    assert_eq!(report.native_counter_rows, None);
    assert_eq!(report.read_complete, Some(false));
    assert!(report.entries.is_empty() && report.ratios.is_none());
    assert_eq!(report.database.as_deref(), Some("app"));
}

#[test]
fn a_shared_scan_keeps_the_selected_databases_counters() {
    let scan = snapshot(captured(original()));
    let shared = crate::test_support::shared(&scan);
    let counters = culprit_mssql::facts::scan::database_performance_counters;
    assert!(counters(&scan).is_some());
    assert_eq!(counters(&shared), counters(&scan));
}

#[test]
fn unavailable_marker_roundtrips_without_acquiring_original_identity_or_shared_scope() {
    let recorded =
        RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.performance_counters.invalid") };
    let decoded = serde_json::from_slice(&serde_json::to_vec(&recorded).unwrap()).unwrap();
    let report = performance_counters(&analyzed(snapshot(decoded)).sections).last().unwrap().clone();
    assert_eq!(report.population, PerformanceCounterPopulation::SelectedDatabase);
    assert_eq!(report.source_state, Some(SourceState::Unavailable));
    assert_eq!(report.native_counter_rows, None);
    assert!(report.database.is_none() && report.native_database_id.is_none() && report.context.is_none());
}

#[test]
fn malformed_shared_counter_rows_cannot_withdraw_or_relabel_an_authenticated_selected_population() {
    let mut scan = snapshot(captured(original()));
    scan.pressure.as_mut().unwrap().native.resource_counters.as_mut().unwrap()[0].scope = MeasurementScope::Database;
    let report = analyzed(scan);
    assert_eq!(performance_counters(&report.sections).len(), 2);
    assert_eq!(performance_counters(&report.sections)[0].population, PerformanceCounterPopulation::SharedServer);
    assert_eq!(performance_counters(&report.sections)[0].source_state, Some(SourceState::Unavailable));
    assert!(performance_counters(&report.sections)[0].entries.is_empty());
    assert_eq!(performance_counters(&report.sections)[1].population, PerformanceCounterPopulation::SelectedDatabase);
    assert_eq!(performance_counters(&report.sections)[1].source_state, Some(SourceState::Partial));
    assert_eq!(performance_counters(&report.sections)[1].entries.len(), 1);
    assert!(matches!(
        culprit_mssql::facts::scan::database_performance_counters(&report.snapshot),
        Some(RecordedOperationalRead::Captured { .. })
    ));
}

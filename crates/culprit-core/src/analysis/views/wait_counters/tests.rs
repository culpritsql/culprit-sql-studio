use super::{ObservationReadContext, WaitCounterSnapshot, explain, explain_snapshot, t};
use crate::SnapshotDraft as Snapshot;
use crate::telemetry::NativeDataset;
use crate::telemetry::*;
use culprit_model::time::SourceContinuity;
use culprit_model::{MeasurementScope, ResetMarker, SourceState, StateSourceCoverage};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourcePartition;
use culprit_protocol::{reports::wait_counter_report::WaitCounterIssue, wait_semantics::WaitCounterObservation};
use std::time::{Duration, SystemTime};

fn read() -> WaitCounterSnapshot {
    let observations = ["WRITELOG", "SLEEP_TASK", "RBIO_RG_STORAGE"]
        .into_iter()
        .map(|name| WaitCounterObservation {
            source: crate::source_id::WAITS.into(),
            wait_type: name.into(),
            mechanism: crate::native_spec(
                culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            )
            .waits()
            .rules
            .mechanism(name),
            scope: MeasurementScope::Server,
            reset: ResetMarker::Unknown,
            waiting_tasks_count: "9007199254740993".into(),
            wait_time_ms: "9007199254740994".into(),
            signal_wait_time_ms: "1".into(),
            max_wait_time_ms: "2".into(),
        })
        .collect::<Vec<_>>();
    WaitCounterSnapshot {
        pool_current: None,
        context: Some(
            ObservationReadContext::collector(SystemTime::UNIX_EPOCH, SystemTime::UNIX_EPOCH + Duration::from_nanos(1))
                .unwrap(),
        ),
        sources: vec![StateSourceCoverage::collected(crate::source_id::WAITS.into(), observations.len() as u32)],
        observations,
        read_complete: true,
    }
}

#[test]
fn all_native_rows_survive_without_category_filtering_float_rounding_or_current_pressure_claims() {
    let read = read();
    let report = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.presented_rows), (3, 3, 3));
    for (entry, original) in report.entries.iter().zip(&read.observations) {
        assert_eq!(&entry.observation, original);
        assert_eq!(entry.resource_wait_time_ms.as_deref(), Some("9007199254740993"));
        assert!(entry.issues.is_empty());
        assert_eq!(entry.metrics[0].text.as_deref().unwrap().replace(',', ""), "9007199254740993");
    }
    assert!(report.entries.iter().any(|entry| entry.title == "SLEEP_TASK"));
    assert_eq!(report.context, read.context);
    assert!(report.limitations.iter().any(|text| text == &t!("view.wait_counters.limit.client_clock")));
}

#[test]
fn native_visibility_and_missing_archive_bodies_cannot_become_empty_or_healthy() {
    let mut read = read();
    read.sources[0] = StateSourceCoverage::observed(crate::source_id::WAITS.into(), 3, false);
    let native_partial = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert!(native_partial.read_complete);
    assert_eq!(native_partial.sources[0].state, SourceState::Partial);
    assert_eq!(
        native_partial.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.wait_counters.source.partial"))
    );
    read.observations.pop();
    read.read_complete = false;
    let missing = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!((missing.native_rows, missing.observed_rows), (3, 2));
    assert!(!missing.read_complete);
    assert_eq!(missing.sources[0].state, SourceState::Partial);
    assert_eq!(
        missing.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.wait_counters.limit.read"))
    );
    read.read_complete = true;
    assert!(explain(&read, culprit_portable_roster::engine_ids::MSSQL).is_err());
    read.observations.clear();
    read.sources[0] = StateSourceCoverage::unavailable(
        crate::source_id::WAITS.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let unavailable = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!(unavailable.sources[0].state, SourceState::Unavailable);
    assert_eq!(
        unavailable.sources[0].reason.as_ref().unwrap().source(),
        Some(&culprit_model::message!("view.wait_counters.source.unavailable"))
    );
    assert_eq!(unavailable.summary, t!("view.wait_counters.summary.partial"));
    read.sources[0] = StateSourceCoverage::collected(crate::source_id::WAITS.into(), 0);
    let empty = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!(empty.summary, t!("view.wait_counters.summary.empty"));
    assert_ne!(unavailable.summary, empty.summary);
}

#[test]
fn inconsistent_signal_keeps_both_original_values_and_withholds_only_derived_resource_time() {
    let mut read = read();
    read.observations[0].signal_wait_time_ms = "9007199254740995".into();
    let report = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.issues, vec![WaitCounterIssue::SignalExceedsTotal]);
    assert_eq!(entry.observation.wait_time_ms, "9007199254740994");
    assert_eq!(entry.observation.signal_wait_time_ms, "9007199254740995");
    assert_eq!(entry.resource_wait_time_ms, None);
    assert_eq!(entry.metrics[4].text.as_deref(), Some(t!("view.wait_counters.unknown").as_str()));
}

#[test]
fn presentation_limits_do_not_shrink_native_population_or_body_completeness() {
    let mut read = read();
    let row = read.observations[0].clone();
    read.observations =
        (0..300).map(|n| WaitCounterObservation { wait_type: format!("CUSTOM_{n}"), ..row.clone() }).collect();
    read.sources[0].records = 300;
    let report = explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!((report.native_rows, report.observed_rows, report.presented_rows), (300, 300, 256));
    assert!(report.entries_limited && report.read_complete);
    assert_eq!(read.observations.len(), 300);
    read.observations.last_mut().unwrap().wait_type = "CUSTOM_0".into();
    assert!(explain(&read, culprit_portable_roster::engine_ids::MSSQL).is_err());
}

#[test]
fn saved_scan_pipeline_reuses_the_exact_view_without_borrowing_a_later_probe_or_foreign_namespace() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let read = read();
    snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(Box::new(read.clone()));
    let report = {
        let snapshot = snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        serde_json::to_value(&report.sections.wait_counters().unwrap().entries).unwrap(),
        serde_json::to_value(explain(&read, culprit_portable_roster::engine_ids::MSSQL).unwrap().entries).unwrap()
    );
    let target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "foreign",
        "owned.invalid",
        5432,
        None,
    );
    let source = CollectionDescription {
        target: target.into(),
        partition: SourcePartition::Target,
        source: "logical-waits".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: read.observations.len() as u32,
            sources: read.sources.clone(),
        }),
    };
    let mut foreign = read.clone();
    foreign.context =
        Some(ObservationReadContext::Native { context: Box::new(source.snapshot_read_context().unwrap()) });
    snapshot.pressure.as_mut().unwrap().native.wait_counters = Some(Box::new(foreign));
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    assert_eq!(
        crate::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        Some(culprit_model::EngineRefusal::UnknownEngine { tag: "postgres".into() }),
    );
    // The native namespace check still runs independently of the outer roster refusal.
    assert!(explain_snapshot(&snapshot).is_err());
    let full_roster = culprit_portable_roster::builtin_roster();
    let full_owner = full_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let mut baseline = snapshot.clone();
    baseline.pressure.as_mut().unwrap().native.wait_counters = None;
    let baseline = crate::analysis::analyze_admitted(baseline, &[], &full_roster, full_owner).unwrap();
    let foreign_denied = crate::analysis::analyze_admitted(snapshot.clone(), &[], &full_roster, full_owner).unwrap();
    assert!(foreign_denied.sections.wait_counters().is_none());
    assert_eq!(
        serde_json::to_value((&foreign_denied.snapshot.sources, &foreign_denied.snapshot.notes)).unwrap(),
        serde_json::to_value((&baseline.snapshot.sources, &baseline.snapshot.notes)).unwrap(),
    );

    let read = snapshot.pressure.as_mut().unwrap().native.wait_counters.as_mut().unwrap();
    let Some(ObservationReadContext::Native { context }) = read.context.as_mut() else { panic!() };
    context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "foreign",
        "owned.invalid",
        1433,
        None,
    )
    .into();
    let denied = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    assert!(denied.sections.wait_counters().is_none());
    assert!(
        denied
            .snapshot
            .sources
            .iter()
            .any(|source| source.source == crate::source_id::WAITS && source.state == SourceState::Unavailable)
    );
}

#[test]
fn unknown_original_namespace_keeps_independent_waits_with_an_explicit_qualification_and_no_clock_substitution() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.identity = None;
    let mut read = read();
    let source = CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            &snapshot.server.database,
            "unverified-original.invalid",
            1433,
            None,
        )
        .into(),
        source: "logical-waits".into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
            observed_from: "2020-01-01T00:00:00.000000001Z".into(),
            observed_until: "2020-01-01T00:00:00.000000009Z".into(),
            records: read.observations.len() as u32,
            sources: read.sources.clone(),
        }),
    };
    read.context = Some(ObservationReadContext::Native { context: Box::new(source.snapshot_read_context().unwrap()) });
    let original = read.context.clone();
    snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(Box::new(read));
    let report = explain_snapshot(&snapshot).unwrap().unwrap();
    assert_eq!(report.context, original);
    assert_eq!(report.entries.len(), 3);
    assert!(report.limitations.contains(&t!("view.observations.limit.namespace")));
    assert!(report.limitations.contains(&t!("view.wait_counters.limit.native_clock")));
    let mechanism = crate::native_spec(
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    )
    .waits()
    .rules
    .mechanism("RBIO_RG_STORAGE")
    .unwrap();
    assert!(report.entries[2].explanation.contains(&mechanism.label()));
    snapshot.pressure.as_mut().unwrap().native.wait_counters.as_mut().unwrap().context = None;
    let report = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(report.limitations.contains(&t!("view.wait_counters.limit.clock_unavailable")));
    assert!(report.context.is_none());
}

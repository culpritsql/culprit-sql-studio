use super::fixture::Fixture;
use culprit_model::waits::{LogRateGovernanceReason, WaitMechanism};
use culprit_mssql::resources::pool;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{ObservationReadContext, TelemetryStream};

use crate::capture_fixtures::wait_counters::WaitCounterCase;
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::coverage::SourceState;
use culprit_workspace::collected_resources;

fn replay(original: &culprit_core::evidence::NativeProjection<'_>) -> culprit_model::Result<culprit_core::Report> {
    let roster = crate::fixture_admission::fixture_roster();
    let result = culprit_workspace::collected_evidence::analyze_operational_original_in(
        original,
        &Default::default(),
        &culprit_core::analysis::Pipeline::builtin(),
        roster,
        roster.require(&original.source().target.engine())?,
    )?;
    Ok(result.report)
}

#[tokio::test]
async fn reversed_wait_delivery_preserves_the_native_counter_roster() {
    let (source, records) = crate::capture_fixtures::wait_counters::wait_counter_evidence(WaitCounterCase::Exact);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let mut original = capture.verified_original().unwrap();
    let before = replay(&original).unwrap();
    let expected = &before.snapshot.pressure.as_ref().unwrap().native.wait_counters.as_ref().unwrap().observations;
    assert!(expected.len() > 1);
    original.rows.reverse();
    let after = replay(&original).unwrap();
    let actual = &after.snapshot.pressure.as_ref().unwrap().native.wait_counters.as_ref().unwrap().observations;
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn a_wait_read_gap_cannot_rewrite_the_native_population() {
    let (source, records) = crate::capture_fixtures::wait_counters::wait_counter_evidence(WaitCounterCase::Exact);
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::WaitCounterSamples);
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let mut original = capture.verified_original().unwrap();
    assert!(!original.is_read_complete());
    let partial = replay(&original).unwrap();
    let read = partial.snapshot.pressure.as_ref().unwrap().native.wait_counters.as_ref().unwrap();
    assert!(!read.read_complete);
    let count = read.observations.len() as u32;
    assert_eq!(original.captured_rows(TelemetryStream::WaitCounterSamples), Some(count + 1));
    let [(TelemetryStream::WaitCounterSamples, declared)] = original.streams.as_mut_slice() else { panic!() };
    *declared += 1;
    assert!(replay(&original).is_err(), "a missing row cannot enlarge the original population");
}

#[tokio::test]
async fn a_partial_wait_read_reports_the_same_gap_in_standalone_and_snapshot_coverage() {
    let (source, records) = crate::capture_fixtures::wait_counters::wait_counter_evidence(WaitCounterCase::Exact);
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::WaitCounterSamples);
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let expected = &collected_resources::wait_counters(&capture).unwrap().report.sources[0];
    assert_eq!(expected.state, SourceState::Partial);
    assert!(expected.reason.is_some());
    let report = replay(&capture.verified_original().unwrap()).unwrap();
    let actual = report.snapshot.sources.iter().find(|row| row.source == expected.source).unwrap();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn replayed_database_waits_keep_their_native_categories_and_mechanisms() {
    let (source, records) = crate::capture_fixtures::wait_counters::wait_counter_evidence(WaitCounterCase::Exact);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    let report = replay(&capture.verified_original().unwrap()).unwrap();
    let waits = &report.snapshot.waits;
    for (name, category, mechanism) in [
        ("WRITELOG", "Log", None),
        (
            "RBIO_RG_STORAGE",
            "Log Governance",
            Some(WaitMechanism::LogRateGovernance(LogRateGovernanceReason::PageServerLogApply)),
        ),
        ("FUTURE_NATIVE_WAIT", "Other", None),
    ] {
        let wait = waits.iter().find(|row| row.wait_type.as_deref() == Some(name)).expect(name);
        assert_eq!((wait.category.as_str(), wait.mechanism), (category, mechanism), "{name}");
    }
    assert!(!waits.iter().any(|row| row.wait_type.as_deref() == Some("SLEEP_TASK")));
}

#[tokio::test]
async fn authentic_wait_captures_and_saved_scans_share_exact_rows_counts_clocks_and_qualification() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    for case in WaitCounterCase::ALL {
        let (source, records) = crate::capture_fixtures::wait_counters::wait_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
        assert!(capture.is_read_complete(), "{case:?}");
        let analysis = collected_resources::wait_counters(&capture).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        let rows = records
            .iter()
            .map(|record| {
                let TelemetryRecord::WaitCounter(row) = record else { panic!() };
                row.clone()
            })
            .collect();
        let read = pool::wait_counter_snapshot(&source, rows, true).unwrap();
        let expected = culprit_core::analysis::wait_counters::explain(&read, source.target.engine()).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(&expected).unwrap());
        for (actual, original) in capture.records().iter().zip(&records) {
            assert_eq!(actual.row(), &ExportedRecord::new(&source, capture.capture(), original.clone()).unwrap());
        }
        let mut scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        // The independent scan carrier has client acquisition bounds, not the archive's native source authority.
        let mut scan_read = read;
        scan_read.context = Some(ObservationReadContext::Collector {
            observed_from: "2026-11-17T12:00:00.000000001Z".into(),
            observed_until: "2026-11-17T12:00:00.000000009Z".into(),
        });
        scan.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(Box::new(scan_read));
        scan.format = culprit_core::SNAPSHOT_FORMAT;
        let saved = culprit_core::analysis::analyze_admitted(scan, &[], &roster, owner).unwrap();
        let report = saved.sections.wait_counters().unwrap();
        assert_eq!(
            serde_json::to_value(&report.entries).unwrap(),
            serde_json::to_value(&analysis.report.entries).unwrap()
        );
        assert_eq!(report.native_rows, analysis.report.native_rows);
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
        if case == WaitCounterCase::Exact {
            let directory = tempfile::tempdir().unwrap();
            culprit_workspace::reports::save(directory.path(), &saved).unwrap();
            let reloaded = culprit_workspace::reports::latest(directory.path(), None).unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(&reloaded.snapshot.pressure.as_ref().unwrap().native.wait_counters).unwrap(),
                serde_json::to_value(&saved.snapshot.pressure.as_ref().unwrap().native.wait_counters).unwrap()
            );
            let display = serde_json::to_value(culprit_workspace::reports::display(&reloaded)).unwrap();
            assert_eq!(
                *culprit_workspace::reports::displayed_detail(&display, "shared", "wait_counters").unwrap(),
                serde_json::to_value(report).unwrap()
            );
            assert!(analysis.report.entries.iter().any(|entry| entry.title == "SLEEP_TASK"));
            assert!(serde_json::to_string(&analysis).unwrap().contains("9007199254740993"));
        }
        if case == WaitCounterCase::Denied {
            assert_eq!(analysis.report.sources[0].state, SourceState::Unavailable);
        }
    }
}

#[tokio::test]
async fn missing_warehouse_wait_rows_keep_original_native_counts_and_read_gap_without_hydration() {
    let (source, rows) = crate::capture_fixtures::wait_counters::wait_counter_evidence(WaitCounterCase::Exact);
    let expected = rows.len();
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::WaitCounterSamples);
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    assert_eq!(capture.captured_rows(TelemetryStream::WaitCounterSamples), Some(expected as u32));
    let analysis = collected_resources::wait_counters(&capture).unwrap();
    assert_eq!(analysis.context.source, source);
    assert_eq!((analysis.report.native_rows, analysis.report.observed_rows), (expected as u32, expected as u32 - 1));
    assert!(!analysis.report.read_complete);
    assert_eq!(analysis.report.sources[0].state, SourceState::Partial);
    assert_eq!(fixture.recovery_object_reads(), opened);
}

#[tokio::test]
async fn pool_current_originals_and_saved_reports_keep_scope_tier_visibility_and_unknown_reset_after_recovery() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    for case in crate::capture_fixtures::wait_counters::PoolWaitCounterCase::ALL {
        let (source, records) = crate::capture_fixtures::wait_counters::pool_wait_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::WaitCounterSamples]).await;
        let analysis = collected_resources::wait_counters(&capture).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        let rows = records
            .iter()
            .map(|row| {
                let TelemetryRecord::WaitCounter(row) = row else { panic!() };
                row.clone()
            })
            .collect();
        let read = pool::wait_counter_snapshot(&source, rows, true).unwrap();
        assert!(read.pool_current.is_some());
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.id = format!("pool-waits-{case:?}");
        snapshot.server.database = "different-current-database".into();
        snapshot.pressure.get_or_insert_with(Default::default).native.wait_counters = Some(Box::new(read.clone()));
        assert_eq!(
            culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
            Some(culprit_model::EngineRefusal::InvalidSource),
        );
        snapshot.identity.as_mut().unwrap().database = "different-current-database".into();
        let saved = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let expected = saved.sections.wait_counters().unwrap();
        assert_eq!(serde_json::to_value(expected).unwrap(), serde_json::to_value(&analysis.report).unwrap());
        assert!(expected.entries.iter().all(|entry| entry.observation.scope == culprit_model::MeasurementScope::Pool
            && entry.observation.reset == culprit_model::time::ResetMarker::Unknown));
        let directory = tempfile::tempdir().unwrap();
        culprit_workspace::reports::save(directory.path(), &saved).unwrap();
        let reloaded = culprit_workspace::reports::latest(directory.path(), None).unwrap().unwrap();
        let raw = reloaded.snapshot.pressure.as_ref().unwrap().native.wait_counters.as_deref().unwrap();
        assert_eq!(raw, &read);
        let display = serde_json::to_value(culprit_workspace::reports::display(&reloaded)).unwrap();
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(&display, "shared", "wait_counters").unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        if !records.is_empty() {
            assert!(serde_json::to_string(expected).unwrap().contains("9007199254740993"));
        }
        if matches!(
            case,
            crate::capture_fixtures::wait_counters::PoolWaitCounterCase::Hyperscale
                | crate::capture_fixtures::wait_counters::PoolWaitCounterCase::UnknownTier
                | crate::capture_fixtures::wait_counters::PoolWaitCounterCase::VisibilityUnknown
                | crate::capture_fixtures::wait_counters::PoolWaitCounterCase::Denied
        ) {
            assert_eq!(expected.sources[0].state, SourceState::Unavailable);
            assert!(expected.entries.is_empty());
            assert_ne!(expected.summary, culprit_model::t!("view.wait_counters.summary.empty"));
        }
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::open(&saved.snapshot, &roster, owner).unwrap(),
        )
        .unwrap();
        assert!(shared.pressure.as_ref().unwrap().native.wait_counters.is_none());
        assert!(shared.source_problem(&[culprit_core::source_id::WAITS]).is_some());
        assert!(!serde_json::to_string(&shared).unwrap().contains("11111111-1111-1111-1111-111111111111"));
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}

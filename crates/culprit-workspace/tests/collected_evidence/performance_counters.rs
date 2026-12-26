use super::fixture::Fixture;
use culprit_model::{
    native_counters::{CounterNature, CounterRatioIssue, CounterRatioKind, CounterUnit},
    runtime_measurement::MeasurementValue,
};
use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_ROWS_PROPERTY;
use culprit_mssql::resources::performance::report::CapturedCounters;
use culprit_mssql_portable::reports::performance::MssqlResourceGovernorCounterKind;
use culprit_protocol::TelemetryStream;

use crate::capture_fixtures::performance_counters::PerformanceCounterCase;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{MeasurementScope, coverage::SourceState};
use culprit_workspace::collected_resources;
use culprit_workspace::reports::fixtures::ReportFixture;

#[tokio::test]
async fn original_governor_counters_keep_native_group_pool_ids_without_database_ownership_or_cooked_rates() {
    use crate::capture_fixtures::performance_counters::resource_governor::{
        ResourceGovernorCounterCase as Case, resource_governor_counter_evidence,
    };
    for case in Case::ALL {
        let (source, rows) = resource_governor_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &rows);
        let analysis =
            collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        let report = analysis.report;
        assert_eq!(analysis.context.source, source);
        assert_eq!(
            report.population,
            culprit_mssql_portable::reports::performance::PerformanceCounterPopulation::SharedServer
        );
        assert!(report.database.is_none() && report.native_database_id.is_none());
        let governed = report.entries.iter().filter(|entry| entry.resource_governor.is_some()).collect::<Vec<_>>();
        if matches!(case, Case::Denied | Case::NoRows) {
            assert!(governed.is_empty());
        } else {
            assert_eq!(governed.len(), 7);
            assert!(report.entries[0].resource_governor.is_some());
            for entry in governed {
                let metadata = entry.resource_governor.as_ref().unwrap();
                assert_eq!(entry.scope, MeasurementScope::Server);
                assert_eq!(entry.reset, culprit_model::time::ResetMarker::Unknown);
                assert_eq!(metadata.native_pool_id.as_deref(), if case == Case::Unmapped { None } else { Some("2") });
                if metadata.kind == MssqlResourceGovernorCounterKind::WorkloadGroup {
                    assert_eq!(
                        metadata.native_group_id.as_deref(),
                        if case == Case::Unmapped { None } else { Some("3") }
                    );
                } else {
                    assert!(metadata.native_group_id.is_none());
                }
                if case == Case::UnknownNativeType {
                    assert_eq!(
                        entry.availability,
                        culprit_mssql_portable::reports::performance::PerformanceCounterAvailability::UnknownNativeType
                    );
                }
            }
            assert_eq!(report.native_counter_rows, Some(18));
        }
        if matches!(case, Case::Partial | Case::Unmapped | Case::NoRows) {
            assert_eq!(report.source_state, Some(SourceState::Partial));
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}

#[tokio::test]
async fn missing_governor_body_keeps_original_native_counts_and_never_falls_back_to_current_metadata() {
    let (source, rows) =
        crate::capture_fixtures::performance_counters::resource_governor::resource_governor_counter_evidence(
            crate::capture_fixtures::performance_counters::resource_governor::ResourceGovernorCounterCase::Exact,
        );
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_row(TelemetryStream::OperationalSamples, 2);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    let report = collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster())
        .unwrap()
        .report;
    assert_eq!(report.native_observations, Some(3));
    assert_eq!(report.observed_observations, 2);
    assert_eq!(report.native_counter_rows, None);
    assert_eq!(report.observed_counter_rows, 14);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.read_complete, Some(false));
    assert!(report.entries.iter().all(|entry| {
        entry
            .resource_governor
            .as_ref()
            .is_none_or(|context| context.kind != MssqlResourceGovernorCounterKind::WorkloadGroup)
    }));
}

#[test]
fn shared_counter_reads_cannot_replace_partial_coverage_with_collected() {
    let (source, records) = crate::capture_fixtures::performance_counters::performance_counter_evidence(
        PerformanceCounterCase::NativePartial,
    );
    let coverage = &source.observation.snapshot().unwrap().sources[0];
    let TelemetryRecord::Operational(row) = &records[0] else { panic!("counter sample") };
    let engine = culprit_model::engine_access::EngineAccess::admitted(
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
    );
    let explain = |outcome| {
        culprit_core::analysis::performance_counters::explain_source_in(&source, outcome, &[row], true, engine)
    };
    let original = explain(coverage).unwrap();
    assert_eq!(original.source_state, Some(SourceState::Partial));
    assert_eq!(original.read_complete, Some(true));

    let replaced = culprit_model::StateSourceCoverage::collected(coverage.source.clone(), coverage.records);
    assert!(replaced.is_valid());
    assert!(explain(&replaced).is_err());
}

#[tokio::test]
async fn authentic_shared_counter_captures_use_the_pure_report_with_exact_native_rows_and_no_extra_recovery_reads() {
    for case in PerformanceCounterCase::ALL {
        let (source, records) = crate::capture_fixtures::performance_counters::performance_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        let analysis =
            collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        let context = source.snapshot_read_context().unwrap();
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        let rows = records
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!() };
                (row.source == culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id).then_some(row)
            })
            .collect::<Vec<_>>();
        let owner =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let expected = CapturedCounters::Server(&context)
            .explain(
                owner.spec(),
                coverage,
                rows.into_iter().map(|row| {
                    assert!(row.is_valid());
                    let culprit_core::ObservationBody::CounterSet(sample) = &row.body else { panic!("counter sample") };
                    Ok(sample.as_ref())
                }),
                true,
            )
            .unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        assert_eq!(analysis.report.native_observations, Some(coverage.records));
        assert_eq!(analysis.report.observed_observations, coverage.records);
        assert_eq!(analysis.report.native_source.as_ref(), Some(coverage));
        assert_eq!(analysis.report.read_complete, Some(true));
        assert!(
            analysis.report.entries.iter().all(|entry| entry.scope == MeasurementScope::Server
                && entry.reset == culprit_model::time::ResetMarker::Unknown)
        );
        if case == PerformanceCounterCase::Exact {
            assert_eq!(
                analysis
                    .report
                    .entries
                    .iter()
                    .find(|entry| entry.field == "granted_workspace")
                    .unwrap()
                    .metric
                    .text
                    .as_deref(),
                Some("9007199254740993 KiB")
            );
            assert_eq!(
                analysis
                    .report
                    .entries
                    .iter()
                    .find(|entry| entry.field == "grants_pending")
                    .unwrap()
                    .metric
                    .text
                    .as_deref(),
                Some("0")
            );
            assert_eq!(analysis.report.ratios.as_ref().unwrap().declared_ratios, 2);
            assert_eq!(analysis.report.native_counter_rows, Some(11));
        }
        if case == PerformanceCounterCase::MissingFields {
            assert!(
                analysis
                    .report
                    .missing_fields
                    .iter()
                    .any(|field| field.key == "view.performance_counters.field.grants_pending")
            );
            assert!(
                analysis
                    .report
                    .ratios
                    .as_ref()
                    .unwrap()
                    .entries
                    .iter()
                    .any(|entry| entry.issues.contains(&CounterRatioIssue::MissingBase))
            );
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}

#[tokio::test]
async fn a_missing_aggregate_body_retains_original_source_counts_and_unrelated_rows_without_fake_zero() {
    let (source, records) =
        crate::capture_fixtures::performance_counters::performance_counter_evidence(PerformanceCounterCase::Exact);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis =
        collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(analysis.context.records.len(), 1);
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.report.native_observations, Some(1));
    assert_eq!(analysis.report.native_counter_rows, None);
    assert_eq!(analysis.report.observed_counter_rows, 0);
    assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
    assert!(analysis.report.entries.is_empty());
    assert_eq!(fixture.recovery_object_reads(), opened);
}

#[tokio::test]
async fn authenticated_counter_sets_with_contradictory_native_semantics_are_refused_not_repaired() {
    for cause in ["unit", "scope", "floating", "duplicate-native"] {
        let (source, mut records) =
            crate::capture_fixtures::performance_counters::performance_counter_evidence(PerformanceCounterCase::Exact);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::CounterSet(set),
            ..
        }) = &mut records[0]
        else {
            panic!()
        };
        match cause {
            "unit" => set.counters[0].unit = CounterUnit::Bytes,
            "scope" => {
                set.scope = MeasurementScope::Database;
                for row in &mut set.counters {
                    row.scope = MeasurementScope::Database;
                }
            }
            "floating" => set.counters[0].value = MeasurementValue::Real(1.0),
            _ => {
                let mut row = set.counters[0].clone();
                row.key = "another-key".into();
                set.counters.push(row);
                set.properties.insert(PERFORMANCE_COUNTER_ROWS_PROPERTY.into(), "12".into());
            }
        }
        assert!(set.is_valid());
        if cause == "scope" {
            // The writer rejects a database sample under a server envelope before
            // the SQL Server interpreter can judge the claimed native population.
            let error = crate::capture_fixtures::Recovery::try_capture(
                "fixture:offline-analysis",
                &culprit_model::plan::digest(b"counter-scope-mismatch"),
                source.clone(),
                records.clone(),
                100_000,
            )
            .err()
            .expect("counter and envelope scope must agree before publication");
            assert_eq!(
                error.diagnostic().unwrap().locator_in_test(),
                Some("telemetry.export.unscoped_operational_row_matches")
            );

            // A coherent database envelope still cannot authorize a server-only counter.
            let TelemetryRecord::Operational(observation) = &mut records[0] else { panic!() };
            observation.scope = MeasurementScope::Database;
            assert!(observation.is_valid());
        }
        let fixture = Fixture::new(source, records).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(
            collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).is_err(),
            "{cause}"
        );
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}

#[tokio::test]
async fn public_report_display_keeps_a_counter_collection_and_present_exact_text() {
    let snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut report = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let missing = serde_json::to_value(culprit_workspace::reports::display(&report)).unwrap();
    assert!(culprit_workspace::reports::displayed_detail(&missing, "native", "performance_counters").is_none());
    report.put_native_fixture(culprit_core::NativeDetail::PerformanceCounters(Vec::new()));
    let empty = serde_json::to_value(culprit_workspace::reports::display(&report)).unwrap();
    assert_eq!(
        culprit_workspace::reports::displayed_detail(&empty, "native", "performance_counters"),
        Some(&serde_json::json!([]))
    );
    let (source, records) =
        crate::capture_fixtures::performance_counters::performance_counter_evidence(PerformanceCounterCase::Exact);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    report.put_native_fixture(culprit_core::NativeDetail::PerformanceCounters(vec![
        *collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster())
            .unwrap()
            .report,
    ]));
    let display = serde_json::to_value(culprit_workspace::reports::display(&report)).unwrap();
    assert_eq!(
        culprit_workspace::reports::displayed_detail(&display, "native", "performance_counters").unwrap()[0]["entries"]
            [0]["raw_value"],
        "9007199254740993"
    );
}

#[tokio::test]
async fn selected_database_counter_captures_preserve_original_identity_partial_scope_and_unavailable_without_hydration()
{
    use crate::capture_fixtures::performance_counters::database::{
        DatabasePerformanceCounterCase as Case, database_performance_counter_evidence,
    };
    for case in Case::ALL {
        let (source, records) = database_performance_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        let analysis =
            collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.report.database.as_deref(), Some("shop"));
        assert_eq!(analysis.report.native_database_id.as_deref(), Some("7"));
        assert_eq!(analysis.report.read_complete, Some(true));
        assert!(analysis.report.ratios.is_none());
        assert!(analysis.report.entries.iter().all(|entry| entry.scope == MeasurementScope::Database
            && entry.native_instance.as_deref() == Some("shop")
            && entry.reset == culprit_model::time::ResetMarker::Unknown));
        match case {
            Case::Denied => {
                assert_eq!(analysis.report.source_state, Some(SourceState::Unavailable));
                assert_eq!(analysis.report.native_counter_rows, None);
                assert!(analysis.report.entries.is_empty());
            }
            Case::Partial => {
                assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
                assert_eq!(analysis.report.entries.len(), 2);
                assert_eq!(analysis.report.missing_fields.len(), 1);
            }
            Case::Exact => {
                assert_eq!(analysis.report.native_counter_rows, Some(3));
                assert_eq!(analysis.report.entries.len(), 3);
                assert!(analysis.report.missing_fields.is_empty());
                assert_eq!(analysis.report.entries[0].raw_value, "9007199254740993");
            }
            Case::UnknownNativeType => {
                assert_eq!(
                    analysis.report.entries[0].availability,
                    culprit_mssql_portable::reports::performance::PerformanceCounterAvailability::UnknownNativeType
                );
                assert_eq!(analysis.report.entries[0].unit, CounterUnit::Unknown);
            }
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}
#[tokio::test]
async fn a_missing_selected_database_counter_body_keeps_authenticated_database_without_zero_or_shared_total() {
    let (source, records) =
        crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence(
            crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase::Exact,
        );
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    let analysis =
        collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(analysis.context.source, source);
    assert_eq!(analysis.report.database.as_deref(), Some("shop"));
    assert_eq!(analysis.report.native_observations, Some(1));
    assert_eq!(analysis.report.native_counter_rows, None);
    assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
    assert!(analysis.report.entries.is_empty());
}

#[tokio::test]
async fn original_common_counter_inputs_share_canonical_semantics_without_rates_health_or_hydration() {
    use crate::capture_fixtures::performance_counters::common::{
        CommonPerformanceCounterCase as Case, common_performance_counter_evidence,
    };
    for case in Case::ALL {
        let (source, rows) = common_performance_counter_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::performance_counters::common::assert_common_performance_counter_capture(
            &capture, &source, &rows, case,
        );
        let analysis =
            collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap();
        let report = &analysis.report;
        assert_eq!(analysis.context.source, source);
        assert_eq!(
            report.population,
            culprit_mssql_portable::reports::performance::PerformanceCounterPopulation::SharedServer
        );
        assert!(report.database.is_none() && report.native_database_id.is_none());
        assert_eq!(report.read_complete, Some(true));
        assert_eq!(report.source_state, Some(source.observation.snapshot().unwrap().sources[0].state));
        let detailed = report
            .entries
            .iter()
            .filter(|entry| {
                entry.family == culprit_mssql_portable::reports::performance::PerformanceCounterFamily::AccessMethods
            })
            .collect::<Vec<_>>();
        assert_eq!(detailed.len(), if matches!(case, Case::Denied | Case::MissingCommon) { 0 } else { 6 });
        for entry in detailed {
            assert_eq!(entry.native_object, "SQLServer:Access Methods");
            assert!(entry.native_instance.is_none());
            assert_eq!(entry.scope, culprit_model::MeasurementScope::Server);
            assert_eq!(entry.reset, culprit_model::time::ResetMarker::Unknown);
            assert_eq!(entry.raw_value, if case == Case::MeasuredZero { "0" } else { "9007199254740993" });
            let unknown_type = case == Case::UnknownNativeType && entry.field == "detailed_forwarded_records";
            assert_eq!(
                entry.explanation,
                if unknown_type {
                    culprit_model::t!("view.performance_counters.limit.native_type")
                } else {
                    culprit_model::t!("view.performance_counters.explain.access_methods")
                }
            );
            assert_eq!(
                entry.availability
                    == culprit_mssql_portable::reports::performance::PerformanceCounterAvailability::UnknownNativeType,
                unknown_type
            );
        }
        if case == Case::MissingCommon {
            assert!(
                report
                    .missing_fields
                    .iter()
                    .any(|field| field.key == "view.performance_counters.field.detailed_full_scans")
            );
        }
        if case == Case::Denied {
            assert!(report.entries.is_empty() && report.ratios.is_none());
            assert_eq!(report.native_counter_rows, None);
        } else {
            let average = report
                .ratios
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .find(|ratio| ratio.kind == CounterRatioKind::LockWaitAverageInputs)
                .unwrap();
            assert_eq!(average.metrics.len(), 2);
            assert!(average.metrics.iter().all(|metric| metric.key != "view.counter_ratios.metric.percent"));
            assert!(average.issues.contains(&CounterRatioIssue::IntervalRequired));
            assert!(!average.issues.contains(&CounterRatioIssue::OutsideSubset));
            assert_eq!(average.native_object.is_some(), case != Case::MissingCommon);
            if !matches!(case, Case::MissingCommon | Case::MissingBase) {
                assert_eq!(
                    average.metrics[0].text.as_deref(),
                    Some(if case == Case::MeasuredZero { "0" } else { "4500" })
                );
                assert_eq!(
                    average.metrics[1].text.as_deref(),
                    Some(if case == Case::MeasuredZero { "0" } else { "3" })
                );
            }
            let fraction = report
                .ratios
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .find(|ratio| ratio.kind == CounterRatioKind::BufferCacheHit)
                .unwrap();
            assert!(
                fraction
                    .explanation
                    .contains(&culprit_model::t!("view.performance_counters.buffer_cache_ratio.explanation"))
            );
            let percent = fraction.metrics.iter().find(|metric| metric.key == "view.counter_ratios.metric.percent");
            assert_eq!(
                percent.is_some(),
                !matches!(case, Case::MeasuredZero | Case::MissingBase | Case::MissingCommon)
            );
            if case == Case::MissingCommon {
                assert!(fraction.native_object.is_none());
                assert!(!report.entries.iter().any(|entry| entry.field.starts_with("common_")));
                assert!(
                    report
                        .missing_fields
                        .iter()
                        .any(|field| field.key == "view.performance_counters.field.common_tempdb_free")
                );
            } else {
                let free = report.entries.iter().find(|entry| entry.field == "common_tempdb_free").unwrap();
                assert_eq!(free.native_object, "SQLServer:Transactions");
                assert_eq!(free.native_instance, None);
                assert_eq!(free.raw_value, if case == Case::MeasuredZero { "0" } else { "9007199254740993" });
                assert_eq!(free.explanation, culprit_model::t!("view.performance_counters.explain.common_tempdb"));
                let page = report.entries.iter().find(|entry| entry.field == "common_page_reads").unwrap();
                assert_eq!(
                    page.availability == culprit_mssql_portable::reports::performance::PerformanceCounterAvailability::UnknownNativeType,
                    case == Case::UnknownNativeType
                );
                if case != Case::UnknownNativeType {
                    assert_eq!(page.nature, CounterNature::Cumulative);
                    assert_eq!(page.unit, CounterUnit::Pages { bytes_per_page: 8192 });
                }
            }
        }
        assert_eq!(capture.metrics().recovery_objects, 0);
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}

#[tokio::test]
async fn a_missing_common_original_body_withholds_its_fraction_but_keeps_original_counts_and_other_sources() {
    let (source, rows) = crate::capture_fixtures::performance_counters::common::common_performance_counter_evidence(
        crate::capture_fixtures::performance_counters::common::CommonPerformanceCounterCase::Observed,
    );
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let report = collected_resources::performance_counters_in(&capture, &culprit_portable_roster::builtin_roster())
        .unwrap()
        .report;
    assert_eq!(report.native_observations, Some(1));
    assert_eq!(report.observed_observations, 0);
    assert_eq!(report.native_counter_rows, None);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.read_complete, Some(false));
    assert!(report.ratios.is_none() && report.entries.is_empty());
    assert_eq!(capture.records().len(), 1, "independent original source remains");
    assert_eq!(fixture.recovery_object_reads(), opened);
}

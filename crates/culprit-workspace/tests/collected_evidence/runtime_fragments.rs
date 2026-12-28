use super::fixture::Fixture;
use super::*;
use crate::capture_fixtures::{
    own_reports,
    queries::{query_runtime_fragment_evidence, query_runtime_fragments_for},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::derived_diagnosis::CollectedRuntimeTimeTotal;
use culprit_model::{
    derived_diagnosis::CollectedAnalysisLimit,
    runtime_measurement::{MeasurementValue, NativeDefinitionReference, RuntimeMetricKey},
};
#[tokio::test]
async fn unknown_duration_mean_keeps_exact_population_executions_and_original_endpoints_and_the_time_of_the_others() {
    let (source, records) = query_runtime_fragments_for(culprit_portable_roster::engine_ids::MSSQL, true);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read().await;
    let analysis = crate::collected_evidence::analyze_capture(&capture, None).unwrap();
    let result = &analysis.analyses[0];
    let totals = result.runtime_totals.as_ref().unwrap();
    assert_eq!(totals.executions, "5");
    assert_eq!(totals.query_identities, "1");
    assert!(matches!(totals.duration, CollectedRuntimeTimeTotal::Incomplete));
    assert!(matches!(totals.cpu, CollectedRuntimeTimeTotal::Incomplete));
    // Two of the five runs have no time. The other three ended differently, so they are an entry of their own.
    let workload = result.workload.as_ref().unwrap();
    assert_eq!(workload.queries.iter().map(|query| query.total_time_ms).collect::<Vec<_>>(), [3.0]);
    assert_eq!((workload.total_executions, workload.total_time_ms), (5.0, 3.0));
    assert!(result.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::DurationUnavailable));
    let runtime = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    let report = own_reports::runtime_fragments::unpacked(&runtime).unwrap().report;
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.entries[0].executions, "2");
    assert_eq!(report.entries[1].executions, "3");
    assert_eq!(
        report.entries[0].metrics[0].statistics[0].text.as_deref(),
        Some(culprit_model::t!("view.runtime_fragments.unknown").as_str())
    );
    assert!(report.entries[0].metrics[0].statistics[1].text.as_deref().unwrap().contains("9007199254740993"));
    assert_eq!(report.entries[1].native.native.qualifiers["execution_type"], "3");
}
#[tokio::test]
async fn a_statement_without_a_run_time_leaves_the_hour_of_the_others_with_a_total_of_what_is_known() {
    let (source, mut records) = query_runtime_fragment_evidence(true);
    let mut definition = records.iter().find_map(|record| match record {
        TelemetryRecord::QueryDefinition(query) => Some(query.clone()),
        _ => None,
    });
    let other = definition.as_mut().unwrap();
    other.identity.query_id = "native-query-18".into();
    other.id = other.identity.definition_id(&source).unwrap();
    let Some(TelemetryRecord::QueryRuntime(mut row)) = records.last().cloned() else { panic!("a runtime row") };
    row.key.native.id = "original-runtime-of-the-other".into();
    row.key.references.plan = None;
    row.key.references.query =
        Some(NativeDefinitionReference { native: other.identity.native(), definition_id: Some(other.id.clone()) });
    row.executions = culprit_model::Counter::new(4);
    records.insert(0, TelemetryRecord::QueryDefinition(other.clone()));
    records.push(TelemetryRecord::QueryRuntime(row));
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read().await;
    let analysis = crate::collected_evidence::analyze_capture(&capture, None).unwrap();
    let result = &analysis.analyses[0];
    let workload = result.workload.as_ref().unwrap();
    // Of the first statement, three of the five runs have a time. They ended differently, so they are an entry of their own.
    let mut times = workload.queries.iter().map(|query| query.total_time_ms).collect::<Vec<_>>();
    times.sort_by(f64::total_cmp);
    assert_eq!(times, [3.0, 4.0]);
    assert_eq!((workload.total_executions, workload.total_time_ms), (9.0, 7.0));
    assert!(matches!(result.runtime_totals.as_ref().unwrap().duration, CollectedRuntimeTimeTotal::Incomplete));
    let has = |reason| result.limitations.iter().any(|limit| limit.reason == reason);
    assert!(has(CollectedAnalysisLimit::DurationUnavailable));
    assert!(!has(CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
}
#[tokio::test]
async fn unrepresentable_native_count_keeps_exact_count_and_native_extrema_without_a_rounded_workload() {
    let (source, mut records) = query_runtime_fragment_evidence(false);
    let mut first = true;
    for record in &mut records {
        if let TelemetryRecord::QueryRuntime(runtime) = record {
            runtime.executions = culprit_model::Counter::new(if first { 9_007_199_254_740_993 } else { 0 });
            first = false;
        }
    }
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read().await;
    let report = crate::collected_evidence::analyze_capture(&capture, None).unwrap();
    let result = &report.analyses[0];
    let totals = result.runtime_totals.as_ref().unwrap();
    assert_eq!(totals.executions, "9007199254740993");
    assert!(matches!(totals.duration, CollectedRuntimeTimeTotal::Incomplete));
    assert!(result.workload.is_none());
    assert!(report.context.records.iter().any(|record|matches!(&record.row.record,TelemetryRecord::QueryRuntime(row) if row.metric(&RuntimeMetricKey::Duration).is_some_and(|metric|metric.last==Some(MeasurementValue::count(9_007_199_254_740_993))))));
}
#[tokio::test]
async fn complete_native_means_keep_existing_workload_totals_while_missing_archive_rows_withhold_population_counts() {
    let (source, records) = query_runtime_fragment_evidence(false);
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read().await;
    let analysis = crate::collected_evidence::analyze_capture(&capture, None).unwrap();
    let result = &analysis.analyses[0];
    let totals = result.runtime_totals.as_ref().unwrap();
    assert_eq!(totals.executions, "5");
    assert!(matches!(totals.duration,CollectedRuntimeTimeTotal::Complete {total_ms} if total_ms==5.0));
    assert_eq!(result.workload.as_ref().unwrap().total_executions, 5.0);
    assert_eq!(result.workload.as_ref().unwrap().total_time_ms, 5.0);
    fixture.remove_first_runtime();
    let partial = fixture.read().await;
    let result = crate::collected_evidence::analyze_capture(&partial, None).unwrap();
    assert!(result.analyses[0].runtime_totals.is_none());
    assert!(result.analyses[0].workload.is_none());
}

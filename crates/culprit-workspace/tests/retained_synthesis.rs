//! Controlled canonical source/rows are sealed before the existing warehouse proof reader opens them.
//! These are source-free interpretation controls, not native cost/readiness qualification.

use crate::capture_fixtures::{
    ReadOnlyFixture,
    queries::query_runtime_fragments_for,
    query_cohorts::measurement_key,
    window::{case, hash_queries, move_interval, rebind, window},
};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::retained_synthesis::collected_evidence::{
    analyze_in, analyze_window_with_in, window::analyze_originals,
};
use culprit_core::{telemetry::*, *};
use culprit_evidence::analytical::evidence::{EvidenceFamily, EvidenceReadBudget, RecoveryPayloadBudget};
use culprit_model::{
    MeasurementScope,
    coverage::StateSourceCoverage,
    derived_diagnosis::{
        CollectedAnalysisLimit, CollectedQueryPopulation, CollectedRuntimeTimeTotal, DerivedCatalogTime,
        DerivedContextIssue,
    },
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, NativeMeasurementKey, RuntimeMetricKey, RuntimeMetricUnit},
    time::canonical_time,
    waits::WaitClass,
    workload::share::WorkMeasure,
};
use culprit_protocol::CollectedWindowGap;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_protocol::{CollectionTarget, MAX_COLLECTED_WINDOW_INPUTS, PublishedResourceWindow};

mod comparison;

fn analyze_window(
    captures: &[&EvidenceCapture],
    window: &PublishedResourceWindow,
) -> Result<CollectedQueryWindowAnalysis> {
    analyze_window_with_in(
        captures,
        window,
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
        &|| Ok(()),
    )
}

async fn capture(source: CollectionDescription, rows: Vec<TelemetryRecord>, sequence: u64) -> EvidenceCapture {
    read_interval(source, rows, sequence, EvidenceReadBudget::default()).await
}

async fn read_interval(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    budget: EvidenceReadBudget,
) -> EvidenceCapture {
    ReadOnlyFixture::capture_selected_with_budget(
        source,
        rows,
        sequence,
        "2020-01-02T12:00:00Z",
        &[
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
        ],
        budget,
    )
    .await
}

async fn recover_plans(source: CollectionDescription, rows: Vec<TelemetryRecord>, sequence: u64) -> EvidenceCapture {
    let budget = EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() };
    read_interval(source, rows, sequence, budget).await
}

async fn standard(hour: u32, sequence: u64) -> EvidenceCapture {
    let (source, rows) = case(hour, Some("controlled-native-database-epoch"));
    capture(source, rows, sequence).await
}

#[tokio::test]
async fn contiguous_native_intervals_feed_one_real_weighted_workload_and_the_existing_pure_findings_pipeline() {
    let first = standard(6, 1).await;
    let next = standard(7, 2).await;
    assert!(first.is_read_complete() && next.is_read_complete());
    for original in [&first, &next] {
        let fragments = original
            .records()
            .iter()
            .filter_map(|row| match &row.row().record {
                TelemetryRecord::QueryRuntime(runtime) => {
                    let duration = runtime.metric(&RuntimeMetricKey::Duration).unwrap();
                    let cpu = runtime.metric(&RuntimeMetricKey::CpuTime).unwrap();
                    assert_eq!(duration.unit, RuntimeMetricUnit::Milliseconds);
                    assert_eq!(cpu.unit, RuntimeMetricUnit::Milliseconds);
                    Some((runtime.executions.get(), duration.average.unwrap(), cpu.average.unwrap()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(fragments, [(1, 100.0, 50.0), (9, 1000.0, 500.0), (40, 10.0, 5.0)]);
    }
    // Independent native fragments, weighted by their exact original execution counts, in each of two intervals.
    let expected_time = 2.0 * (1.0 * 100.0 + 9.0 * 1000.0 + 40.0 * 10.0);
    let expected_cpu = 2.0 * (1.0 * 50.0 + 9.0 * 500.0 + 40.0 * 5.0);
    let endpoint = |capture: &EvidenceCapture, first: bool| {
        capture
            .records()
            .iter()
            .find_map(|row| match &row.row().record {
                TelemetryRecord::QueryRuntime(runtime) => {
                    if first {
                        runtime.first_execution_at.clone()
                    } else {
                        runtime.last_execution_at.clone()
                    }
                }
                _ => None,
            })
            .unwrap()
    };
    let first_endpoint = endpoint(&first, true);
    let last_endpoint = endpoint(&next, false);
    assert_eq!(canonical_time(&first_endpoint).unwrap(), canonical_time("2020-01-01T06:01:00Z").unwrap());
    assert_eq!(canonical_time(&last_endpoint).unwrap(), canonical_time("2020-01-01T07:59:00Z").unwrap());
    let result = analyze_window(&[&next, &first], &window(6, 8)).unwrap();
    assert_eq!(result.rules_version, "native-window-5");
    let [section] = result.sections.as_slice() else { panic!() };
    assert!(result.gaps.is_empty());
    assert_eq!(section.inputs.len(), 2);
    assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, "100");
    let workload = section.analysis.workload.as_ref().unwrap();
    assert_eq!(workload.window_hours, Some(2.0));
    assert_eq!(workload.total_executions, 100.0);
    assert_eq!(workload.total_time_ms, expected_time);
    assert_eq!(workload.total_cpu_ms, Some(expected_cpu));
    let [query] = workload.queries.as_slice() else { panic!() };
    assert_eq!(query.executions, 100.0);
    assert_eq!(query.mean_time_ms, expected_time / 100.0);
    assert_eq!(query.stddev_time_ms, None);
    assert_eq!(query.first_seen.as_ref(), Some(&first_endpoint));
    assert_eq!(query.last_seen.as_ref(), Some(&last_endpoint));
    assert_eq!(query.plans.len(), 2);
    assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(60.0));
    assert!(section.analysis.findings.iter().any(|finding| finding.check == "parameter-sensitive"));
    assert_eq!(section.inputs[0].original.capture, *first.capture());
    assert_eq!(section.inputs[1].original.capture, *next.capture());
    assert_ne!(section.inputs[0].original, section.inputs[1].original);
    assert_eq!(section.inputs[0].queries[0].measurements.len(), 3);
}

#[tokio::test]
async fn a_window_ranks_its_statements_by_what_they_did_in_all_its_hours() {
    async fn recorded(hour: u32, sequence: u64) -> EvidenceCapture {
        let (mut source, mut rows) = query_runtime_fragments_for(culprit_portable_roster::engine_ids::MSSQL, false);
        let CollectionTarget::Database(database) = &mut source.target else { panic!() };
        database.incarnation = Some("controlled-native-database-epoch".into());
        move_interval(&mut source, &mut rows, hour, hour + 1);
        hash_queries(&source, &mut rows, "0A");
        capture(source, rows, sequence).await
    }
    let (first, second, third) = (recorded(6, 1).await, recorded(7, 2).await, recorded(8, 3).await);
    let report = analyze_window(&[&third, &first, &second], &window(6, 9)).unwrap();
    let [section] = report.sections.as_slice() else { panic!("the hours follow each other") };
    let ranked = section.analysis.workload.as_ref().unwrap().contributors.as_ref().unwrap();
    assert!(ranked.is_valid());
    let [statement] = ranked.statements.as_slice() else { panic!("one statement ran") };
    assert_eq!((statement.members.len(), statement.members[0].periods.len()), (1, 3));
    let share = ranked.share(statement, WorkMeasure::Elapsed).unwrap();
    assert_eq!((share.own, share.whole, share.calls), (15.0, 15.0, Some(15.0)));
    assert_eq!((share.periods, share.expected_periods), (3, 3));
    assert_eq!((share.from.as_str(), share.until.as_str()), ("2020-01-01T06:00:00Z", "2020-01-01T09:00:00Z"));
}

#[tokio::test]
async fn query_and_plan_read_counts_follow_their_own_executions_across_intervals() {
    use culprit_model::runtime_measurement::RuntimeMetric;

    async fn measured(hour: u32, sequence: u64, average: f64, physical: bool) -> EvidenceCapture {
        let (source, mut rows) = case(hour, Some("controlled-native-database-epoch"));
        for row in &mut rows {
            let TelemetryRecord::QueryRuntime(runtime) = row else { continue };
            let pages = RuntimeMetricUnit::Pages { bytes_per_page: 8192 };
            runtime.metrics.push(RuntimeMetric::average(RuntimeMetricKey::LogicalReads, pages, average));
            if physical {
                runtime.metrics.push(RuntimeMetric::average(RuntimeMetricKey::PhysicalReads, pages, 0.0));
            }
        }
        capture(source, rows, sequence).await
    }

    let first = measured(6, 1, 2.0, true).await;
    let second = measured(7, 2, 5.0, false).await;
    let report = analyze_window(&[&second, &first], &window(6, 8)).unwrap();
    let [section] = report.sections.as_slice() else { panic!() };
    let [query] = section.analysis.workload.as_ref().unwrap().queries.as_slice() else { panic!() };
    assert_eq!(query.logical_reads, Some(350.0));
    assert_eq!(query.physical_reads, None);
    assert_eq!(query.plans.len(), 2);
    for plan in &query.plans {
        assert_eq!(plan.logical_reads, Some(3.5 * plan.executions));
    }
}

#[tokio::test]
async fn retained_plan_coverage_belongs_to_the_declaring_engine_without_losing_plan_capability() {
    use culprit_core::retained_synthesis::collected_evidence::{
        analyze_original_for_findings, catalogs::CatalogContext,
    };
    use culprit_model::{Capability, coverage::SourceState};
    use culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE;
    use culprit_portable_roster::engine_ids;

    for (engine, expected) in [(engine_ids::MSSQL, Some(SourceState::Partial)), (engine_ids::POSTGRES, None)] {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let (mut source, mut rows) = case(6, Some("controlled-native-database-epoch"));
        let CollectionTarget::Database(database) = &mut source.target else { panic!() };
        database.engine = engine.clone();
        let native_plan = if engine == engine_ids::MSSQL {
            include_str!("insights/mssql-loops.sqlplan")
        } else {
            include_str!("insights/pg-heap-fetches.json")
        };
        let owner = roster.require(&engine).unwrap();
        for row in &mut rows {
            if let TelemetryRecord::PlanDefinition(plan) = row {
                plan.plan = culprit_plans::redact::plan_in(native_plan, owner.plan_policy());
                assert!(plan.plan.is_available(), "{engine:?}");
            }
        }
        rebind(&source, &mut rows);
        // Full plan text is stored in recovery. A projection-only read cannot exercise plan coverage.
        let capture = recover_plans(source, rows, 1).await;
        assert!(capture.is_read_complete(), "{engine:?}: {:?}", capture.gaps());
        let mut inspected = false;
        analyze_original_for_findings(
            &capture.verified_original().unwrap(),
            capture.range_id(),
            &culprit_core::analysis::Pipeline::builtin(),
            &CatalogContext::default(),
            &roster,
            &mut |report| {
                let snapshot = &report.snapshot;
                assert_eq!(snapshot.server.engine, engine);
                let selected = snapshot.workload.as_ref().unwrap().queries[0].plan.as_ref().unwrap();
                assert_eq!(selected.engine, engine);
                assert!(snapshot.server.capabilities.contains(&Capability::QueryPlans));
                assert_eq!(snapshot.source_outcome(RETAINED_PLANS_SOURCE).map(|row| row.state), expected);
                inspected = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(inspected);
    }
}

#[tokio::test]
async fn retained_plan_provenance_follows_measured_variants_in_either_interval_order() {
    for (with_plans, without_plans) in [(7, 6), (6, 7)] {
        let measured = standard(with_plans, u64::from(with_plans)).await;
        let original = analyze_in(
            &measured,
            None,
            &culprit_core::analysis::Pipeline::builtin(),
            crate::fixture_admission::fixture_roster(),
        )
        .unwrap();
        let selected = original.analyses[0].workload.as_ref().unwrap().queries[0].plan_history.as_ref().unwrap();
        assert_eq!(selected.kind, culprit_model::workload::PlanHistoryKind::Workload);
        assert!(selected.captured_plan_id.is_some());

        let (source, mut rows) = case(without_plans, Some("controlled-native-database-epoch"));
        rows.retain(|row| !matches!(row, TelemetryRecord::PlanDefinition(_)));
        for key in rows.iter_mut().filter_map(measurement_key) {
            remove_measured_plan(key);
        }
        let query_only = capture(source, rows, u64::from(without_plans)).await;
        let result = analyze_window(&[&query_only, &measured], &window(6, 8)).unwrap();
        let [section] = result.sections.as_slice() else { panic!() };
        let [query] = section.analysis.workload.as_ref().unwrap().queries.as_slice() else { panic!() };
        assert_eq!(query.executions, 100.0);
        assert_eq!(query.plans.len(), 2);
        assert_eq!(query.plans.iter().map(|plan| plan.executions).sum::<f64>(), 50.0);
        assert_eq!(query.plan_id, selected.captured_plan_id);
        assert_eq!(serde_json::to_value(query.plan_history.as_ref()).unwrap(), serde_json::to_value(selected).unwrap());
    }
}

#[tokio::test]
async fn newest_same_owner_interval_revision_replaces_prior_counts_and_retains_exact_superseded_receipt() {
    let old = standard(6, 1).await;
    let (source, mut rows) = case(6, Some("controlled-native-database-epoch"));
    let runtime = rows
        .iter_mut()
        .find_map(|row| match row {
            TelemetryRecord::QueryRuntime(runtime) => Some(runtime),
            _ => None,
        })
        .unwrap();
    runtime.executions = culprit_model::Counter::new(11);
    let new = capture(source, rows, 2).await;
    let result = analyze_window(&[&old, &new], &window(6, 7)).unwrap();
    let [section] = result.sections.as_slice() else { panic!() };
    assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, "60");
    assert_eq!(result.superseded.len(), 1);
    assert_eq!(result.superseded[0].previous.capture, *old.capture());
    assert_eq!(result.superseded[0].selected.capture, *new.capture());
    assert!(result.gaps.is_empty());

    // Archive discovery must choose the same original before downloading any bodies.
    let header =
        |capture: &EvidenceCapture| culprit_evidence::original_projection::references::from_capture(capture).unwrap();
    let headers = [(header(&new), new.source()), (header(&old), old.source())];
    let superseded = culprit_evidence::original_projection::window::history_supersessions::<
        culprit_core::evidence::NativeRange,
    >(&window(6, 7), headers.iter().map(|(receipt, source)| (receipt, *source)), &|| Ok(()))
    .unwrap();
    assert_eq!(serde_json::to_value(superseded).unwrap(), serde_json::to_value(&result.superseded).unwrap());

    let newest_first = analyze_window(&[&new, &old, &new], &window(6, 7)).unwrap();
    assert_eq!(serde_json::to_value(newest_first).unwrap(), serde_json::to_value(result).unwrap());
}

/// The collector publishes an hour once it has the SQL and plans of the costliest queries, and again with the rest. A
/// reader takes only the newer capture, so either of them alone has to count every execution.
#[tokio::test]
async fn an_hour_published_before_all_its_plans_arrived_counts_every_execution_once() {
    let (source, complete) = case(6, Some("controlled-native-database-epoch"));
    let mut early = complete.clone();
    let mut awaited = 0;
    for row in &mut early {
        if let TelemetryRecord::PlanDefinition(plan) = row {
            plan.plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            awaited += 1;
        }
    }
    assert!(awaited > 0);
    let early = capture(source.clone(), early, 1).await;
    let complete = capture(source, complete, 2).await;
    for captures in [&[&early][..], &[&complete], &[&early, &complete], &[&complete, &early]] {
        let result = analyze_window(captures, &window(6, 7)).unwrap();
        let [section] = result.sections.as_slice() else { panic!() };
        assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, "50");
        assert_eq!(section.analysis.workload.as_ref().unwrap().queries[0].plans.len(), 2);
        let superseded = result.superseded.iter().map(|pair| &pair.previous.capture).collect::<Vec<_>>();
        assert_eq!(superseded, if captures.len() == 2 { vec![early.capture()] } else { vec![] });
    }
}
#[tokio::test]
async fn native_epoch_and_unknown_identity_never_become_one_time_window_total() {
    for epoch in [Some("another-native-database-epoch"), None] {
        let first = standard(6, 1).await;
        let (source, rows) = case(7, epoch);
        let next = capture(source, rows, 2).await;
        let result = analyze_window(&[&first, &next], &window(6, 8)).unwrap();
        assert_eq!(result.sections.len(), 2);
        assert!(
            result.sections.iter().all(|section| section.analysis.runtime_totals.as_ref().unwrap().executions == "50")
        );
        if epoch.is_none() {
            assert!(result.gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::UnqualifiedScope { .. })));
        }
    }
}
#[tokio::test]
async fn overlapping_native_intervals_and_changed_native_definition_bodies_remain_separate_evidence_sections() {
    let first = standard(6, 1).await;
    let (mut source, mut rows) = case(7, Some("controlled-native-database-epoch"));
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.interval.from = "2020-01-01T06:30:00Z".into();
    let overlap = capture(source, rows.clone(), 2).await;
    let result = analyze_window(&[&first, &overlap], &window(6, 8)).unwrap();
    assert_eq!(result.sections.len(), 2);
    assert!(result.gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::OverlappingIntervals { .. })));
    let (source, original_rows) = case(7, Some("controlled-native-database-epoch"));
    rows = original_rows;
    let query = rows
        .iter_mut()
        .find_map(|row| match row {
            TelemetryRecord::QueryDefinition(query) => Some(query),
            _ => None,
        })
        .unwrap();
    let id = source.target.engine();
    let owner = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap().require(&id).unwrap();
    query.sql = DefinitionPayload::sql_with_grammar("SELECT DIFFERENT FROM public.orders", owner.grammar());
    let changed = capture(source, rows, 3).await;
    let result = analyze_window(&[&first, &changed], &window(6, 8)).unwrap();
    assert_eq!(result.sections.len(), 2);
    assert!(result.gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::ConflictingDefinition { .. })));
}
#[tokio::test]
async fn a_long_native_interval_keeps_every_overlapping_receipt_out_of_the_contiguous_tail() {
    let (mut source, mut rows) = case(6, Some("controlled-native-database-epoch"));
    move_interval(&mut source, &mut rows, 6, 10);
    let long = capture(source, rows, 1).await;
    let first = standard(7, 2).await;
    let middle = standard(8, 3).await;
    let last = standard(9, 4).await;
    let next = standard(10, 5).await;
    let end = standard(11, 6).await;
    let result = analyze_window(&[&last, &end, &first, &long, &next, &middle], &window(6, 12)).unwrap();

    let overlapping = result
        .gaps
        .iter()
        .filter_map(|gap| match gap {
            CollectedWindowGap::OverlappingIntervals { originals } => Some(originals),
            _ => None,
        })
        .flatten()
        .map(|original| &original.capture)
        .collect::<Vec<_>>();
    assert_eq!(overlapping, [long.capture(), first.capture(), middle.capture(), last.capture()]);
    let (tail, isolated) = result.sections.split_last().unwrap();
    assert_eq!(isolated.len(), 4);
    for (section, receipt) in isolated.iter().zip([&long, &first, &middle, &last]) {
        assert_eq!(section.inputs.len(), 1);
        assert_eq!(section.inputs[0].original.capture, *receipt.capture());
        assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, "50");
        assert!(section.comparison.changes.is_none());
    }
    assert_eq!(tail.inputs.len(), 2);
    assert_eq!(tail.inputs[0].original.capture, *next.capture());
    assert_eq!(tail.inputs[1].original.capture, *end.capture());
    assert_eq!(tail.analysis.runtime_totals.as_ref().unwrap().executions, "100");
    assert_eq!(tail.analysis.workload.as_ref().unwrap().window_hours, Some(2.0));
}

fn context_pair(hour: u32, restricted: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    use crate::capture_fixtures::query_cohorts::{QueryCohortCase, query_cohort_evidence};

    let (mut source, mut rows) = query_cohort_evidence(QueryCohortCase::OtherContext);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = Some("controlled-native-database-epoch".into());
    move_interval(&mut source, &mut rows, hour, hour + 1);
    rebind(&source, &mut rows);
    for row in &mut rows {
        if let TelemetryRecord::QueryDefinition(query) = row
            && restricted
            && query.identity.qualifiers["context_settings_id"] == "5"
        {
            query.sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        }
    }
    (source, rows)
}

#[derive(Clone, Copy, Debug)]
enum PlanEvidence {
    Measured,
    QueryOnly,
    PlanOnly,
    IndependentCache,
}

fn remove_measured_plan(key: &mut NativeMeasurementKey) {
    key.native.qualifiers.remove("plan_id");
    key.references.plan = None;
}

async fn plan_interval(hour: u32, evidence: PlanEvidence) -> EvidenceCapture {
    let (source, mut rows) = context_pair(hour, matches!(evidence, PlanEvidence::PlanOnly));
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let plan = rows
        .iter_mut()
        .find_map(|row| match row {
            TelemetryRecord::PlanDefinition(plan) if plan.identity.query.qualifiers["context_settings_id"] == "5" => {
                Some(plan)
            }
            _ => None,
        })
        .expect("the controlled context has a recorded plan");
    plan.plan = match evidence {
        PlanEvidence::QueryOnly => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted },
        _ => culprit_plans::redact::plan_in(include_str!("insights/pg-heap-fetches.json"), owner.plan_policy()),
    };
    if matches!(evidence, PlanEvidence::IndependentCache) {
        // The cache keeps its own identity. An unresolved reference would instead claim a measured plan.
        plan.query_definition_id = None;
        let id = plan.id.clone();
        let mut detached = 0;
        for key in rows.iter_mut().filter_map(measurement_key) {
            if key.references.plan.as_ref().and_then(|reference| reference.definition_id.as_ref()) == Some(&id) {
                remove_measured_plan(key);
                detached += 1;
            }
        }
        assert!(detached > 0);
    }
    let capture = recover_plans(source, rows, u64::from(hour)).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    capture
}

#[tokio::test]
async fn retained_plan_body_requires_a_matching_admitted_measurement_in_its_original_interval() {
    for (missing_hour, donor_hour) in [(6, 7), (7, 6)] {
        let missing = plan_interval(missing_hour, PlanEvidence::QueryOnly).await;
        for (evidence, executions, measured_variant, available) in [
            (PlanEvidence::Measured, 20.0, 20.0, true),
            (PlanEvidence::IndependentCache, 20.0, 10.0, false),
            (PlanEvidence::PlanOnly, 10.0, 10.0, false),
        ] {
            let donor = plan_interval(donor_hour, evidence).await;
            let result = analyze_window(&[&donor, &missing], &window(6, 8)).unwrap();
            let [section] = result.sections.as_slice() else { panic!() };
            let workload = section.analysis.workload.as_ref().unwrap();
            assert_eq!(workload.total_executions, 100.0);
            let query = workload
                .queries
                .iter()
                .find(|query| query.native_identity.as_ref().unwrap().qualifiers["context_settings_id"] == "5")
                .unwrap();
            assert_eq!(query.executions, executions);
            let [variant] = query.plans.as_slice() else { panic!() };
            assert_eq!(query.plan_id.as_ref(), Some(&variant.id));
            assert_eq!(variant.executions, measured_variant, "{evidence:?}");
            let reference = section.plan_references.get(&variant.id);
            assert_eq!(reference.is_some(), available, "{evidence:?}");
            if let Some(reference) = reference {
                assert_eq!(&reference.capture, donor.capture());
                assert_eq!(reference.stream, culprit_protocol::TelemetryStream::PlanDefinitions);
            }
            assert_eq!(
                query.plan.is_some(),
                available,
                "only an admitted measurement may supply the plan body: {evidence:?}"
            );
        }
    }
}

#[tokio::test]
async fn oversized_windows_defer_only_retrievable_plans_and_recheck_the_limit() {
    use culprit_evidence::original_projection::analysis::fit_output;

    let donor = plan_interval(6, PlanEvidence::Measured).await;
    let mut full = analyze_window(&[&donor], &window(6, 7)).unwrap();
    let size = serde_json::to_vec(&full).unwrap().len();
    fit_output(&mut full, size, |_| panic!("in-budget windows keep their inline plans")).unwrap();
    let mut compact = full.clone();
    compact.defer_referenced_plans();
    let expected = serde_json::to_vec(&compact).unwrap();
    assert!(expected.len() < size);
    fit_output(&mut full, expected.len(), |window| window.defer_referenced_plans()).unwrap();
    assert_eq!(serde_json::to_vec(&full).unwrap(), expected);
    assert!(fit_output(&mut full, expected.len() - 1, |window| window.defer_referenced_plans()).is_err());
}

async fn space_usage_capture(hour: u32, restricted: bool) -> EvidenceCapture {
    use culprit_model::runtime_measurement::RuntimeMetric;

    let (source, mut rows) = context_pair(hour, restricted);
    for row in &mut rows {
        if let TelemetryRecord::QueryRuntime(runtime) = row {
            runtime.metrics.push(RuntimeMetric::average(
                RuntimeMetricKey::TemporaryStorage,
                RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                if restricted { 60.0 } else { 2.0 },
            ));
        }
    }
    capture(source, rows, u64::from(hour)).await
}

#[tokio::test]
async fn window_space_usage_keeps_the_same_receipts_as_the_projected_execution_count() {
    use culprit_model::workload::StatementTemporaryWork;

    for restricted_first in [true, false] {
        let first = space_usage_capture(6, restricted_first).await;
        let next = space_usage_capture(7, !restricted_first).await;
        let result = analyze_window(&[&next, &first], &window(6, 8)).unwrap();
        let [section] = result.sections.as_slice() else { panic!() };
        let workload = section.analysis.workload.as_ref().unwrap();
        // The total includes all known cost. The restricted ten executions lack the
        // statement body and cannot be attached to the visible query in the other hour.
        assert_eq!(workload.total_executions, 100.0);
        assert_eq!(section.inputs[usize::from(!restricted_first)].queries.len(), 1);
        assert_eq!(section.inputs[usize::from(restricted_first)].queries.len(), 2);
        assert!(
            section
                .analysis
                .limitations
                .iter()
                .any(|limit| limit.reason == CollectedAnalysisLimit::QueryTextUnavailable)
        );
        assert_eq!(workload.queries.len(), 2);
        for query in &workload.queries {
            let context = &query.native_identity.as_ref().unwrap().qualifiers["context_settings_id"];
            let (executions, pages) = match context.as_str() {
                "5" => (10.0, 10.0 * 2.0),
                "6" => (80.0, 40.0 * (60.0 + 2.0)),
                _ => panic!("unexpected native statement"),
            };
            assert_eq!(query.executions, executions);
            let Some(StatementTemporaryWork::SpaceUsage { usage_pages_total, .. }) = &query.temporary_work else {
                panic!()
            };
            assert_eq!(*usage_pages_total, pages, "context {context}, restricted first {restricted_first}");
        }
    }
}

#[tokio::test]
async fn missing_native_mean_withholds_the_joint_denominator_but_preserves_exact_executions_and_original_fragments() {
    let first = standard(6, 1).await;
    let (source, mut rows) = case(7, Some("controlled-native-database-epoch"));
    let runtime = rows
        .iter_mut()
        .find_map(|row| match row {
            TelemetryRecord::QueryRuntime(runtime) => Some(runtime),
            _ => None,
        })
        .unwrap();
    runtime.metrics.iter_mut().find(|metric| metric.key == RuntimeMetricKey::Duration).unwrap().average = None;
    let next = capture(source, rows, 2).await;
    let result = analyze_window(&[&first, &next], &window(6, 8)).unwrap();
    let [section] = result.sections.as_slice() else { panic!() };
    let totals = section.analysis.runtime_totals.as_ref().unwrap();
    assert_eq!(totals.executions, "100");
    assert!(matches!(totals.duration, CollectedRuntimeTimeTotal::Incomplete));
    assert!(section.analysis.workload.is_none());
    assert_eq!(section.inputs.len(), 2);
    assert!(!section.inputs[0].queries.is_empty());
    assert_eq!(section.inputs[1].runtime_rows, Some(3));
    assert_eq!(section.inputs[1].original.capture, *next.capture());
    assert!(next.records().iter().any(|row|matches!(&row.row().record,TelemetryRecord::QueryRuntime(runtime) if runtime.metric(&RuntimeMetricKey::Duration).is_some_and(|duration|duration.average.is_none() && duration.minimum.is_some()) && runtime.first_execution_at.is_some() && runtime.last_execution_at.is_some())));
    assert!(
        section
            .analysis
            .limitations
            .iter()
            .any(|limit| limit.reason == CollectedAnalysisLimit::RuntimeDenominatorUnavailable)
    );
}
#[tokio::test]
async fn native_interval_edges_are_expanded_not_prorated_and_uncovered_gaps_remain_explicit() {
    let first = standard(6, 1).await;
    let next = standard(8, 2).await;
    let result = analyze_window(&[&first, &next], &window(6, 9)).unwrap();
    assert_eq!(result.sections.len(), 2);
    assert!(result.gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::SectionDoesNotCoverWindow { .. })));
    let selected =
        PublishedResourceWindow { from: "2020-01-01T06:30:00Z".into(), until: "2020-01-01T06:45:00Z".into() };
    let result = analyze_window(&[&first], &selected).unwrap();
    let full_interval = PublishedResourceWindow {
        from: canonical_time("2020-01-01T06:00:00Z").unwrap(),
        until: canonical_time("2020-01-01T07:00:00Z").unwrap(),
    };
    assert_eq!(result.sections[0].observed, full_interval);
    assert_eq!(result.sections[0].analysis.runtime_totals.as_ref().unwrap().executions, "50");
    assert!(result.gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::NativeBoundaryExpanded { .. })));
}
#[tokio::test]
async fn pure_window_cancellation_and_input_ceiling_refuse_output_without_reopening_originals() {
    use std::cell::Cell;
    let capture = standard(6, 1).await;
    let original = capture.verified_original().unwrap();
    let originals: [&culprit_core::evidence::NativeProjection<'_>; 1] = [&original];
    let calls = Cell::new(0);
    let error = analyze_originals(
        &originals,
        &window(6, 7),
        &culprit_core::analysis::Pipeline::builtin(),
        &culprit_portable_roster::builtin_roster(),
        &|| {
            calls.set(calls.get() + 1);
            if calls.get() > 2 { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
        },
    )
    .unwrap_err();
    assert_eq!(error.detail, CollectionStop::Cancelled.error().detail);
    let copies = vec![&capture; MAX_COLLECTED_WINDOW_INPUTS + 1];
    assert_eq!(analyze_window(&copies, &window(6, 7)).unwrap_err().detail, DeliveryProblem::Capacity.error().detail);
    assert!(capture.is_read_complete());
    assert_eq!(capture.records().len(), 8);
}

#[tokio::test]
async fn borrowed_window_inputs_enforce_the_same_window_and_capacity_before_grouping() {
    let capture = standard(6, 1).await;
    let verified = capture.verified_original().unwrap();
    let original = &verified;
    let analyze = |count, requested: &PublishedResourceWindow| {
        analyze_originals(
            &vec![original; count],
            requested,
            &culprit_core::analysis::Pipeline::builtin(),
            crate::fixture_admission::fixture_roster(),
            &|| Ok(()),
        )
    };
    let invalid = window(6, 6);
    assert_eq!(analyze(0, &invalid).unwrap_err().detail, DeliveryProblem::InvalidContract.error().detail);
    assert_eq!(
        analyze(MAX_COLLECTED_WINDOW_INPUTS + 1, &window(6, 7)).unwrap_err().detail,
        DeliveryProblem::Capacity.error().detail
    );
}

#[tokio::test]
async fn exact_execution_sum_can_exceed_a_native_u64_without_inventing_a_float_denominator() {
    let mut captures = Vec::new();
    for (hour, sequence) in [(6, 1), (7, 2)] {
        let (source, mut rows) = case(hour, Some("controlled-native-database-epoch"));
        for row in &mut rows {
            if let TelemetryRecord::QueryRuntime(runtime) = row {
                runtime.executions = culprit_model::Counter::new(u64::MAX);
            }
        }
        captures.push(capture(source, rows, sequence).await);
    }
    let result = analyze_window(&captures.iter().collect::<Vec<_>>(), &window(6, 8)).unwrap();
    let [section] = result.sections.as_slice() else { panic!() };
    assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, (u128::from(u64::MAX) * 6).to_string());
    assert!(section.analysis.workload.is_none());
    assert!(section.inputs.iter().all(|input| input.runtime_rows == Some(3)));
}

#[tokio::test]
async fn separately_bound_native_replica_populations_receive_independent_joint_workloads() {
    let mut captures = Vec::new();
    for (hour, sequence) in [(6, 1), (7, 2)] {
        let (mut source, mut rows) = crate::capture_fixtures::query_populations::query_population_evidence();
        let CollectionTarget::Database(database) = &mut source.target else { panic!() };
        database.incarnation = Some("controlled-native-database-epoch".into());
        move_interval(&mut source, &mut rows, hour, hour + 1);
        rebind(&source, &mut rows);
        captures.push(capture(source, rows, sequence).await);
    }
    let original = analyze_in(
        &captures[0],
        None,
        &culprit_core::analysis::Pipeline::builtin(),
        crate::fixture_admission::fixture_roster(),
    )
    .unwrap();
    assert_eq!(original.analyses.len(), 2);
    let result = analyze_window(&captures.iter().collect::<Vec<_>>(), &window(6, 8)).unwrap();
    assert_eq!(result.sections.len(), 2);
    for part in &original.analyses {
        let section = result.sections.iter().find(|section| section.population == part.population).unwrap();
        assert_eq!(section.inputs.len(), 2);
        assert_eq!(
            section.analysis.runtime_totals.as_ref().unwrap().executions,
            (part.runtime_totals.as_ref().unwrap().executions.parse::<u128>().unwrap() * 2).to_string()
        );
        assert!(matches!(section.population, CollectedQueryPopulation::Population { .. }));
    }
}

#[test]
fn an_empty_native_window_is_unavailable_instead_of_a_healthy_empty_analysis() {
    let result = analyze_window(&[], &window(6, 8)).unwrap();
    assert!(result.sections.is_empty());
    assert!(matches!(result.gaps.as_slice(), [CollectedWindowGap::NoNativeIntervals]));
}

async fn with_wait_total(hour: u32, total: MeasurementValue) -> EvidenceCapture {
    let (source, mut rows) = case(hour, Some("controlled-native-database-epoch"));
    let mut totals = [total, MeasurementValue::count(0)].into_iter();
    for row in &mut rows {
        if let TelemetryRecord::QueryWaits(wait) = row {
            wait.total = totals.next();
        }
    }
    assert_eq!(totals.next(), None);
    capture(source, rows, u64::from(hour)).await
}

#[tokio::test]
async fn disjoint_zero_waits_are_measured_and_overflow_is_refused() {
    let first = with_wait_total(6, MeasurementValue::count(0)).await;
    let second = with_wait_total(7, MeasurementValue::Real(0.0)).await;
    let result = analyze_window(&[&first, &second], &window(6, 8)).unwrap();
    let [section] = result.sections.as_slice() else { panic!() };
    let [query] = section.analysis.workload.as_ref().unwrap().queries.as_slice() else { panic!() };
    assert_eq!(query.measured_wait_ms(WaitClass::Lock), Some(0.0));
    assert_eq!(query.observed_wait_ms(WaitClass::Lock), None);
    assert!(!section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::CounterPrecision));

    let first = with_wait_total(6, MeasurementValue::Real(f64::MAX)).await;
    let second = with_wait_total(7, MeasurementValue::Real(f64::MAX)).await;
    let error = analyze_window(&[&first, &second], &window(6, 8)).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
}

#[tokio::test]
async fn disjoint_positive_wait_fragments_cannot_vanish_into_a_complete_window_in_either_order() {
    use culprit_model::native_counters::MAX_EXACT_COUNT;

    for [early, late] in [[1, MAX_EXACT_COUNT], [MAX_EXACT_COUNT, 1]] {
        let first = with_wait_total(6, MeasurementValue::count(early)).await;
        let second = with_wait_total(7, MeasurementValue::count(late)).await;
        let result = analyze_window(&[&first, &second], &window(6, 8)).unwrap();
        let [section] = result.sections.as_slice() else { panic!() };
        let [query] = section.analysis.workload.as_ref().unwrap().queries.as_slice() else { panic!() };
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(MAX_EXACT_COUNT as f64));
        assert_eq!(section.analysis.runtime_totals.as_ref().unwrap().executions, "100");
        assert!(
            section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::CounterPrecision)
        );
    }
}

#[tokio::test]
async fn an_unselected_wait_family_withholds_zero_and_retains_independently_observed_positive_waits() {
    let first = standard(6, 1).await;
    let (source, rows) = case(7, Some("controlled-native-database-epoch"));
    let second = ReadOnlyFixture::capture_selected(
        source,
        rows,
        2,
        "2020-01-02T12:00:00Z",
        &[EvidenceFamily::QueryRuntime, EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions],
    )
    .await;
    let result = analyze_window(&[&first, &second], &window(6, 8)).unwrap();
    let [section] = result.sections.as_slice() else { panic!() };
    let [query] = section.analysis.workload.as_ref().unwrap().queries.as_slice() else { panic!() };
    assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(30.0));
    assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
    assert!(
        section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::WaitFamilyIncomplete)
    );
    assert_eq!(section.inputs[1].wait_rows, None);
}
fn setting_source(primary: &CollectionDescription, complete: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let mut source = primary.clone();
    source.source = "controlled-retained-settings".into();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Settings,
        observed_from: "2020-01-01T03:00:00Z".into(),
        observed_until: "2020-01-01T03:00:01Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::observed(
            culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
            1,
            complete,
        )],
    });
    let rows = vec![TelemetryRecord::Setting(SettingObservation {
        source: culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
        namespace: "sys.database_scoped_configurations".into(),
        name: "MAXDOP".into(),
        scope: MeasurementScope::Database,
        nature: SettingNature::Configuration,
        value: Some("8".into()),
        value_in_use: None,
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    })];
    (source, rows)
}
#[tokio::test]
async fn catalog_as_of_uses_original_acquisition_scope_and_never_falls_back_over_a_newer_partial_head() {
    let original = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let period = original.source.query_history().unwrap().interval.clone();
    let primary_source = original.source.clone();
    let query = capture(original.source, original.records, 1).await;
    let (source, rows) = setting_source(&primary_source, true);
    let old = ReadOnlyFixture::capture_selected(
        source.clone(),
        rows.clone(),
        2,
        "2020-01-02T10:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let future = ReadOnlyFixture::capture_selected(
        source,
        rows,
        3,
        "2020-01-02T13:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let selected = PublishedResourceWindow { from: period.from, until: period.until };
    let result = analyze_window(&[&query, &old, &future], &selected).unwrap();
    let section = result.sections.first().unwrap();
    assert_eq!(section.catalog_inputs.len(), 1);
    assert_eq!(section.catalog_inputs[0].capture.capture, *old.capture());
    let provenance = section.catalog_inputs[0].catalog.as_ref().unwrap();
    assert_eq!(provenance.observed_from, canonical_time("2020-01-02T10:00:00Z").unwrap());
    assert!(
        matches!(&provenance.native_time,Some(DerivedCatalogTime::Utc{at}) if at==&canonical_time("2020-01-01T03:00:01Z").unwrap())
    );
    assert!(!section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::MissingSettings));
    let (source, rows) = setting_source(&primary_source, false);
    let partial = ReadOnlyFixture::capture_selected(
        source,
        rows,
        4,
        "2020-01-02T11:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let result = analyze_window(&[&query, &old, &partial, &future], &selected).unwrap();
    let section = result.sections.first().unwrap();
    assert!(section.catalog_inputs.is_empty());
    assert!(section.context_issues.contains(&DerivedContextIssue::PartialCatalog));
    assert!(section.analysis.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::MissingSettings));
    assert!(section.analysis.findings.iter().all(|finding| finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())));
}

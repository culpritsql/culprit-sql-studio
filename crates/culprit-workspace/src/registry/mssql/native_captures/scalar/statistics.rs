//! One owned alternative-context control over the same original scalar episode. A native statistics
//! refresh is observed separately; it never turns same-input work differences into an exclusive cause.

use super::*;
use culprit_model::plan::DefinitionPayload;
use culprit_mssql_provider::native_test_support::{current_statistics, used_statistic};
use culprit_plans::plan_compare::NativeRuntimeInputRelation;
use serde_json::json;

fn native_instant(value: &str) -> chrono::NaiveDateTime {
    // These are native offset-free statistic timestamps, never source UTC observation bounds. Exact
    // parsed instants may differ in fractional formatting; no rounding/tolerance or UTC is invented.
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").unwrap()
}

async fn changed_statistics(fixture: &OwnedSourceFixture, database: &str) {
    let directory = receipt_directory();
    let mut probe = Probe::counted(fixture, database, IndexCoverage::LookupRequired).await;
    let initial = probe.record(2, CacheExpectation::New).await;
    let original = probe.record_native(1, CacheExpectation::Reused(&initial.context)).await;
    assert_context(&original, ParameterValues::Different);
    let before = current_statistics(&mut probe).await;
    assert_eq!(before.table.database_id, original.context.database_id);
    let mut retained = Original::capture(&probe, &original).await;
    verify_actor_present(fixture, database, &probe.actor()).await;
    // Refresh only this nonce-owned statistic, then explicitly prepare the controlled counterpart.
    // FULLSCAN alone need not replace a cache incarnation. The separately paid sp_recompile is not
    // inferred from a handle or native cache flag; neither intervention isolates the work difference.
    // Application rows, statement text, index definitions and runtime inputs remain unchanged.
    probe.edit(ScalarEdit::RefreshStatistics).await;
    probe.edit(ScalarEdit::Recompile).await;
    let counterpart = probe.record_native(1, CacheExpectation::New).await;
    let after = current_statistics(&mut probe).await;
    assert_eq!(before.table, after.table);
    assert_eq!(before.statistics_id, after.statistics_id);
    assert_eq!(before.name, after.name);
    assert_eq!(original.context.database_id, counterpart.context.database_id);
    assert_ne!(
        native_instant(before.last_updated_without_offset.as_ref().unwrap()),
        native_instant(after.last_updated_without_offset.as_ref().unwrap())
    );
    assert_eq!(original.result, counterpart.result);
    let pair = native_runtime_pair(&original.plan, &counterpart.plan);
    assert_eq!(pair.relation(), NativeRuntimeInputRelation::Same);
    let used_before = used_statistic(&original.plan);
    let used_after = used_statistic(&counterpart.plan);
    assert_eq!(
        (&used_before.database, &used_before.schema, &used_before.table, &used_before.statistic),
        (&used_after.database, &used_after.schema, &used_after.table, &used_after.statistic)
    );
    // Showplan and the current statistics DMF expose independent timestamps. Keep both original
    // surfaces and require each to change; neither an exact match nor one statistics-blob version
    // follows from matching database/table/statistic labels. Do not round them into agreement.
    assert_ne!(native_instant(&used_before.updated_without_offset), native_instant(&used_after.updated_without_offset));
    let lookup = original.operator("Key Lookup");
    let scan = counterpart.operator("Clustered Index Scan");
    let lookup_reads = original.logical_reads("Key Lookup");
    let scan_reads = counterpart.logical_reads("Clustered Index Scan");
    assert!(lookup_reads >= 1000.0 && scan_reads < lookup_reads);
    let counterpart_name = "After statistics and explicit recompile";
    let comparison = {
        let [a, b] = plan_capture::scope().open_pair(&original.plan, &counterpart.plan).unwrap();
        culprit_plans::plan_compare::compare_native_pair_in(
            pair,
            a,
            b,
            "Original",
            counterpart_name,
            Default::default(),
        )
        .unwrap()
    };
    let limit = culprit_model::t!("core.plan_compare.scalar_reuse.limit");
    let scenario = comparison
        .scenarios
        .iter()
        .find(|scenario| {
            scenario.kind == culprit_plans::ScenarioKind::Parameters
                && scenario.a == Some(lookup.id)
                && scenario.b == Some(scan.id)
        })
        .expect("same-input measured work survives the observed statistics refresh");
    assert_eq!((scenario.a, scenario.b), (Some(lookup.id), Some(scan.id)));
    assert_eq!(
        scenario.detail.as_deref(),
        Some(
            format!(
                "{} {}",
                culprit_model::t!(
                    "core.plan_compare.scalar_reuse.detail",
                    reused = "Original",
                    scan = counterpart_name,
                    executions = culprit_model::format::count(lookup.act_executions.unwrap()),
                    lookup_reads = culprit_model::format::count(lookup_reads),
                    scan_reads = culprit_model::format::count(scan_reads)
                ),
                limit
            )
            .as_str()
        )
    );
    let actor = probe.actor();
    probe.edit(ScalarEdit::DropProcedure).await;
    probe.close().await.unwrap();
    retained.verify_after_actor_disappears(fixture, database, actor).await;
    let replayed = retained.explain();
    assert_eq!(
        super::retained_runtime_pair(&replayed, &counterpart.plan).relation(),
        NativeRuntimeInputRelation::Unavailable,
        "recovered/redacted facts cannot reconstruct the original runtime tuple"
    );
    let record = &retained.capture.records[retained.position];
    let TelemetryRecord::ObjectDefinition(record) = &record.record else { panic!("original retained source") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(native),
    )) = &record.fact
    else {
        panic!("original retained body")
    };
    let DefinitionPayload::Available { text, .. } = &native.batch_plan.payload else { panic!("original native body") };
    assert!(text.contains("OptimizerStatsUsage"));
    save_cost_receipt(
        &directory,
        "scalar-original-statistics-control",
        &json!({
            "successful":true,
            "original_manifest":retained.capture.manifest,
            "original_records":retained.capture.records,
            "before_statistics":before,"after_statistics":after,
            "used_statistic_before_last_update_without_offset":used_before.updated_without_offset,
            "used_statistic_after_last_update_without_offset":used_after.updated_without_offset,
            "comparison":comparison,
            "lookup_node":lookup.id,"lookup_logical_reads":lookup_reads,
            "scan_node":scan.id,"scan_logical_reads":scan_reads,
            "statistics_refresh_dispatches":1,"statistics_metadata_oracle_dispatches":2,
            "explicit_procedure_recompile_dispatches":1,
            "original_cache_identity":&original.context.identity,
            "counterpart_cache_identity":&counterpart.context.identity,
            "observed_cache_identity_changed":original.context.identity.key().unwrap()!=counterpart.context.identity.key().unwrap(),
            "original_native_retrieved_from_cache":original.plan.facts().parameter_context.as_ref().and_then(|context|context.retrieved_from_cache),
            "counterpart_native_retrieved_from_cache":counterpart.plan.facts().parameter_context.as_ref().and_then(|context|context.retrieved_from_cache),
            "owned_application_executions":3,"owned_actual_plan_capture_dispatches":9,
            "live_actor_generation_verification_dispatches":2,
            "live_actor_generation_verifier_session_setup_dispatches":1,
            "fixture_sql_dispatch_upper_bound_including_setup_and_original_source":59,
            "histogram_change_or_exclusive_parameter_cause_established":false,
            "statistics_refresh_alone_isolated_as_cause":false,
            "fresh_compilation_inferred_from_cache_flag":false,
            "cross_surface_statistics_timestamp_equality_established":false,
            "source_cost_qualified":false,
        }),
    )
    .unwrap();
}

#[tokio::test]
#[ignore = "requires SQL2022 nonce-owned scalar fixture and private receipt directory; statistics refresh is owned setup only"]
async fn owned_changed_statistics_keep_original_work_and_limits_after_recovery_without_exclusive_parameter_blame() {
    run_scalar_fixture("scalar_stats", changed_statistics).await;
}

use super::{Finding, PlanningTimeCheck};

use crate::QueryCosts;
use crate::SnapshotDraft as Snapshot;
use crate::analysis::waits::snapshot_with;
use culprit_model::Unit;
use culprit_model::{
    identity::{NativePlanIdentity, NativeQueryIdentity},
    workload::QueryVariantFamily,
};

fn measured(engine: culprit_model::EngineId, events: Option<f64>, text: &str) -> Snapshot {
    let mut snapshot = snapshot_with(engine.clone());
    let workload = snapshot.workload.as_mut().unwrap();
    let mut query = workload
        .queries
        .iter()
        .find(|query| !{
            let query: &crate::QueryStat = query;
            let roster = query
                .plan
                .as_ref()
                .map(|plan| culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap());
            let plans = roster.as_ref().map(|r| crate::CheckEngines::Admitted(r).plans());
            crate::analysis::support::check_monitoring_query(
                query,
                crate::analysis::support::check_query_plan(query, plans),
            )
        })
        .unwrap()
        .clone();
    query.text = text.into();
    let grammar = culprit_portable_roster::builtin_roster().require(&engine).expect("built-in engine").grammar();
    query.recompile_on_execution = culprit_model::plan::DefinitionPayload::detect_recompile_on_execution(text, grammar);
    query.executions = 100.0;
    query.total_time_ms = 2_000.0;
    query.mean_time_ms = 20.0;
    query.costs = Some(QueryCosts { plan_ms: Some(6_000.0), plans: events, ..Default::default() });
    workload.queries = vec![query];
    snapshot
}

fn diagnose(snapshot: &Snapshot) -> Finding {
    let mut findings = crate::analysis::checks::test_kit_run(&PlanningTimeCheck, snapshot);
    assert_eq!(findings.len(), 1);
    findings.remove(0)
}

#[test]
fn equal_more_or_fewer_compiles_than_runs_never_establish_reuse_or_authorize_a_database_change() {
    for events in [1.0, 10.0, 100.0, 300.0] {
        let snapshot = measured(
            culprit_portable_roster::engine_ids::MSSQL,
            Some(events),
            "SELECT id FROM dbo.orders WHERE status = @status",
        );
        let finding = diagnose(&snapshot);
        let metric = |key| finding.metrics.iter().find(|metric| metric.is(key)).unwrap().value;
        assert_eq!(metric("check.planning_time.metric.compiles"), events);
        assert_eq!(metric("check.planning_time.metric.per_compile"), 6_000.0 / events);
        assert_eq!(finding.queries[0].id, snapshot.workload.as_ref().unwrap().queries[0].id);
        assert!(!finding.summary.contains("new plan for every run"));
        assert!(!finding.summary.contains("plan reused"));
        let advice = finding.fix.as_ref().unwrap();
        assert!(advice.sql.is_none());
        assert!(advice.summary.contains("schema or statistics changes"), "{}", advice.summary);
        assert!(advice.summary.contains("parameter-sensitive variants"), "{}", advice.summary);
        assert!(finding.verify.iter().any(|step| step.contains("combined cost improves")));
    }
}

#[test]
fn only_an_observed_statement_recompile_directive_selects_the_conditional_hint_investigation() {
    let snapshot = measured(
        culprit_portable_roster::engine_ids::MSSQL,
        Some(10.0),
        "SELECT id FROM dbo.orders WHERE status = @status OPTION (RECOMPILE)",
    );

    let finding = diagnose(&snapshot);
    let advice = finding.fix.as_ref().unwrap();
    assert!(advice.sql.is_none());
    assert!(advice.summary.contains("keep the hint if"), "{}", advice.summary);
    assert!(finding.verify.iter().any(|step| step.contains("representative parameter values")));

    for text in [
        "SELECT id FROM dbo.orders WHERE status = @status /* OPTION (RECOMPILE) */",
        "SELECT id FROM dbo.orders WHERE note = N'OPTION (RECOMPILE)'",
    ] {
        let snapshot = measured(culprit_portable_roster::engine_ids::MSSQL, Some(100.0), text);

        assert!(diagnose(&snapshot).fix.as_ref().unwrap().sql.is_none());
    }
}

#[test]
fn missing_zero_or_invalid_event_counts_do_not_become_a_synthetic_one_compile_average() {
    for events in [None, Some(0.0), Some(-1.0), Some(f64::NAN), Some(f64::INFINITY)] {
        let snapshot = measured(culprit_portable_roster::engine_ids::MSSQL, events, "SELECT id FROM dbo.orders");

        let finding = diagnose(&snapshot);
        assert!(finding.metrics.iter().all(|metric| metric.unit != Unit::Ms));
        assert!(!finding.summary.contains("recorded compilations average"));
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
    }
}

#[test]
fn a_native_variant_family_does_not_turn_compilation_work_into_a_fragmented_cache_diagnosis() {
    let mut snapshot = measured(
        culprit_portable_roster::engine_ids::MSSQL,
        Some(100.0),
        "SELECT id FROM dbo.orders WHERE status = @status",
    );
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let variant = NativeQueryIdentity { query_id: "21".into(), qualifiers: Default::default() };
    let parent = NativeQueryIdentity { query_id: "10".into(), qualifiers: Default::default() };
    query.variant_family = Some(QueryVariantFamily {
        variant: variant.clone(),
        parent: parent.clone(),
        dispatcher: NativePlanIdentity { query: parent, plan_id: "11".into(), qualifiers: Default::default() },
    });
    query.native_identity = Some(variant);

    let finding = diagnose(&snapshot);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert!(!finding.summary.contains("fragment"));
}

#[test]
fn measured_postgres_planning_does_not_assert_missing_preparation_or_reuse() {
    let snapshot =
        measured(culprit_portable_roster::engine_ids::POSTGRES, Some(100.0), "SELECT id FROM orders WHERE status = $1");

    let finding = diagnose(&snapshot);
    assert!(!finding.summary.contains("new plan for every run"));
    assert!(finding.fix.as_ref().unwrap().summary.contains("generic or custom plans"));
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
}

#[test]
fn a_compile_count_without_measured_planning_work_does_not_create_a_compilation_finding() {
    let mut snapshot = measured(culprit_portable_roster::engine_ids::MSSQL, Some(100.0), "SELECT id FROM dbo.orders");
    snapshot.workload.as_mut().unwrap().queries[0].costs.as_mut().unwrap().plan_ms = None;
    assert!(crate::analysis::checks::test_kit_run(&PlanningTimeCheck, &snapshot).is_empty());
}

#[test]
fn compilation_directive_requires_compiling_history_and_visible_sql() {
    let text = "SELECT id FROM orders OPTION (RECOMPILE)";
    for (engine, text, advice) in [
        (culprit_portable_roster::engine_ids::MSSQL, text, "keep the hint if"),
        (
            culprit_portable_roster::engine_ids::MSSQL,
            "SELECT 'OPTION (RECOMPILE)' FROM orders",
            "schema or statistics changes",
        ),
        (culprit_portable_roster::engine_ids::POSTGRES, text, "generic or custom plans"),
    ] {
        let finding = diagnose(&measured(engine.clone(), Some(10.0), text));
        let fix = finding.fix.as_ref().unwrap();
        assert!(fix.summary.contains(advice), "{engine:?} · {text} · {}", fix.summary);
        assert!(fix.sql.is_none());
    }
    let ysql = measured(culprit_portable_roster::engine_ids::YUGABYTE, Some(10.0), text);
    assert!(crate::analysis::checks::test_kit_run(&PlanningTimeCheck, &ysql).is_empty());
}

/// R49b-L6: redacting the statement cuts `OPTION (RECOMPILE)`, and the investigation must still come from the fact
/// recorded before that cut.
#[test]
fn a_redacted_statement_keeps_the_recompile_investigation() {
    let roster = culprit_portable_roster::builtin_roster();
    let original = measured(
        culprit_portable_roster::engine_ids::MSSQL,
        Some(10.0),
        "SELECT id FROM dbo.orders WHERE status = @status OPTION (RECOMPILE)",
    );
    assert!(diagnose(&original).fix.as_ref().unwrap().summary.contains("keep the hint if"));

    let redacted = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let text = &redacted.workload.as_ref().unwrap().queries[0].text;
    assert!(!text.contains("RECOMPILE"), "{text}");
    let advice = diagnose(&redacted).fix.as_ref().unwrap().summary.clone();
    assert!(advice.contains("keep the hint if"), "{advice}");
}

#[test]
fn an_unrecorded_or_absent_directive_does_not_read_the_statement_text() {
    let commented = measured(
        culprit_portable_roster::engine_ids::MSSQL,
        Some(10.0),
        "SELECT id FROM dbo.orders WHERE status = @status /* OPTION (RECOMPILE) */",
    );
    assert_eq!(commented.workload.as_ref().unwrap().queries[0].recompile_on_execution, Some(false));
    assert!(!diagnose(&commented).fix.as_ref().unwrap().summary.contains("keep the hint if"));

    let mut unnamed = measured(
        culprit_portable_roster::engine_ids::MSSQL,
        Some(10.0),
        "SELECT id FROM dbo.orders WHERE status = @status OPTION (RECOMPILE)",
    );
    unnamed.workload.as_mut().unwrap().queries[0].recompile_on_execution = None;
    let advice = diagnose(&unnamed).fix.as_ref().unwrap().summary.clone();
    assert!(!advice.contains("keep the hint if"), "{advice}");
    assert!(advice.contains("schema or statistics changes"), "{advice}");
}

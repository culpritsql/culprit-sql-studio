use super::{CompilationPolicyCheck, t};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::views::compilation::{policy::tests::measured_recompile, tests::native};
use crate::{QueryCosts, telemetry::*};
use culprit_model::Counter;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::finding::{VerificationBasis, WorkloadDependency};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{Severity, Unit, finding::Actionability};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

fn recorded() -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    snapshot.workload = None;
    install(&mut snapshot);
    snapshot
}

/// Query Store saw one statement compile every time it ran.
pub(crate) fn install(snapshot: &mut Snapshot) {
    let mut database = snapshot.database_identity();
    database.incarnation = Some("synthetic-query-store-namespace".into());
    snapshot.identity = Some(database.clone());
    let mut row = measured_recompile();
    row.source = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id.into();
    culprit_mssql::facts::scan::set_query_compilation(
        snapshot,
        Some(CompilationSnapshot {
            context: Some(NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                observed_from: "2026-11-15T12:00:00Z".into(),
                observed_until: "2026-11-15T12:00:01Z".into(),
                database_writable: Some(true),
            }),
            source: row.source.to_string(),
            observed_from: "2026-11-15T12:00:00Z".into(),
            observed_until: "2026-11-15T12:00:01Z".into(),
            observations: vec![row],
        }),
    )
    .unwrap();
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
}

#[test]
fn recorded_policy_needs_no_runtime_denominator_and_cannot_borrow_live_waits_or_costs() {
    let snapshot = recorded();
    let finding = crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).remove(0);
    assert_eq!(finding.actionability, Actionability::Information);
    assert_eq!(finding.verification_basis, VerificationBasis::CounterChange);
    assert!(finding.queries.is_empty());
    assert!(finding.metrics.iter().all(|metric| metric.unit != Unit::Ratio));
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    let recorded_statement =
        match &culprit_mssql::facts::scan::query_compilation(&snapshot).unwrap().observations[0].body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlQueryCompilation(row),
            )) => &row.statement,
            _ => panic!(),
        };
    assert_eq!(recorded_statement.recompile_on_execution(), Some(true));
    assert_eq!(finding.facts.workload_dependency, Some(WorkloadDependency::Independent));
    assert_eq!(
        finding.title,
        t!(
            "view.compilation.entry.recompile_title",
            statement = "SELECT id FROM dbo.orders WHERE customer_id = ? OPTION (RECOMPILE)"
        )
    );
    assert!(!finding.title.contains("91234"));
    assert!(finding.caveats.contains(&t!("view.compilation.limit.lifetime")));
    assert!(finding.caveats.contains(&t!("view.compilation.limit.admission")));
}

#[test]
fn the_compiler_finding_and_report_preserve_identical_native_timings_and_memory() {
    let mut snapshot = recorded();
    let raw = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
    let timings = &mut native(&mut raw.observations[0]).timings;
    timings.last_duration_us = Some(Counter::new(9_007_199_254_740_993));
    timings.binding.last_cpu_us = Some(Counter::new(0));
    timings.optimization.average_duration_us = Some(12.5);

    let read = culprit_mssql::facts::scan::query_compilation(&snapshot).unwrap();
    let report = crate::analysis::views::compilation::tests::explain_native(
        &[&read.observations[0]],
        snapshot.source_outcome(&read.source),
    )
    .unwrap();
    let entry = &report.entries[0];
    let finding = crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).remove(0);
    assert_eq!(finding.title, entry.title);
    assert_eq!(finding.summary, entry.explanation.to_string());
    assert_eq!(finding.metrics, entry.metrics);
    for (key, text) in [
        ("view.compilation.metric.last_duration", "9007199254740993 µs"),
        ("view.compilation.metric.last_bind_cpu", "0 µs"),
        ("view.compilation.metric.average_optimize_duration", "12.5 µs"),
    ] {
        let metric = finding.metrics.iter().find(|metric| metric.is(key)).unwrap();
        assert_eq!(metric.text.as_deref(), Some(text));
    }
}

#[test]
fn comparable_material_compilation_keeps_its_supported_severity_and_impact_instead_of_a_historical_case() {
    let mut snapshot = recorded();
    let raw = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
    native(&mut raw.observations[0]).average_duration_us = 10_000_000.0;
    let identity = native(&mut raw.observations[0]).identity.clone();
    let template = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL).workload.unwrap();
    let mut workload = template;
    workload.window_start = Some("2020-01-01T06:00:00Z".into());
    workload.window_end = Some("2020-01-01T12:00:00Z".into());
    workload.window_hours = Some(6.0);
    let mut query =
        workload.queries.iter().find(|q| !crate::analysis::support::tests::monitored_plan(q)).unwrap().clone();
    query.id = "42".into();
    query.native_identity = Some(identity);
    query.text = "SELECT id FROM dbo.orders OPTION (RECOMPILE)".into();
    let grammar = culprit_portable_roster::builtin_roster().require(&snapshot.server.engine).unwrap().grammar();
    query.recompile_on_execution = DefinitionPayload::detect_recompile_on_execution(&query.text, grammar);
    assert_eq!(query.recompile_on_execution, Some(true));
    query.executions = 100.0;
    query.total_time_ms = 1_000.0;
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { plans: Some(12.0), plan_ms: Some(120_000.0), ..Default::default() },
        ..Default::default()
    });
    workload.queries = vec![query];
    snapshot.workload = Some(workload);
    assert!(crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).is_empty());
    let finding =
        crate::analysis::checks::test_kit_run(&crate::analysis::checks::signals::PlanningTimeCheck, &snapshot)
            .remove(0);
    assert_eq!(finding.severity, Severity::Medium);
    assert!(finding.metrics.iter().any(|metric| metric.unit == Unit::Ratio && metric.value > 0.9));
    assert!(finding.fix.as_ref().unwrap().summary.contains("keep the hint if"));
    let mut ambiguous = snapshot.clone();
    let queries = &mut ambiguous.workload.as_mut().unwrap().queries;
    let mut duplicate = queries[0].clone();
    duplicate.id = "another-statement".into();
    queries.push(duplicate);
    let ambiguous_history = crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &ambiguous).remove(0);
    assert!(ambiguous_history.queries.is_empty(), "ambiguous runtime cannot suppress or inherit historical evidence");
    snapshot.workload.as_mut().unwrap().queries[0].costs.as_mut().unwrap().plan_ms = None;
    let historical = crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).remove(0);
    assert_eq!(historical.queries[0].id, "42");
    assert_eq!(historical.subject.name, "42");
    snapshot.workload.as_mut().unwrap().queries[0]
        .native_identity
        .as_mut()
        .unwrap()
        .qualifiers
        .insert("context_settings_id".into(), "other-context".into());
    assert!(
        crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot)[0].queries.is_empty(),
        "another native incarnation cannot acquire the original SQL link"
    );
}

#[test]
fn incomplete_optional_policy_and_conflicting_native_rows_do_not_become_a_finding() {
    let mut snapshot = recorded();
    let raw = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
    native(&mut raw.observations[0]).statement =
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    assert!(crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).is_empty());
    let mut snapshot = recorded();
    let raw = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
    raw.observations.push(raw.observations[0].clone());
    assert!(
        crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).is_empty(),
        "duplicate native entry cannot choose a representative"
    );
}

#[test]
fn unknown_or_foreign_database_namespace_cannot_lend_a_query_link_or_comparable_cost_suppression() {
    let mut snapshot = recorded();
    let identity = match &culprit_mssql::facts::scan::query_compilation(&snapshot).unwrap().observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(row),
        )) => row.identity.clone(),
        _ => panic!(),
    };
    let mut workload =
        crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL).workload.unwrap();
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    query.native_identity = Some(identity);
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { plans: Some(12.0), plan_ms: Some(120_000.0), ..Default::default() },
        ..Default::default()
    });
    snapshot.workload = Some(workload);
    culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap().context = None;
    let finding = crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &snapshot).remove(0);
    assert!(finding.queries.is_empty());
    let mut foreign = recorded();
    let context = culprit_mssql::facts::scan::query_compilation_mut(&mut foreign).unwrap().context.as_mut().unwrap();
    if let CollectionTarget::Database(database) = &mut context.target {
        database.incarnation = Some("foreign-native-database".into());
    }
    assert!(crate::analysis::checks::test_kit_run(&CompilationPolicyCheck, &foreign).is_empty());
}

#[test]
fn sharing_cannot_make_a_foreign_query_store_namespace_the_recorded_database() {
    let roster = culprit_portable_roster::builtin_roster();
    let share = |snapshot: Snapshot| {
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap()).unwrap()
    };
    let local = share(recorded());
    let admitted = culprit_mssql::facts::scan::query_compilation(&local).unwrap();
    assert!(admitted.is_valid());
    assert_eq!(admitted.observations.len(), 1);

    let mut foreign = recorded();
    let context = culprit_mssql::facts::scan::query_compilation_mut(&mut foreign).unwrap().context.as_mut().unwrap();
    let CollectionTarget::Database(database) = &mut context.target else { panic!() };
    database.incarnation = Some("foreign-native-database".into());
    let original = culprit_mssql::facts::scan::query_compilation(&foreign).unwrap();
    assert!(original.is_valid());
    assert!(!original.fits_database(&foreign.database_identity()));
    let withheld = share(foreign);
    assert!(culprit_mssql::facts::scan::query_compilation(&withheld).is_none());
    assert!(withheld.sources.iter().any(|outcome| {
        outcome.source == culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id
            && outcome.state == SourceState::Unavailable
    }));
    assert_eq!(
        withheld
            .notes
            .iter()
            .filter(|note| note.collector == culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id)
            .count(),
        1
    );
}

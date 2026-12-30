use super::super::{
    BoundCompilationCase, CompilationComparisonIssue as Issue, CompilationComparisonReport, compare_cases,
};
use super::{CompileWork, from_endpoints};
use crate::query_store::compilation::{
    MssqlQueryCompilation,
    baseline::{CompilationBaseline, CompilationCounterPoint},
};
use culprit_model::Counter;
use culprit_model::{
    DatabaseIdentity, NativeQueryIdentity, ResetMarker, Result, SourceId, SourceOutcome, SourceState, format,
    plan::{DefinitionPayload, PayloadUnavailable},
    resources::CompilationMemory,
    t,
    workload::StatementOrigin,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, QueryIdGeneration, SourcePartition};

struct Row {
    key: String,
    native: MssqlQueryCompilation,
}

fn context(start: &str, end: &str) -> NativeReadContext {
    let mut database = DatabaseIdentity::server(crate::ID, "db", "private-host.invalid", 1433, None);
    database.incarnation = Some("native-logical-database".into());
    NativeReadContext {
        target: database.into(),
        partition: SourcePartition::Target,
        observed_from: start.into(),
        observed_until: end.into(),
        database_writable: Some(true),
    }
}

fn before() -> NativeReadContext {
    context("2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z")
}

fn source(state: SourceState) -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse("query compilation fixture").expect("a valid source identifier"),
        state,
        reason: None,
    }
}

fn observation(count: u64) -> Row {
    let native = MssqlQueryCompilation {
        query_ids: QueryIdGeneration::InTarget,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        origin: StatementOrigin::Unknown,
        identity: NativeQueryIdentity {
            query_id: "42".into(),
            qualifiers: [
                ("context_settings_id".into(), "5".into()),
                ("object_id".into(), "1999".into()),
                ("query_hash".into(), "0123456789ABCDEF".into()),
                ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
            ]
            .into(),
        },
        compilations: Counter::new(count),
        last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
        average_duration_us: 1500.5,
        timings: Default::default(),
        memory: Some(CompilationMemory { average_kb: Some(2048.5), last_kb: Some(1024.0), maximum_kb: Some(16384.0) }),
        seconds_since_first_compile: 21600,
        reset: ResetMarker::Unknown,
    };
    Row { key: native.key().unwrap(), native }
}

fn current(count: u64) -> Row {
    let mut row = observation(count);
    row.native.last_compile_at = "2020-01-01T12:00:30Z".into();
    row
}

fn baseline(row: &Row) -> CompilationBaseline {
    CompilationBaseline {
        source: "query compilation fixture".into(),
        context: Some(before()),
        source_state: Some(SourceState::Collected),
        query_ids: row.native.query_ids.clone(),
        points: vec![CompilationCounterPoint::from_compilation(&row.key, &row.native)],
        reference: None,
    }
}

fn compare(
    context: Option<&NativeReadContext>,
    rows: &[&Row],
    source: Option<&SourceOutcome>,
    previous: &CompilationBaseline,
) -> Result<CompilationComparisonReport> {
    let cases = rows
        .iter()
        .map(|row| BoundCompilationCase {
            observation_key: &row.key,
            native: &row.native,
            count: row.native.compilations.get(),
            first_compile_at: row.native.first_compile_at().unwrap(),
            binding: None,
        })
        .map(super::super::interpret)
        .collect::<Vec<_>>();
    compare_cases(context, &cases, source, previous)
}

fn endpoints() -> (CompilationBaseline, Row, NativeReadContext) {
    let mut old = observation(10);
    old.native.average_duration_us = 1_000_000.0;
    let previous = baseline(&old);
    let mut row = current(30);
    row.native.average_duration_us = 2_000_000.0;
    row.native.last_compile_at = "2020-01-01T13:00:01Z".into();
    row.native.seconds_since_first_compile = 25201;
    (previous, row, context("2020-01-01T13:00:01Z", "2020-01-01T13:00:02Z"))
}

fn work(previous: &CompilationBaseline, row: &Row, after: &NativeReadContext) -> Option<CompileWork> {
    let before = &previous.points[0];
    let count = row.native.compilations.get();
    let delta = count.checked_sub(before.compilations.get())?;
    from_endpoints(previous.context.as_ref().unwrap(), after, before, &row.native, delta)
}

#[test]
fn matched_native_cumulative_means_estimate_interval_elapsed_work_and_reuse_material_cost_policy() {
    let (previous, row, after) = endpoints();
    let actual = work(&previous, &row, &after).unwrap();
    assert_eq!(actual.milliseconds(), 50_000.0, "30 × 2 s − 10 × 1 s is 50 s; current mean × delta would give 40 s");
    assert!(actual.is_material());
    assert_eq!(actual.hourly_rate(), Some(20.0 / 3602.0 * 3600.0));
    let report = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.compilations, "20");
    assert_eq!(entry.identity, previous.points[0].identity);
    assert_eq!(entry.investigation, t!("view.compilation.comparison.investigate.cadence"));
    assert!(
        entry
            .explanation
            .contains(&t!("view.compilation.comparison.entry.elapsed", elapsed = format::duration(50_000.0)))
    );
    assert!(report.limitations.contains(&t!("view.compilation.comparison.limit.estimated")));
}

/// The query ID and its counters start again from the backup.
#[test]
fn counters_from_before_a_restore_of_an_own_server_are_not_compared() {
    let (previous, row, after) = endpoints();
    let state = |name: &str| QueryIdGeneration::Known { id: name.into() };
    let issues = |before: QueryIdGeneration, now: QueryIdGeneration| {
        let mut own = [previous.context.clone().unwrap(), after.clone()];
        for context in &mut own {
            let CollectionTarget::Database(database) = &mut context.target else { panic!("a database") };
            database.incarnation = None;
        }
        let [earlier, later] = own;
        let previous = CompilationBaseline { context: Some(earlier), query_ids: before, ..previous.clone() };
        let mut native = row.native.clone();
        native.query_ids = now;
        let row = Row { key: row.key.clone(), native };
        compare(Some(&later), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap().issues
    };
    assert_eq!(issues(state("now"), state("now")), []);
    assert_eq!(issues(state("before"), state("now")), [Issue::DifferentSource]);
    let hidden = QueryIdGeneration::Unknown { refusal: None };
    assert_eq!(issues(hidden.clone(), state("now")), [Issue::NativeNamespaceUnavailable]);
    assert_eq!(issues(hidden.clone(), hidden), [Issue::NativeNamespaceUnavailable]);
}

#[test]
fn rates_require_a_full_native_hour_even_when_float_epoch_rounding_would_erase_one_nanosecond() {
    let (previous, row, _) = endpoints();
    for (from, until, rate) in [
        ("2020-01-01T12:59:59Z", "2020-01-01T13:00:02Z", false),
        ("2020-01-01T13:00:00.999999999Z", "2020-01-01T13:00:02Z", false),
        ("2020-01-01T13:00:01Z", "2020-01-01T13:00:02Z", true),
    ] {
        let after = context(from, until);
        let actual = work(&previous, &row, &after).unwrap();
        assert_eq!(actual.hourly_rate().is_some(), rate, "{from}");
        assert_eq!(actual.milliseconds(), 50_000.0);
    }
}

#[test]
fn wide_counts_products_and_cancellation_uncertainty_keep_exact_changes_without_zero_work() {
    for (before, after, mean) in [
        (9_007_199_254_740_993, 9_007_199_254_740_994, 1.0),
        (1, 2, 9_007_199_254_740_992.0),
        (4_503_599_627_370_496, 4_503_599_627_370_497, 1.0),
        (0, 1, 1_000_000.0),
    ] {
        let (mut previous, mut row, after_context) = endpoints();
        previous.points[0].compilations = Counter::new(before);
        previous.points[0].average_duration_us = mean;
        row.native.compilations = Counter::new(after);
        row.native.average_duration_us = mean;
        assert!(work(&previous, &row, &after_context).is_none(), "{before} {after}");
        let report = compare(Some(&after_context), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
        assert_eq!(report.entries[0].compilations, "1");
        assert!(report.entries[0].explanation.ends_with(&t!("view.compilation.comparison.entry.elapsed_unavailable")));
    }
}

#[test]
fn regressing_zero_or_clock_unqualified_aggregates_withhold_cost_without_losing_counter_evidence() {
    for case in ["decreasing", "zero", "sub-microsecond", "negative-native-clock", "old-compile-clock"] {
        let (mut previous, mut row, after) = endpoints();
        match case {
            "decreasing" => row.native.average_duration_us = 1.0,
            "zero" => {
                previous.points[0].average_duration_us = 0.0;
                row.native.average_duration_us = 0.0;
            }
            "sub-microsecond" => {
                previous.points[0].average_duration_us = 0.001;
                row.native.average_duration_us = 0.001;
            }
            "negative-native-clock" => row.native.seconds_since_first_compile = -1,
            _ => row.native.last_compile_at = "2020-01-01T12:00:00.9Z".into(),
        }
        assert!(work(&previous, &row, &after).is_none(), "{case}");
        let report = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
        assert_eq!(report.entries[0].compilations, "20");
        assert_eq!(report.entries[0].investigation, t!("view.compilation.comparison.investigate"));
    }
}

#[test]
fn last_maximum_memory_and_stage_cpu_cannot_change_elapsed_work_or_supply_concurrent_demand() {
    let (previous, mut row, after) = endpoints();
    let expected = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
    row.native.memory = Some(CompilationMemory {
        average_kb: Some(1000.0),
        last_kb: Some(9007199254740992.0),
        maximum_kb: Some(9007199254740992.0),
    });
    row.native.timings.optimization.average_cpu_us = Some(9007199254740992.0);
    let actual = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
}

#[test]
fn cheap_or_unchanged_compilation_history_never_acquires_material_cadence_advice() {
    let (mut previous, mut row, after) = endpoints();
    previous.points[0].average_duration_us = 1.0;
    row.native.average_duration_us = 1.0;
    let actual = work(&previous, &row, &after).unwrap();
    assert_eq!(actual.milliseconds(), 0.02);
    assert!(!actual.is_material());
    let report = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
    assert_eq!(report.entries[0].investigation, t!("view.compilation.comparison.investigate"));
    row.native.compilations = Counter::new(10);
    row.native.last_compile_at = previous.points[0].last_compile_at.clone();
    let report = compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap();
    assert_eq!(report.entries[0].compilations, "0");
    assert_eq!(report.entries[0].explanation, t!("view.compilation.comparison.entry.unchanged"));
}

#[test]
fn partial_rows_keep_independent_cost_but_missing_sources_changed_native_context_and_resets_do_not() {
    let (previous, mut row, after) = endpoints();
    let partial = compare(Some(&after), &[&row], Some(&source(SourceState::Partial)), &previous).unwrap();
    assert_eq!(partial.entries[0].compilations, "20");
    assert!(partial.issues.contains(&Issue::PartialRead));
    for case in ["reset", "namespace", "context-settings", "missing-source"] {
        let mut previous = previous.clone();
        let mut after = after.clone();
        let mut current = Row { key: row.key.clone(), native: row.native.clone() };
        match case {
            "reset" => previous.points[0].reset = ResetMarker::Generation("changed".into()),
            "namespace" => {
                let CollectionTarget::Database(database) = &mut after.target else { panic!() };
                database.incarnation = Some("foreign".into());
            }
            "context-settings" => {
                current.native.identity.qualifiers.insert("context_settings_id".into(), "6".into());
                current.key = current.native.key().unwrap();
            }
            _ => {}
        }
        let source = source(if case == "missing-source" { SourceState::Unavailable } else { SourceState::Collected });
        let rows = if case == "missing-source" { vec![] } else { vec![&current] };
        let actual = compare(Some(&after), &rows, Some(&source), &previous).unwrap();
        assert!(actual.entries.is_empty(), "{case}");
    }
    row.native.last_compile_at = "2020-01-01T14:00:00Z".into();
    assert!(
        compare(Some(&after), &[&row], Some(&source(SourceState::Collected)), &previous).unwrap().entries.is_empty()
    );
}

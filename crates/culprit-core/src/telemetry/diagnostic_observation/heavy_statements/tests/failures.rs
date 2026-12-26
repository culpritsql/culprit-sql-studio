//! The failures of a statement are an incident of their own, and only they ask how its query was compiled.
use super::{Captured, ORDERS, captured, heavy, query};
use crate::telemetry::{
    DiagnosticEpisode, DiagnosticReport, ExportedRecord, MssqlPrerequisite, SourceReadPrerequisite, SourceReadQuestion,
    TelemetryRecord,
};
use culprit_model::{
    Counter, NativeIdentity, NativePlanIdentity,
    runtime_measurement::NativeDefinitionReference,
    workload::heavy::{HeavyMeasure, HeavyStatement},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticEvidenceRef, query_definitions::NativeDefinitionIdentity};

const COMPILATION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);

/// The hour of the orders, in which some runs of its two queries failed.
fn failing_hour(failed: [u64; 2], heavy: Vec<HeavyStatement>) -> Captured {
    let rows = [(query("3", ORDERS), 10_000.0), (query("4", ORDERS), 50_000.0)];
    let failing = [(query("3", ORDERS), 1.0), (query("4", ORDERS), 1.0)];
    let mut hour = captured(0, &[rows, failing].concat(), heavy);
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &hour.source.target.engine());
    for (index, runs) in (2..).zip(failed) {
        let (reference, TelemetryRecord::QueryRuntime(row)) = &mut hour.rows[index] else { panic!("runs") };
        row.executions = Counter::new(runs);
        row.key.native.qualifiers.insert("execution_type".into(), "4".into());
        let compiled = ("initial_compile_at".into(), "2020-01-01T00:00:01.000000000Z".into());
        let of_query = query(["3", "4"][index - 2], ORDERS);
        let plan =
            NativePlanIdentity { plan_id: (index + 1).to_string(), query: of_query, qualifiers: [compiled].into() };
        let definition_id = Some(plan.definition_id(&hour.source).unwrap());
        row.key.references.plan = Some(NativeDefinitionReference { native: plan.native(), definition_id });
        let failed = NativeIdentity::new("query-store-execution-population").qualified("execution_type", "4");
        row.key.cohort = Some(failed);
        let record = TelemetryRecord::QueryRuntime(row.clone());
        let exported = ExportedRecord::new_in(&hour.source, &hour.input.capture, record, engine).unwrap();
        let manifest = &hour.input.manifest_sha256;
        *reference = DiagnosticEvidenceRef::from_export(&hour.source, manifest, &exported, index as u32).unwrap();
    }
    hour
}

fn failures() -> HeavyStatement {
    let mut failures = heavy(0, ORDERS, &["4", "3"], true);
    (failures.work[0].measure, failures.work[0].own, failures.work[0].whole) = (HeavyMeasure::FailedRuns, 7, 27);
    failures
}

fn incidents(hour: &Captured) -> Vec<DiagnosticEpisode> {
    hour.observe(None).unwrap().revisions.into_iter().map(|revision| revision.episode).collect()
}

#[test]
fn the_query_that_failed_most_often_comes_first_and_its_other_runs_are_left_out() {
    for (failed, order) in [([2, 5], [3, 2]), ([5, 2], [2, 3])] {
        let hour = failing_hour(failed, vec![failures()]);
        let [incident] = incidents(&hour).try_into().unwrap();
        let Some(DiagnosticReport::OriginalObservation { observation, peers, .. }) = &incident.report else {
            panic!("its rows")
        };
        let [first, second] = order.map(|index: usize| &hour.rows[index].0);
        assert_eq!((observation, peers.as_slice()), (first, std::slice::from_ref(second)), "{failed:?}");
        assert_eq!(&incident.first, first);
    }
}

#[test]
fn a_statement_that_needs_much_time_and_fails_has_two_incidents_and_asks_only_about_the_failures() {
    let hour = failing_hour([2, 5], vec![heavy(0, ORDERS, &["4", "3"], true), failures()]);
    let incidents = incidents(&hour);
    assert_eq!(incidents.len(), 2);
    let (failing, slow): (Vec<_>, Vec<_>) =
        incidents.into_iter().partition(|incident| incident.signal.heavy_statement().unwrap().is_about_failures());
    assert_eq!(slow[0].source_read_focus(COMPILATION).unwrap(), None);
    let focus = failing[0].source_read_focus(COMPILATION).unwrap().unwrap();
    assert_eq!(*focus.basis, hour.rows[3].0);
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { query: asked, .. }) =
        &focus.prerequisite
    else {
        panic!("a failed query")
    };
    assert_eq!(*asked, query("4", ORDERS));
}

#[test]
fn each_of_the_two_goes_on_with_its_own_kind_of_hour() {
    let both = failing_hour([2, 5], vec![heavy(0, ORDERS, &["4", "3"], true), failures()]).observe(None).unwrap();
    let rows = [(query("3", ORDERS), 10_000.0), (query("4", ORDERS), 50_000.0)];
    let next = captured(1, &rows, vec![heavy(1, ORDERS, &["4", "3"], true)]).observe(Some(&both.checkpoint)).unwrap();
    let [slow] = next.revisions.as_slice() else { panic!("only the one about its time was seen again") };
    assert!(!slow.episode.signal.heavy_statement().unwrap().is_about_failures());
    assert_eq!(next.checkpoint.episodes.len(), 2);
}

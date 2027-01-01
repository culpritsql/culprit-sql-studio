//! The failures of a statement are an incident of their own, and only they ask how its query was compiled.
use super::{super::rows_of_each, Captured, ORDERS, captured, heavy, hour_of_day, query, quiet};
use crate::{
    ObservationBody,
    telemetry::{
        DiagnosticEpisode, DiagnosticOriginalRow, DiagnosticReport, ExportedRecord, MssqlPrerequisite,
        SourceReadPrerequisite, SourceReadQuestion, TelemetryRecord,
    },
    test_support::captures,
};
use culprit_checks::work_share::incident::{HourIncident, ShownBy};
use culprit_model::{
    Counter, NativeIdentity, NativePlanIdentity,
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter,
    },
    workload::heavy::{HeavyMeasure, HeavyStatement},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    DiagnosticEvidenceRef, DiagnosticLifecycle, RecordedHour, query_definitions::NativeDefinitionIdentity,
};

const COMPILATION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);

/// The hour of the orders, in which some runs of its two queries failed.
fn failing_hour(failed: [u64; 2], heavy: Vec<HeavyStatement>) -> Captured {
    failing_at(0, failed, heavy)
}

fn failing_at(number: i64, failed: [u64; 2], heavy: Vec<HeavyStatement>) -> Captured {
    let rows = [(query("3", ORDERS), 10_000.0), (query("4", ORDERS), 50_000.0)];
    let failing = [(query("3", ORDERS), 1.0), (query("4", ORDERS), 1.0)];
    let mut hour = captured(number, &[rows, failing].concat(), heavy);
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
    for (failed, order) in [([2, 5], ["4", "3"]), ([5, 2], ["3", "4"])] {
        let queries = order.map(|id| query(id, ORDERS)).into();
        let hour = failing_hour(failed, vec![HeavyStatement { queries, ..failures() }]);
        let [incident] = incidents(&hour).try_into().unwrap();
        let Some(DiagnosticReport::OriginalObservation { observation, peers, .. }) = &incident.report else {
            panic!("its rows")
        };
        let [first, second] = order.map(|id| &hour.rows[if id == "3" { 2 } else { 3 }].0);
        assert_eq!((observation, peers.as_slice()), (first, std::slice::from_ref(second)), "{failed:?}");
        assert_eq!(&incident.first, first);
    }
}

/// Such a server has one row for each entry of its list, with the failures among its other counters.
#[test]
fn the_failures_of_a_counted_statement_have_the_rows_of_its_entries() {
    let hour = failing_hour([2, 5], vec![failures()]);
    let counted = |id: &str, failed: u64| {
        let (_, mut rows) = captures::statement_work();
        let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!("counters") };
        let ObservationBody::StatementCounters(sample) = &mut row.body else { panic!("one statement") };
        sample.identity = query(id, ORDERS);
        let (key, unit) = (RuntimeMetricKey::Errors, RuntimeMetricUnit::Count);
        sample.totals = vec![StatementCounter { key, unit, total: MeasurementValue::count(failed) }];
        let key = sample.key().unwrap();
        row.key = key;
        rows.remove(0)
    };
    // Since the server began to count, the first one failed most often and the last one never.
    let records = [counted("3", 9), counted("4", 5), counted("5", 0)];
    let rows = hour.rows.iter().zip(&records);
    let rows: Vec<_> = rows.map(|((reference, _), record)| DiagnosticOriginalRow { reference, record }).collect();
    let found = |queries: &[&str]| {
        let mut heavy = failures();
        heavy.queries = queries.iter().map(|id| query(id, ORDERS)).collect();
        let recorded = RecordedHour { heavy: vec![heavy], ..hour.recorded.clone() };
        rows_of_each(&captures::statement_work().0, &rows, &recorded).unwrap().swap_remove(0).measured
    };
    assert_eq!(found(&["4"]), [hour.rows[1].0.clone()]);
    assert_eq!(
        found(&["4", "3"]),
        [hour.rows[1].0.clone(), hour.rows[0].0.clone()],
        "most failures in this hour first"
    );
    assert!(found(&["5"]).is_empty(), "no run of it failed");
}

fn shown_by(incident: &DiagnosticEpisode) -> ShownBy {
    HourIncident::of(incident.signal.heavy_statement().unwrap()).shown_by
}

#[test]
fn a_statement_that_needs_much_time_and_fails_has_two_incidents_and_asks_only_about_the_failures() {
    let hour = failing_hour([2, 5], vec![heavy(0, ORDERS, &["4", "3"], true), failures()]);
    let incidents = incidents(&hour);
    assert_eq!(incidents.len(), 2);
    let (failing, slow): (Vec<_>, Vec<_>) =
        incidents.into_iter().partition(|incident| shown_by(incident) == ShownBy::FailedRuns);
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

/// A collector that wrote both into one would start one incident for two troubles.
#[test]
fn no_hour_has_a_statement_that_is_about_its_time_and_its_failures() {
    let mut both = heavy(0, ORDERS, &["4", "3"], true);
    assert!(failing_hour([2, 5], vec![both.clone()]).evidence().is_ok());
    both.work.extend(failures().work);
    assert!(failing_hour([2, 5], vec![both]).evidence().is_err());
}

#[test]
fn each_of_the_two_goes_on_with_its_own_kind_of_hour() {
    let both = failing_hour([2, 5], vec![heavy(0, ORDERS, &["4", "3"], true), failures()]).observe(None).unwrap();
    let rows = [(query("3", ORDERS), 10_000.0), (query("4", ORDERS), 50_000.0)];
    let next = captured(1, &rows, vec![heavy(1, ORDERS, &["4", "3"], true)]).observe(Some(&both.checkpoint)).unwrap();
    let [slow] = next.revisions.as_slice() else { panic!("only the one about its time was seen again") };
    assert_eq!(shown_by(&slow.episode), ShownBy::EveryRun);
    assert_eq!(next.checkpoint.episodes.len(), 2);
}

/// These captures measured elapsed time but no failure counts. Three distinct closed
/// hours should qualify the last observation once, without fabricating a recovery.
#[test]
fn an_unconfirmed_incident_can_be_confirmed_again() {
    let first = failing_hour([2, 5], vec![failures()]).observe(None).unwrap();
    let initial = &first.revisions[0].episode;
    assert!(quiet(3).observe(Some(&first.checkpoint)).is_none());
    let review = quiet(4).observe(Some(&first.checkpoint)).unwrap();
    let [revision] = review.revisions.as_slice() else { panic!("one review") };
    let unconfirmed = &revision.episode;
    assert_eq!(unconfirmed.lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(unconfirmed.last_seen_at, initial.last_seen_at);
    assert!(unconfirmed.recovery.is_none());
    assert!(quiet(5).observe(Some(&review.checkpoint)).is_none());
    let mut again = failures();
    again.hour = hour_of_day(6).start().unwrap();
    let repeated = failing_at(6, [2, 5], vec![again]);
    let update = repeated.observe(Some(&review.checkpoint)).unwrap();
    let active = &update.revisions[0].episode;
    assert_eq!(active.id, initial.id);
    assert_eq!(active.lifecycle, DiagnosticLifecycle::Active);
}

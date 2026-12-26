//! What an ordinary busy day leaves in the reads of each engine stays in their rows. It opens no incident and asks
//! nothing.
use super::*;
use culprit_core::ObservationBody;
use culprit_core::facts::{EngineFact, MssqlFact, MysqlFact, PostgresFact};
use culprit_model::Counter;
use culprit_mssql_portable::plan::MssqlExtendedEventKind;

/// The rows of a fixture after a change, each still under the key that its content has now.
fn changed(
    case: Case,
    mut change: impl FnMut(usize, &mut EngineFact) -> Option<String>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (source, mut rows) = diagnostic_original_evidence(case);
    for (at, record) in rows.iter_mut().enumerate() {
        let TelemetryRecord::Operational(row) = record else { panic!("an operational row") };
        let ObservationBody::Engine(fact) = &mut row.body else { panic!("a row of one engine") };
        if let Some(key) = change(at, fact) {
            row.key = key;
        }
    }
    (source, rows)
}

fn opens(source: &CollectionDescription, rows: &[TelemetryRecord]) -> usize {
    let update = observe(source, rows, None, "a-busy-day");
    assert!(update.focuses.is_empty());
    assert_eq!(update.revisions.len(), update.checkpoint.episodes.len());
    update.revisions.len()
}

#[test]
fn sql_server_clients_that_give_up_and_errors_that_the_application_handles_open_nothing() {
    let attention = |_: usize, fact: &mut EngineFact| {
        let EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(event)) = fact else { panic!("an event") };
        event.kind = MssqlExtendedEventKind::Attention { native_duration: None };
        Some(event.key().unwrap())
    };
    for case in [Case::MssqlExtendedEvent, Case::MssqlDatabaseExtendedEvent] {
        let (source, rows) = changed(case, attention);
        assert!(rows.len() < 5);
        assert_eq!(opens(&source, &rows), 0, "{case:?}");
    }
    let (source, rows) = diagnostic_original_evidence(Case::MssqlRoutineError);
    assert_eq!(opens(&source, &rows), 0);
}

#[test]
fn sql_server_temporary_space_below_a_gigabyte_opens_nothing() {
    for (pages, expected) in [((1 << 17) - 1, 0), (1 << 17, 2)] {
        let (source, rows) = changed(Case::Temporary, |_, fact| {
            let EngineFact::Mssql(MssqlFact::TaskSpace(task)) = fact else { panic!("a task") };
            task.user_allocated_pages = Some(Counter::new(pages));
            None
        });
        assert_eq!(opens(&source, &rows), expected, "{pages} pages");
    }
}

#[test]
fn a_few_aborted_runs_in_an_hour_of_query_store_open_nothing() {
    for (runs, expected) in [(4, 0), (5, 1)] {
        let (source, mut rows) = diagnostic_original_evidence(Case::HistoryAborted);
        for row in &mut rows {
            if let TelemetryRecord::QueryRuntime(row) = row {
                row.executions = Counter::new(runs);
            }
        }
        assert_eq!(opens(&source, &rows), expected, "{runs} runs");
    }
}

#[test]
fn postgres_errors_of_the_application_open_nothing() {
    for sql_state in ["23505", "57014", "40001", "55P03"] {
        let (source, rows) = changed(Case::PostgresFailure, |_, fact| {
            let EngineFact::Postgres(PostgresFact::PostgresLog(row)) = fact else { panic!("an error") };
            (row.sql_state, row.deadlock) = (sql_state.into(), None);
            None
        });
        assert_eq!(opens(&source, &rows), 0, "{sql_state}");
    }
}

#[test]
fn single_errors_in_the_log_of_mysql_open_nothing() {
    let (source, rows) = changed(Case::MysqlError, |_, fact| {
        let EngineFact::Mysql(MysqlFact::MysqlErrorLog(row)) = fact else { panic!("an entry") };
        row.error_code = Some("MY-010584".into());
        None
    });
    assert!(rows.len() < 5);
    assert_eq!(opens(&source, &rows), 0);
}

#[test]
fn single_failures_of_a_clickhouse_query_that_runs_all_day_open_nothing() {
    use culprit_clickhouse_knowledge::evidence::{ClickHouseObservation, ClickhouseFact};
    let (mut source, first) = crate::capture_fixtures::clickhouse::clickhouse_failure();
    let failures = |times: u32, family_runs: u64| -> Vec<_> {
        let failed = |nth: u32| {
            let mut record = first.clone();
            let TelemetryRecord::Operational(row) = &mut record else { panic!("an operational row") };
            let ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) = &mut row.body
            else {
                panic!("a failed query")
            };
            let ClickHouseObservation::Failure(failure) = point.as_mut() else { panic!("a failed query") };
            (failure.query_id, failure.family_runs) = (format!("run-{nth}"), Some(family_runs));
            row.key = point.identity().key().unwrap();
            record
        };
        (0..times).map(failed).collect()
    };
    for (times, runs, expected) in [(1, 1, 0), (4, 4, 0), (5, 9_000, 0), (5, 500, 1)] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
        (snapshot.records, snapshot.sources[0].records) = (times, times);
        assert_eq!(opens(&source, &failures(times, runs)), expected, "{times} of {runs}");
    }
}

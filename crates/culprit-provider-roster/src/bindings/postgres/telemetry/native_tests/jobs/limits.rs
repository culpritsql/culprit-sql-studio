use super::support::*;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    MAX_JOB_STATE_ROWS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, MAX_TIMESCALE_JOB_OBSERVATIONS,
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
    TimescaleReportedJobState,
};
use culprit_postgres_provider::{PostgresProvider, native_test_support::inspection::held_connector};
use culprit_protocol::{SourceShutdown, TelemetryStream};

#[tokio::test]
#[ignore = "requires nonce-owned paused Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn strict_row_cap_retains_partial_job_states_and_withholds_unread_run_history() {
    let fixture = Fixture::open().await;
    let mut selected = request();
    selected.budget.max_snapshot_rows = 1;
    let captured = capture(&fixture.admin, selected).await;
    let read = &captured.snapshot;
    assert_eq!(read.observations.len(), 1);
    assert!(matches!(
        read.observations[0].body,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(_)
        ))
    ));
    let states = coverage(read, TIMESCALE_JOBS_SOURCE);
    assert_eq!(states.state, SourceState::Partial);
    assert_eq!(states.records, 1);
    assert_eq!(states.stopped, Some(CollectionStop::RowLimit));
    assert!(!states.complete_scope);
    let runs = coverage(read, TIMESCALE_JOB_RUNS_SOURCE);
    assert_eq!(runs.state, SourceState::Unavailable);
    assert_eq!(runs.records, 0);
    assert_eq!(runs.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(
        captured.manifest.source_queries, 8,
        "no history query is dispatched after its row allowance is exhausted"
    );
}

/// By name these views are the last ones, and only they can be late. Their schema comes behind the one of the other tests.
#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn views_with_an_objective_stay_in_a_list_that_has_no_room_for_all() {
    let fixture = Fixture::open().await;
    let provider = PostgresProvider::new(&fixture.admin).unwrap();
    let admin = held_connector(&provider).connect_unconfigured().await.unwrap().into_fixture_client();
    let late = ["zz_late_1", "zz_late_2", "zz_late_3"];
    let others = (0..=MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS).map(|at| format!("view_{at}"));
    let table = "CREATE SCHEMA zz_many; CREATE TABLE zz_many.readings(at timestamptz NOT NULL, value float8)";
    let mut setup = vec![table.into(), "SELECT public.create_hypertable('zz_many.readings', 'at')".to_owned()];
    setup.extend(others.chain(late.map(str::to_owned)).map(|name| {
        format!(
            "CREATE MATERIALIZED VIEW zz_many.{name} WITH (timescaledb.continuous) AS SELECT public.time_bucket('1 day', at) AS day, max(value) FROM zz_many.readings GROUP BY 1 WITH NO DATA"
        )
    }));
    for sql in &setup {
        admin.batch_execute(sql).await.unwrap();
    }
    for with_an_objective in [&late[2..], &late[..]] {
        let objectives: Vec<_> = with_an_objective
            .iter()
            .map(|view| serde_json::json!({"schema": "zz_many", "view": view, "max_lag_minutes": 60}))
            .collect();
        let mut specification = fixture.admin.copy_with_credentials();
        specification.options.insert("culprit_aggregate_freshness".into(), serde_json::to_string(&objectives).unwrap());
        // With fewer rows in all, each of the three lists has fewer places.
        let mut selected = request();
        selected.budget.max_snapshot_rows = MAX_TIMESCALE_JOB_OBSERVATIONS as u32;
        let captured = capture(&specification, selected).await;
        let read = &captured.snapshot;
        let shown = coverage(read, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE);
        assert_eq!(
            (shown.records, &shown.stopped),
            (MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, &Some(CollectionStop::RowLimit))
        );
        for view in with_an_objective {
            assert!(aggregates(read).any(|point| point.view.name == *view), "{view}");
        }
    }
    admin.batch_execute("DROP SCHEMA zz_many CASCADE").await.unwrap();
}

/// By number these two jobs are the last ones. One has been paused, and the other one runs for a long time.
#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn paused_and_running_jobs_stay_in_a_list_that_has_no_room_for_all() {
    let fixture = Fixture::open().await;
    let provider = PostgresProvider::new(&fixture.admin).unwrap();
    let admin = held_connector(&provider).connect_unconfigured().await.unwrap().into_fixture_client();
    let setup = format!(
        "CREATE SCHEMA zz_jobs;
         CREATE PROCEDURE zz_jobs.sleeps(job_id integer, config jsonb) LANGUAGE plpgsql
             AS $$ BEGIN PERFORM pg_catalog.pg_sleep(60); END $$;
         SELECT public.add_job('zz_jobs.sleeps', '1 day', initial_start => '2100-01-01')
             FROM pg_catalog.generate_series(0, {MAX_JOB_STATE_ROWS})"
    );
    admin.batch_execute(&setup).await.unwrap();
    let mut added = vec![];
    for scheduled in [false, true] {
        let sql = format!("SELECT public.add_job('zz_jobs.sleeps', '1 day', scheduled => {scheduled})::text");
        added.push(admin.query_one(&sql, &[]).await.unwrap().get::<_, String>(0));
    }
    let [paused, running] = added.as_slice() else { panic!("{added:?}") };
    let runs = format!(
        "SELECT count(*) FROM timescaledb_information.job_stats WHERE job_id={running} AND job_status='Running'"
    );
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while admin.query_one(&runs, &[]).await.unwrap().get::<_, i64>(0) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the scheduler starts the job");
    // With fewer rows in all, each of the three lists has fewer places.
    let mut selected = request();
    selected.budget.max_snapshot_rows = MAX_TIMESCALE_JOB_OBSERVATIONS as u32;
    let captured = capture(&fixture.admin, selected).await;
    let cleanup = "SELECT public.delete_job(job_id) FROM timescaledb_information.jobs WHERE proc_schema='zz_jobs'";
    admin.batch_execute(cleanup).await.unwrap();
    admin.batch_execute("DROP SCHEMA zz_jobs CASCADE").await.unwrap();
    let read = &captured.snapshot;
    let shown = coverage(read, TIMESCALE_JOBS_SOURCE);
    assert_eq!((shown.records, &shown.stopped), (MAX_JOB_STATE_ROWS, &Some(CollectionStop::RowLimit)));
    assert!(!state(read, paused).scheduled);
    let statistics = state(read, running).statistics.as_ref().unwrap();
    assert_eq!(statistics.reported_job_state, Some(TimescaleReportedJobState::Running));
}

/// The server can give out a number that no run gets. The newest run is below it all the same, near it or far away. Every
/// login may read the last number, so the read's row doesn't name a right for it.
#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn the_runs_are_found_below_numbers_that_belong_to_none() {
    let fixture = Fixture::open().await;
    let provider = PostgresProvider::new(&fixture.admin).unwrap();
    let admin = held_connector(&provider).connect_unconfigured().await.unwrap().into_fixture_client();
    let may_read = "SELECT pg_catalog.has_sequence_privilege('public', '_timescaledb_internal.bgw_job_stat_history_id_seq', 'SELECT')";
    assert!(admin.query_one(may_read, &[]).await.unwrap().get::<_, bool>(0));
    for numbers in [0, 2_000, 150_000] {
        let given = format!(
            "SELECT count(nextval('_timescaledb_internal.bgw_job_stat_history_id_seq')) FROM pg_catalog.generate_series(1, {numbers})"
        );
        admin.batch_execute(&given).await.unwrap();
        let captured = capture(&fixture.admin, request()).await;
        for job in fixture.jobs.values() {
            assert_eq!(runs(&captured.snapshot, job).len(), 1, "{numbers} numbers belong to no run");
        }
    }
}

#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn native_query_and_byte_failures_close_before_returning_without_a_successful_description() {
    let fixture = Fixture::open().await;
    for stop in [CollectionStop::QueryLimit, CollectionStop::ByteLimit] {
        let mut selected = request();
        if stop == CollectionStop::QueryLimit {
            selected.budget.max_queries = 3;
        } else {
            selected.budget.page_bytes = 1024;
            selected.budget.total_bytes = 2048;
        }
        selected.validate().unwrap();
        let provider = crate::postgres::PostgresBinding::new(&fixture.admin).unwrap();
        let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&selected)).unwrap();
        assert_eq!(source.query_count(), 0);
        let result = tokio::time::timeout(CASE_TIMEOUT, source.describe()).await;
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let error = result.expect("bounded native failure").expect_err("no successful source description");
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert!(source.query_count() <= selected.budget.max_queries);
        if stop == CollectionStop::QueryLimit {
            assert_eq!(source.query_count(), 3);
        }
        let queries = source.query_count();
        assert_settled(&source.read_metrics().unwrap(), queries);
        assert!(source.describe().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), queries);
        assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    }
}

#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn frozen_paging_finish_and_retirement_never_repeat_the_native_job_acquisition() {
    let fixture = Fixture::open().await;
    let provider = crate::postgres::PostgresBinding::new(&fixture.admin).unwrap();
    let mut selected = request();
    selected.budget.page_rows = 1;
    let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&selected)).unwrap();
    let description = source.describe().await.unwrap();
    let queries = source.query_count();
    assert_eq!(queries, 10);
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let read = source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap();
        let CollectionRead::Page { records, next_cursor } = read else { panic!("bounded native job page") };
        assert!(records.len() <= 1);
        rows.extend(records.into_iter().map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("native job point") };
            row
        }));
        assert_eq!(source.query_count(), queries);
        if next_cursor.is_none() {
            break;
        }
        assert!(rows.len() < MAX_TIMESCALE_JOB_OBSERVATIONS);
        cursor = next_cursor;
    }
    assert!(culprit_core::facts::EngineFact::jobs_from_source(&description, rows, true).unwrap().is_valid_jobs_read());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), queries);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_settled(&source.read_metrics().unwrap(), queries);
    assert_eq!(source.query_count(), queries);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires nonce-owned Timescale jobs fixture; see dev/timescale/jobs.md"]
async fn retirement_between_frozen_pages_closes_the_owner_without_a_final_native_read() {
    let fixture = Fixture::open().await;
    let provider = crate::postgres::PostgresBinding::new(&fixture.admin).unwrap();
    let mut selected = request();
    selected.budget.page_rows = 1;
    let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&selected)).unwrap();
    source.describe().await.unwrap();
    let queries = source.query_count();
    assert!(matches!(
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap(),
        CollectionRead::Page { next_cursor: Some(_), .. }
    ));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.finish().await.is_err());
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), queries);
    assert_settled(&source.read_metrics().unwrap(), queries);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

use crate::ScanSource as _;

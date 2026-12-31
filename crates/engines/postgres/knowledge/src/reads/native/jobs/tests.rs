use super::*;
use crate::timescale::jobs::evidence::SchedulerIncident;
use culprit_model::ErrorCode;
use culprit_protocol::scheduler::SchedulerOriginal;
use test_support::*;

#[tokio::test]
async fn installed_columns_and_exact_native_facts_survive_one_bounded_owner_without_worker_attribution() {
    let mut io = reader();
    let captured =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    assert_eq!(io.calls.len(), 8);
    assert_eq!(captured.metadata.run_visibility, TimescaleJobRunVisibility::JobOwners);
    assert_eq!(captured.metadata.successful_runs_logged, Some(false));
    assert!(captured.context.has_qualified_local_owner());
    assert_eq!(captured.context.database_writable, Some(true));
    assert!(captured.sources[1].complete_scope, "the login belongs to the only owner");
    let TimescaleJobPoint::State(state) = captured.observations[0].scheduler_point().unwrap().2 else { panic!() };
    assert_eq!(state.statistics.as_ref().unwrap().total_runs.as_deref(), Some("9007199254740993"));
    assert_eq!(state.initial_start, Some(TimescaleJobTimestamp::NegativeInfinity));
    assert_eq!(state.next_start, Some(TimescaleJobTimestamp::PositiveInfinity));
    let TimescaleJobPoint::Run(run) = captured.observations[1].scheduler_point().unwrap().2 else { panic!() };
    assert_eq!(run.failure_kind(), None);
    assert_eq!(run.procedure.as_ref().unwrap().origin, TimescaleJobProcedureOrigin::StoredOrCurrent);
    for sql in &io.calls[3..5] {
        assert!(!sql.contains("err_message"));
        assert!(!sql.contains("j.config"));
        assert!(!sql.contains("application_name"));
        assert!(!sql.contains("pg_stat_activity"));
    }
}
/// When the runs ended that open an incident with this answer.
fn opened(captured: &JobRead) -> Vec<String> {
    let context = &captured.context;
    let original = captured.metadata.original(SchedulerOriginal {
        source: "timescale-jobs",
        target: &context.target,
        partition: &context.partition,
        observed_from: &context.observed_from,
        observed_until: &context.observed_until,
        records: captured.observations.len() as u32,
        coverage: &captured.sources,
    });
    let original = original.unwrap();
    let failed = captured.observations.iter().filter_map(|row| match original.incident(row) {
        Some(SchedulerIncident::JobFailed(run)) => Some(run.finished_at.to_owned()),
        _ => None,
    });
    failed.collect()
}

/// A login that owns the database or doesn't, these jobs, and the runs if the read asks for them.
fn reader_of(owns_database: bool, jobs: Vec<Row>, asks_for_runs: bool) -> crate::reads::progress::test_support::Reader {
    let mut io = reader();
    let owner = Some(if owns_database { "t" } else { "f" });
    let catalog: Vec<_> = catalog().iter().map(|row| replace(row, "database_owner", owner)).collect();
    (io.replies[2], io.replies[7]) = (Ok(catalog.clone()), Ok(catalog));
    (io.replies[3], io.replies[4]) = (Ok(jobs), Ok(vec![]));
    if !asks_for_runs {
        io.replies.remove(4);
    }
    io
}

fn every_run() -> culprit_model::coverage::MissingRight {
    culprit_model::coverage::MissingRight::Named { rights: vec![JOB_RUNS.needs[0].every_row.unwrap().into()] }
}

/// TimescaleDB leaves out the runs of other owners' jobs and says nothing. The list of the jobs still has their last run.
#[tokio::test]
async fn a_login_that_may_not_see_the_runs_is_told_so_and_still_learns_of_a_failure() {
    let at = "2026-11-15T09:00:30.000001Z";
    let ended = Some(at);
    let job = |runs_shown, ended| {
        state_with(&[
            ("runs_shown", Some(runs_shown)),
            ("stats_last_run_started_at", Some("2026-11-15T08:59:00Z")),
            ("stats_last_run_finished_at", ended),
        ])
    };
    let yesterday = state_with(&[("runs_shown", Some("f"))]);
    for (job, owns_database, sees_all, failures) in [
        (job("t", ended), false, true, 0),
        (job("f", ended), false, false, 1),
        (job("f", ended), true, true, 0),
        (job("f", None), false, false, 0),
        (yesterday, false, false, 0),
    ] {
        let mut io = reader_of(owns_database, vec![job], sees_all);
        let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
        let runs = captured.sources.iter().find(|one| one.source == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
        assert_eq!(runs.complete_scope, sees_all);
        assert_eq!(runs.missing_right, (!sees_all).then(every_run));
        assert_eq!(opened(&captured), vec![at; failures]);
    }
}

/// The limit of a list says nothing about rights. The server counts the jobs whose runs it shows, also behind the limit.
#[tokio::test]
async fn a_list_of_jobs_that_was_cut_names_no_right_that_the_login_has() {
    for (owns_database, shown, with_runs, asks_for_runs, sees_all) in [
        (true, "f", "0", true, true),
        (false, "t", "500", true, true),
        (false, "t", "499", true, false),
        (false, "f", "1", true, false),
        (false, "f", "0", false, false),
    ] {
        let job =
            state_with(&[("all_rows", Some("500")), ("runs_shown", Some(shown)), ("jobs_with_runs", Some(with_runs))]);
        let mut io = reader_of(owns_database, vec![job; MAX_JOB_STATE_ROWS as usize + 1], asks_for_runs);
        let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
        let [states, runs, _] = captured.sources.as_slice() else { panic!("three lists") };
        assert_eq!((states.complete_scope, &states.missing_right), (false, &None));
        let expected = (sees_all, (!sees_all).then(every_run));
        assert_eq!((runs.complete_scope, runs.missing_right.clone()), expected, "{with_runs} of 500, {owns_database}");
    }

    // Without the list of the jobs nobody knows it, unless the login owns the database.
    for owns_database in [true, false] {
        let mut io = reader_of(owns_database, vec![], true);
        for at in [2, 7] {
            let mut catalog = io.replies[at].clone().unwrap();
            catalog[0] = replace(&catalog[0], "can_select", Some("f"));
            io.replies[at] = Ok(catalog);
        }
        io.replies.remove(3);
        let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
        let runs = &captured.sources[1];
        assert_eq!((runs.complete_scope, &runs.missing_right), (owns_database, &None));
        assert_eq!(runs.unproven_right.is_some(), !owns_database);
    }
}

#[test]
fn no_list_can_take_the_places_of_another_one() {
    for rows in [0, 1, 2, 64, 100, 512, 575, 576, 10_000] {
        let Places { states, runs, aggregates } = Places::within(rows);
        assert!(states + runs + aggregates <= rows, "{rows}");
        assert!(rows < 9 || states > 0 && runs > 0 && aggregates > 0, "{rows}");
    }
    let all = Places::within(LIMIT.max_snapshot_rows);
    let most = (MAX_JOB_STATE_ROWS, MAX_JOB_RUN_ROWS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS);
    assert_eq!((all.states, all.runs, all.aggregates), most);
}

/// The first rows are the ones that failed, and the answer says how many it leaves out.
#[tokio::test]
async fn a_long_list_ends_with_its_own_places_and_says_how_many_rows_there_are() {
    let mut io = reader();
    let job = state_with(&[("all_rows", Some("500"))]);
    io.replies[3] = Ok(vec![job; MAX_JOB_STATE_ROWS as usize + 1]);
    let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
    let [states, runs, aggregates] = captured.sources.as_slice() else { panic!("three lists") };
    assert_eq!((states.records, states.stopped.as_ref()), (MAX_JOB_STATE_ROWS, Some(&CollectionStop::RowLimit)));
    assert_eq!(states.all_rows, Some(500));
    for other in [runs, aggregates] {
        assert_eq!(other.stopped, None, "{}", other.source);
    }
    let first = |sql: &str, order: &str| sql.rsplit_once(" ORDER BY ").unwrap().1.starts_with(order);
    assert!(first(&io.calls[3], "CASE WHEN s.last_run_status='Failed' THEN s.last_run_started_at END DESC"));
    // The first order chooses the runs, and the second one sorts them after their other columns are read.
    let (failed, runs) = ("is_the_last_failure DESC,failed DESC,", &io.calls[4]);
    assert!(first(runs, failed), "the last failure of each job, then the other failures");
    assert_eq!(runs.matches(&format!("ORDER BY {failed}")).count(), 2, "{runs}");
}

/// On TimescaleDB 2.19 a month of runs has no index on their time. A login that sees none of them doesn't let the server look
/// for any.
#[tokio::test]
async fn the_history_is_looked_through_only_as_far_as_there_is_time() {
    let mut io = reader();
    capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
    let looks = |sql: &String| sql.contains("FROM timescaledb_information.job_history r");
    let sql = io.calls.iter().find(|sql| looks(sql)).unwrap();
    let newest = "r.id>(SELECT n.id FROM timescaledb_information.job_history n ORDER BY n.id DESC LIMIT 1)-100000";
    let chosen = "WHERE r.id=ANY(ARRAY(SELECT chosen.id FROM chosen))";
    let bounded = sql.matches(newest).count() + sql.matches(chosen).count();
    assert_eq!((bounded, sql.matches("job_history r").count()), (3, 3), "{sql}");
    // The view takes these out of a document, so only the last look may ask for them.
    let (choosing, shown) = sql.rsplit_once(") SELECT ").unwrap();
    for column in ["r.proc_name", "r.sqlerrcode"] {
        assert_eq!((choosing.contains(column), shown.contains(column)), (false, true), "{column}: {sql}");
    }
    assert!(sql.contains("CASE WHEN pg_catalog.sum(o.runs)<100000 THEN"), "more may be there: {sql}");

    let mut io = reader();
    io.replies[3] = Ok(vec![state_with(&[("runs_shown", Some("f"))])]);
    io.replies.remove(4);
    let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
    assert!(!io.calls.iter().any(looks));
    assert!(captured.sources[1].missing_right.is_some() && !captured.sources[1].complete_scope);
}

/// One connection for all statements, unless it ends with the call of this number.
struct Held {
    io: crate::reads::progress::test_support::Reader,
    ends_with: Option<usize>,
}

#[async_trait::async_trait]
impl QueryRead for Held {
    fn connection_generation(&self) -> Option<u64> {
        self.ends_with.is_none_or(|last| self.io.calls.len() < last).then_some(1)
    }
    async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
        self.io.query(sql, limit).await
    }
    async fn query_array_rows(
        &mut self,
        sql: &str,
        values: culprit_protocol::text_query::ArrayParameter,
        limit: usize,
    ) -> Result<Vec<Row>> {
        self.io.query_array_rows(sql, values, limit).await
    }
}

/// What the server answers to a statement that it ended at its own time limit.
fn out_of_time() -> Error {
    use culprit_model::error::{DatabaseCode, DatabaseFailure};
    Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, DatabaseCode::sql_state("57014"))
}

/// The history takes by far the longest. Without it the list of the jobs still says which one failed last.
#[tokio::test]
async fn a_history_that_takes_too_long_is_missing_alone_and_the_failed_job_still_opens_its_incident() {
    const HISTORY: usize = 4;
    let ended = "2026-11-15T09:00:30.000001Z";
    let failed = state_with(&[
        ("runs_shown", Some("t")),
        ("stats_last_run_started_at", Some("2026-11-15T08:59:00Z")),
        ("stats_last_run_finished_at", Some(ended)),
    ]);
    let held = |ends_with| {
        let mut io = reader_of(false, vec![failed.clone()], true);
        io.replies[HISTORY] = Err(out_of_time());
        Held { io, ends_with }
    };
    let mut io = held(None);
    let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
    assert!(captured.is_valid());
    let [states, runs, _] = captured.sources.as_slice() else { panic!("three lists") };
    assert_eq!((states.records, states.stopped, states.error_code), (1, None, None));
    assert_eq!((runs.state, runs.stopped), (culprit_model::SourceState::Unavailable, Some(CollectionStop::TimedOut)));
    assert_eq!(runs.time_limit_ms, Some(LIMIT.statement_timeout_ms));
    let says = runs.failure_message(|_| unreachable!("the time limit says more")).unwrap().render();
    assert!(says.contains(TIMESCALE_JOB_RUNS_SOURCE) && says.contains("1.0 s"), "{says}");
    assert_eq!(opened(&captured), [ended]);
    assert_eq!(io.io.calls.len(), 8, "the questions whose database this is came after it");

    // If the connection ended with it, nobody can prove that the rest comes from the same server.
    let mut io = held(Some(HISTORY + 1));
    let error = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    assert_eq!(io.io.calls.len(), HISTORY + 1);
}

#[tokio::test]
async fn each_list_that_takes_too_long_leaves_the_others_there() {
    use continuous_aggregates::tests::{aggregate, reader_with_aggregates};
    for (late, source) in
        [(3, TIMESCALE_JOBS_SOURCE), (4, TIMESCALE_JOB_RUNS_SOURCE), (5, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE)]
    {
        let mut io = reader_with_aggregates(vec![aggregate(None)], false);
        io.replies[late] = Err(out_of_time());
        let captured = capture(&mut Held { io, ends_with: None }, "fixture.invalid", 9, &LIMIT).await.unwrap();
        for one in &captured.sources {
            let expected = (one.source == source).then_some(CollectionStop::TimedOut);
            assert_eq!(one.stopped, expected, "{} without {source}", one.source);
            assert_eq!(one.records == 0, one.source == source, "{} without {source}", one.source);
        }
    }
    // Two late lists leave room for the question whose database this is, and three don't.
    let mut io = reader_with_aggregates(vec![aggregate(None)], false);
    (io.replies[3], io.replies[4]) = (Err(out_of_time()), Err(out_of_time()));
    io.replies.remove(5);
    let captured = capture(&mut Held { io, ends_with: None }, "fixture.invalid", 9, &LIMIT).await.unwrap();
    let stops: Vec<_> = captured.sources.iter().map(|one| one.stopped.unwrap()).collect();
    assert_eq!(stops, [CollectionStop::TimedOut, CollectionStop::TimedOut, CollectionStop::AfterSlowPart]);
    let each = slow_source::until_the_server_ends_it(Duration::from_millis(LIMIT.statement_timeout_ms.into()));
    assert!(each * (slow_source::MOST_LATE as u32) < Duration::from_millis(LIMIT.total_timeout_ms.into()));

    // Only its own time limit leaves a gap. A server that lost the view, for example, ends the read.
    let mut io = reader();
    io.replies[4] = Err(Error::new(ErrorCode::QueryFailed, "fixture"));
    assert!(capture(&mut Held { io, ends_with: None }, "fixture.invalid", 9, &LIMIT).await.is_err());
}

#[tokio::test]
async fn caller_row_limit_retains_original_positions_and_marks_both_truncation_and_skipped_runs() {
    let mut io = reader();
    io.replies[3] = Ok(vec![state_with(&[("all_rows", Some("2"))]); 2]);
    io.replies.remove(4);
    let budget = CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default().intersection(&LIMIT) };
    let captured = capture(&mut io, "fixture.invalid", 9, &budget).await.unwrap();
    assert_eq!(captured.observations.len(), 1);
    assert_eq!(captured.sources[0].stopped, Some(CollectionStop::RowLimit));
    assert_eq!(captured.sources[1].stopped, Some(CollectionStop::RowLimit));
    assert_eq!(captured.sources[1].state, culprit_model::SourceState::Unavailable);
    assert_eq!(io.calls.len(), 7);
}
#[tokio::test]
async fn errors_stop_all_followup_and_final_catalog_or_native_generation_changes_discard_provisional_points() {
    for failure in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::QueryLimit] {
        let mut io = reader();
        io.replies[3] = Err(failure.error());
        let error = capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT))
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), failure);
        assert_eq!(io.calls.len(), 4);
    }
    let mut io = reader();
    let mut changed = catalog();
    changed[0] = replace(&changed[0], "view_oid", Some("29000"));
    io.replies[7] = Ok(changed);
    assert_eq!(
        CollectionStop::from_error(
            &capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT))
                .await
                .unwrap_err()
        ),
        CollectionStop::SourceChanged
    );
    let mut io = reader();
    io.replies[5] = Ok(vec![crate::reads::progress::test_support::metadata_with("f", "2026-11-15T10:00:00Z")]);
    assert_eq!(
        CollectionStop::from_error(
            &capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT))
                .await
                .unwrap_err()
        ),
        CollectionStop::SourceChanged
    );
    assert_eq!(io.calls.len(), 6, "failed final native authority cannot start another source query");
}
#[tokio::test]
async fn permission_capability_skips_the_denied_view_and_selects_errors_without_fabricating_succeeded() {
    let mut io = reader();
    let mut catalog = catalog();
    catalog[2] = replace(&catalog[2], "can_select", Some("f"));
    io.replies[2] = Ok(catalog.clone());
    io.replies[7] = Ok(catalog);
    let row = crate::reads::progress::test_support::row(&[
        ("observed_at", Some(AT)),
        ("native_run_id", None),
        ("job_id", Some("1000")),
        ("process_id", None),
        ("proc_schema", Some("public")),
        ("proc_name", Some("reported_label")),
        ("started_at", Some("2026-11-15T09:00:00Z")),
        ("finished_at", None),
        ("succeeded", None),
        ("sql_state", None),
    ]);
    io.replies[4] = Ok(vec![row]);
    let captured =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    assert_eq!(captured.metadata.run_view, Some(TimescaleJobViewKind::Errors));
    assert!(io.calls[4].contains("timescaledb_information.job_errors r"));
    assert!(!io.calls[4].contains("pg_stat_activity"));
    assert!(captured.sources.iter().all(|source| source.error_code != Some(ErrorCode::QueryFailed)));
}

#[tokio::test]
async fn absent_extension_and_denied_views_never_construct_a_native_data_select() {
    let mut io = reader();
    let absent = catalog()
        .iter()
        .map(|row| {
            let row = replace(row, "extension_oid", None);
            let row = replace(&row, "extension_version", None);
            let row = replace(&row, "view_oid", None);
            let row = replace(&row, "columns", None);
            replace(&row, "can_select", None)
        })
        .collect::<Vec<_>>();
    io.replies[2] = Ok(absent.clone());
    io.replies[7] = Ok(absent);
    io.replies.remove(4);
    io.replies.remove(3);
    let snapshot =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    assert_eq!(io.calls.len(), 6);
    assert!(snapshot.observations.is_empty());
    assert!(snapshot.sources.iter().all(|source| source.state == culprit_model::SourceState::NotApplicable));
    assert!(io.calls.iter().all(|sql| !sql.contains("FROM timescaledb_information.")));
    let mut io = reader();
    let denied = catalog()
        .iter()
        .map(|row| if row.text("view_oid").is_some() { replace(row, "can_select", Some("f")) } else { row.clone() })
        .collect::<Vec<_>>();
    io.replies[2] = Ok(denied.clone());
    io.replies[7] = Ok(denied);
    io.replies.remove(4);
    io.replies.remove(3);
    let snapshot =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    assert_eq!(io.calls.len(), 6);
    assert!(snapshot.sources.iter().all(|source| source.state == culprit_model::SourceState::Unavailable));
}
#[tokio::test]
async fn optional_columns_are_projected_as_unknown_and_malformed_required_native_types_never_enter_queries() {
    let view = discovery::View {
        capability: TimescaleJobViewCapability {
            kind: TimescaleJobViewKind::Errors,
            state: TimescaleJobViewState::Available,
            identity: None,
        },
        columns: BTreeMap::from([("job_id".into(), 23), ("start_time".into(), 1184), ("finish_time".into(), 1184)]),
    };
    let sql = sql::runs(
        &view,
        &TimescaleJobRunWindow { from: "2026-11-14T00:00:00Z".into(), until: "2026-11-15T00:00:00Z".into() },
        4,
    )
    .unwrap();
    assert!(!sql.contains("r.pid"));
    assert!(!sql.contains("r.proc_schema"));
    assert!(!sql.contains("r.sqlerrcode"));
    assert!(sql.contains("NULL::text AS succeeded"));
    let mut fields = catalog();
    fields[0] = replace(&fields[0], "columns", Some(r#"[{"name":"job_id","oid":25}]"#));
    let mut io = reader();
    io.replies[2] = Ok(fields.clone());
    io.replies[7] = Ok(fields);
    io.replies.remove(3);
    let snapshot =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    assert_eq!(
        snapshot.metadata.view(TimescaleJobViewKind::Jobs).unwrap().state,
        TimescaleJobViewState::UnsupportedColumns
    );
    assert_eq!(snapshot.sources[0].state, culprit_model::SourceState::Unavailable);
    assert_eq!(snapshot.observations.len(), 1);
    assert!(!io.calls.iter().any(|sql| sql.contains("FROM timescaledb_information.jobs j")));
}

#[tokio::test]
async fn only_the_verified_interface_strengthens_reported_procedure_label_provenance() {
    let mut io = reader();
    let mut known = catalog();
    known[2] = replace(&known[2], "can_select", Some("f"));
    io.replies[2] = Ok(known.clone());
    io.replies[7] = Ok(known);
    let original = run();
    let fields =
        ["observed_at", "job_id", "process_id", "proc_schema", "proc_name", "started_at", "finished_at", "sql_state"];
    let row = Row::from_fields(
        fields
            .into_iter()
            .map(|key| (key.into(), original.text(key)))
            .chain([("native_run_id".into(), None), ("succeeded".into(), None)]),
    );
    io.replies[4] = Ok(vec![row]);
    let captured =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    let TimescaleJobPoint::Run(point) = captured.observations[1].scheduler_point().unwrap().2 else { panic!() };
    assert_eq!(point.procedure.as_ref().unwrap().origin, TimescaleJobProcedureOrigin::Stored);
    let mut io = reader();
    let unknown = catalog().iter().map(|row| replace(row, "extension_version", Some("2.99.0"))).collect::<Vec<_>>();
    io.replies[2] = Ok(unknown.clone());
    io.replies[7] = Ok(unknown);
    let captured =
        capture(&mut io, "fixture.invalid", 9, &CollectionBudget::default().intersection(&LIMIT)).await.unwrap();
    let TimescaleJobPoint::Run(point) = captured.observations[1].scheduler_point().unwrap().2 else { panic!() };
    assert_eq!(point.procedure.as_ref().unwrap().origin, TimescaleJobProcedureOrigin::Unknown);
}

mod configuration_check;

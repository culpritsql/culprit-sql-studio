use super::*;
use culprit_model::ErrorCode;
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
/// TimescaleDB leaves out the runs of other owners' jobs and says nothing. The list of the jobs still has their last run.
#[tokio::test]
async fn a_login_that_may_not_see_the_runs_is_told_so_and_still_learns_of_a_failure() {
    use crate::timescale::jobs::evidence::{SchedulerIncident, TIMESCALE_JOB_RUNS_SOURCE};
    use culprit_model::coverage::MissingRight;
    use culprit_protocol::scheduler::SchedulerOriginal;
    let ended = Some("2026-11-15T09:00:30.000001Z");
    let job = |runs_shown, ended| {
        state_with(&[
            ("runs_shown", Some(runs_shown)),
            ("stats_last_run_started_at", Some("2026-11-15T08:59:00Z")),
            ("stats_last_run_finished_at", ended),
        ])
    };
    let yesterday = state_with(&[("runs_shown", Some("f"))]);
    let opened = |captured: &JobRead| {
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
        failed.collect::<Vec<_>>()
    };
    for (job, owns_database, sees_all, failures) in [
        (job("t", ended), "f", true, 0),
        (job("f", ended), "f", false, 1),
        (job("f", ended), "t", true, 0),
        (job("f", None), "f", false, 0),
        (yesterday, "f", false, 0),
    ] {
        let mut io = reader();
        let catalog: Vec<_> = catalog().iter().map(|row| replace(row, "database_owner", Some(owns_database))).collect();
        (io.replies[2], io.replies[7]) = (Ok(catalog.clone()), Ok(catalog));
        (io.replies[3], io.replies[4]) = (Ok(vec![job]), Ok(vec![]));
        let captured = capture(&mut io, "fixture.invalid", 9, &LIMIT).await.unwrap();
        let runs = captured.sources.iter().find(|one| one.source == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
        assert_eq!(runs.complete_scope, sees_all);
        let right = MissingRight::Named { rights: vec![JOB_RUNS.needs[0].every_row.unwrap().into()] };
        assert_eq!(runs.missing_right, (!sees_all).then_some(right));
        assert_eq!(opened(&captured), vec![ended.unwrap(); failures]);
    }
}

#[tokio::test]
async fn caller_row_limit_retains_original_positions_and_marks_both_truncation_and_skipped_runs() {
    let mut io = reader();
    io.replies[3] = Ok(vec![state(), state()]);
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

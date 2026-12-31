use super::fixture::{
    MSSQL_AGENT_HISTORY_SOURCE, azure, context_row, history_row, job_row, layout_rows, replies, step_row,
};
use super::*;
use crate::agent_jobs::reads::MAX_SOURCE_QUERIES;
use crate::agent_jobs::{MssqlAgentAvailability, MssqlAgentMetadataRecheck, MssqlAgentObject};
use crate::instance::fixture::{epoch, metadata};
use crate::resources::reads::history::fixture::instance_pressure_row;
use crate::row::{Val, integer, replace, text};
use crate::scan::areas::jobs::collect_from;
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{ErrorCode, SourceState, coverage::WhyPartial};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown};

mod permissions;

const MSSQL_AGENT_CONTEXT_SOURCE: &str = crate::sources::AGENT_CONTEXT.name;
const MSSQL_AGENT_JOBS_SOURCE: &str = crate::sources::AGENT_JOBS.name;
const MSSQL_AGENT_STEPS_SOURCE: &str = crate::sources::AGENT_STEPS.name;
#[tokio::test]
async fn azure_sql_never_dispatches_msdb_and_express_retains_a_truthful_not_applicable_profile() {
    let mut io = FakeRead::new(azure());
    let read = capture(
        &mut io,
        ReadSubject::Selected(&CollectionSubject::Database),
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(read.sources.iter().all(|source| source.state == SourceState::NotApplicable));
    assert!(read.observations.is_empty());
    assert_eq!(io.queries(), 4);
    assert!(io.calls.iter().all(|call| !call.sql.to_ascii_lowercase().contains("msdb")));
    let express = replace(&metadata(), &[("edition", Val::Int(4))]);
    let mut io =
        FakeRead::new(vec![Ok(vec![express.clone()]), Ok(vec![epoch(100)]), Ok(vec![express]), Ok(vec![epoch(100)])]);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 4);
    assert_eq!(read.metadata.availability, MssqlAgentAvailability::NotApplicable);
    assert!(read.observations.is_empty());
    assert!(io.calls.iter().all(|call| !call.sql.contains("msdb")));
}
#[tokio::test]
async fn denied_capability_and_missing_columns_never_become_healthy_empty_or_exception_fallback_reads() {
    let denied = layout_rows()
        .iter()
        .map(|row| {
            replace(
                row,
                &[("object_select", Val::Int(0)), ("service_visibility", Val::Int(0)), ("is_sysadmin", Val::Int(0))],
            )
        })
        .collect::<Vec<_>>();
    let mut io = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![instance_pressure_row()]),
        Ok(denied.clone()),
        Ok(vec![instance_pressure_row()]),
        Ok(denied),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
    ]);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 8);
    assert!(read.sources.iter().all(
        |source| source.state == SourceState::Unavailable && source.error_code == Some(ErrorCode::PermissionDenied)
    ));
    assert!(read.observations.is_empty());
    let mut rows = layout_rows();
    let index = rows.iter().position(|row| text(row, "column_name").unwrap() == "run_requested_source").unwrap();
    rows[index] = replace(&rows[index], &[("native_type", Val::Null), ("native_nullable", Val::Null)]);
    let mut replies = replies();
    replies[3] = Ok(rows.clone());
    replies[9] = Ok(rows);
    let mut io = FakeRead::new(replies);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(!read.metadata.available(MssqlAgentObject::Activity));
    assert!(!io.calls[6].sql.contains("sysjobactivity"));
    assert_eq!(io.queries(), 13);
}
#[tokio::test]
async fn native_null_status_bounded_retained_history_and_final_layout_change_remain_raw_and_partial() {
    let mut inputs = replies();
    let context = replace(&context_row(), &[("service_status", Val::Null)]);
    inputs[5] = Ok(vec![context.clone()]);
    inputs[10] = Ok(vec![context]);
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(
        read.observations
            .iter()
            .filter_map(|row| {
                if let crate::agent_jobs::AgentRow::Context(point) = &row.row { Some(point) } else { None }
            })
            .all(|point| point.services[0].status.is_none())
    );
    let mut inputs = replies();
    let changed = layout_rows().iter().map(|row| replace(row, &[("object_id", Val::Int(999))])).collect();
    inputs[9] = Ok(changed);
    assert!(inputs.remove(10).is_ok(), "omit the scripted payload read for the denied source");
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.recheck, MssqlAgentMetadataRecheck::Changed);
    assert_eq!(io.queries(), 12);
    assert!(read.sources.iter().all(|source| !source.complete_scope));
}
#[tokio::test]
async fn terminal_failures_stop_without_followup_and_close_uncertainty_withholds_positive_scan_rows() {
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::RowLimit,
        CollectionStop::ByteLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut inputs = replies();
        inputs[6] = Err(ReadError::Stopped(stop));
        inputs.truncate(7);
        let mut io = FakeRead::new(inputs);
        let (read, coverage) =
            collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
        assert!(read.is_none());
        assert_eq!(io.queries(), 7, "{stop:?}");
        assert_eq!(io.closed, 1);
        assert!(coverage.outcomes().iter().all(|source| source.state == SourceState::Unavailable));
    }
    let mut io = FakeRead::new(replies());
    io.shutdown = SourceShutdown::Unconfirmed;
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.closed, 1);
    let mut io = FakeRead::new(replies()).with_query_limit(7);
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.queries(), 7);
    assert_eq!(io.closed, 1);
}
#[tokio::test]
async fn changed_instance_epoch_duplicate_history_and_wrong_agent_session_never_publish_rebound_facts() {
    for change in ["epoch", "instance", "duplicate", "activity-session"] {
        let mut inputs = replies();
        match change {
            "epoch" => inputs[12] = Ok(vec![epoch(101)]),
            "instance" => {
                inputs[11] = Ok(vec![replace(&metadata(), &[("machine_name", Val::Text("different".into()))])])
            }
            "duplicate" => inputs[8] = Ok(vec![history_row(), history_row()]),
            _ => {
                let job = replace(&job_row(), &[("activity_session_id", Val::Int(8))]);
                inputs[6] = Ok(vec![job]);
            }
        }
        let mut io = FakeRead::new(inputs);
        let result = capture(
            &mut io,
            ReadSubject::Connected,
            &bounded_budget(&CollectionBudget::upper_limits()),
            "fixture.invalid",
            1433,
        )
        .await;
        assert!(result.is_err(), "{change}");
    }
}

#[tokio::test]
async fn permission_failure_of_one_native_family_preserves_other_facts_and_never_retries_the_family() {
    let mut inputs = replies();
    inputs[6] = Err(refusal(ErrorCode::PermissionDenied, 229));
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(io.queries(), 13);
    let outcome = read.sources.iter().find(|source| source.source == MSSQL_AGENT_JOBS_SOURCE).unwrap();
    assert_eq!(outcome.state, SourceState::Unavailable);
    let table = culprit_model::SourceFailure::missing(&["SELECT ON msdb.dbo.sysjobs"]);
    assert_eq!(outcome.failure(), Some(table), "only what this family reads");
    assert_eq!(outcome.records, 0);
    assert!(read.observations.iter().any(|row| matches!(row.row, crate::agent_jobs::AgentRow::History(_))));
}
/// The history of a server with many jobs is long. The driver keeps its session after one statement that ran out of time,
/// so what was read before it stays, and the server isn't asked for another list.
#[tokio::test]
async fn a_list_out_of_time_is_missing_and_those_before_it_stay() {
    let lists = [MSSQL_AGENT_JOBS_SOURCE, MSSQL_AGENT_STEPS_SOURCE, MSSQL_AGENT_HISTORY_SOURCE];
    for (late, source) in lists.into_iter().enumerate() {
        let mut inputs = replies();
        inputs[6 + late] = Err(ReadError::Stopped(CollectionStop::TimedOut));
        inputs.drain(7 + late..9);
        let budget = bounded_budget(&CollectionBudget::upper_limits());
        let mut io =
            FakeRead::new(inputs).with_binding(crate::session::scripted::Pinned).with_query_limit(budget.max_queries);
        let read = capture(&mut io, ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap();
        let not_asked = 2 - late;
        let by_the_driver = 1;
        assert_eq!(
            io.queries() as usize,
            13 - not_asked + by_the_driver,
            "{source}: the questions at the end are asked"
        );
        for (position, name) in lists.into_iter().enumerate() {
            let one = read.sources.iter().find(|one| one.source == name).unwrap();
            assert!(one.is_valid(), "{one:?}");
            let expected = match position.cmp(&late) {
                std::cmp::Ordering::Less => (1, None),
                std::cmp::Ordering::Equal => (0, Some(CollectionStop::TimedOut)),
                std::cmp::Ordering::Greater => (0, Some(CollectionStop::AfterSlowPart)),
            };
            assert_eq!((one.records, one.stopped), expected, "{name} without {source}");
        }
        assert_eq!(read.metadata.recheck, MssqlAgentMetadataRecheck::Unchanged);
    }
}
/// A long list keeps the places of the others, and each says how many rows there are.
#[tokio::test]
async fn a_long_list_ends_with_its_own_places_and_says_how_many_rows_there_are() {
    let mut inputs = replies();
    let jobs = (0..129).map(|n| {
        let id = format!("aaaaaaaa-1111-2222-3333-{n:012}");
        replace(&job_row(), &[("job_id", Val::Text(id)), ("all_rows", Val::Int(300))])
    });
    inputs[6] = Ok(jobs.collect());
    let mut io = FakeRead::new(inputs);
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    let read = capture(&mut io, ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap();
    let source = |name: &str| read.sources.iter().find(|source| source.source == name).unwrap();
    let jobs = source(MSSQL_AGENT_JOBS_SOURCE);
    assert_eq!((jobs.records, jobs.stopped, jobs.all_rows), (128, Some(CollectionStop::RowLimit), Some(300)));
    assert!(!jobs.complete_scope && !jobs.lacks_rows_without_a_reason());
    for other in [MSSQL_AGENT_STEPS_SOURCE, MSSQL_AGENT_HISTORY_SOURCE] {
        assert_eq!((source(other).records, source(other).stopped), (1, None), "{other}");
    }
    // The rows about the service and the last look at it have theirs too.
    let budget = CollectionBudget { max_snapshot_rows: 322, ..budget };
    let mut io = FakeRead::new(replies());
    capture(&mut io, ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap();
    assert_eq!([6, 7, 8].map(|call| io.calls[call].limit), [65, 129, 129]);
}

/// An incident of a failed job needs only the record that says so. The first of these records is of a server with change data
/// capture, whose job never ends.
#[tokio::test]
async fn a_failed_run_counts_although_a_time_or_duration_makes_no_sense() {
    let (failed, running) = (0, 4);
    let odd = [
        (running, "run_duration", 191, (true, false)),
        (running, "run_duration", 131, (true, false)),
        (failed, "run_duration", 131, (true, true)),
        (failed, "run_duration", 191, (true, false)),
        (failed, "run_duration", 6100, (true, false)),
        (failed, "run_duration", -1, (true, false)),
        (failed, "run_time", 250000, (false, true)),
        (failed, "run_date", 0, (false, true)),
    ];
    let runs = odd.iter().zip(1..).map(|((status, column, value, _), id)| {
        let same = [("instance_id", Val::Int(id)), ("run_status", Val::Int(*status)), (*column, Val::Int(*value))];
        replace(&history_row(), &same)
    });
    let mut inputs = replies();
    inputs[8] = Ok(runs.collect());
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    let read =
        capture(&mut FakeRead::new(inputs), ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap();
    let runs: Vec<_> = read
        .observations
        .iter()
        .filter_map(|sample| match &sample.row {
            crate::agent_jobs::AgentRow::History(run) => Some(run),
            _ => None,
        })
        .collect();
    assert_eq!(runs.len(), odd.len());
    for (run, (status, column, value, known)) in runs.iter().zip(odd) {
        let shown = (run.local_start().is_some(), run.duration_seconds().is_some());
        assert_eq!((i64::from(run.run_status), shown), (status, known), "{column} {value}");
    }
    assert_eq!(runs[0].run_duration, "191", "as the Agent wrote it");
    let history = read.sources.iter().find(|source| source.source == MSSQL_AGENT_HISTORY_SOURCE).unwrap();
    assert_eq!((history.records as usize, history.why_partial), (odd.len(), Some(WhyPartial::KeptHistory)));
}

#[tokio::test]
async fn an_entry_that_nobody_understands_costs_only_itself() {
    let lists = [
        (6, job_row(), MSSQL_AGENT_JOBS_SOURCE),
        (7, step_row(), MSSQL_AGENT_STEPS_SOURCE),
        (8, history_row(), MSSQL_AGENT_HISTORY_SOURCE),
    ];
    for (place, row, name) in lists {
        let broken = replace(&row, &[("job_id", Val::Text("no job".into()))]);
        for (rows, state, records, why) in [
            (vec![broken.clone(), row], SourceState::Partial, 1, Some(WhyPartial::NotUnderstood)),
            (vec![broken], SourceState::Unavailable, 0, None),
        ] {
            let mut inputs = replies();
            inputs[place] = Ok(rows);
            let budget = bounded_budget(&CollectionBudget::upper_limits());
            let mut io = FakeRead::new(inputs);
            let read = capture(&mut io, ReadSubject::Connected, &budget, "fixture.invalid", 1433).await.unwrap();
            let source = read.sources.iter().find(|source| source.source == name).unwrap();
            assert_eq!((source.state, source.records, source.why_partial), (state, records, why), "{name}");
            assert!(!source.complete_scope);
        }
    }
}

/// The jobs whose last run failed, their steps and that run come before everything else.
#[test]
fn every_list_begins_with_what_failed() {
    use crate::agent_jobs::reads::sql;
    let order = |sql: &str| {
        let (order, _) = sql.rsplit_once(" ORDER BY ").unwrap().1.split_once(" OPTION(").unwrap();
        order.to_owned()
    };
    let failed_first = "CASE WHEN f.last_failure=f.last_end THEN 0 WHEN f.last_failure>0 THEN 1 ELSE 2 END,";
    for activity in [false, true] {
        let jobs = sql::jobs(activity, true);
        assert!(jobs.contains(failed_first), "{jobs}");
        assert_eq!(order(&jobs), "f.place,f.last_failure DESC,f.job_id");
        let unknown = sql::jobs(activity, false);
        assert!(order(&unknown) == "j.job_id" && !unknown.contains("sysjobhistory"), "without the right to read it");
    }
    assert!(sql::steps(true).contains(failed_first));
    assert_eq!(order(&sql::steps(true)), "f.place,f.last_failure DESC,f.job_id,j.step_id");
    assert!(order(&sql::steps(false)) == "j.job_id,j.step_id" && !sql::steps(false).contains("sysjobhistory"));
    let history = sql::history();
    assert!(history.contains("CASE WHEN n.instance_id IN (f.last_failure,f.before_failure) THEN 0 "));
    assert_eq!(order(&history), "f.place,f.run DESC,f.instance_id DESC");
    for sql in [sql::jobs(true, true), sql::steps(true), history] {
        assert_eq!(sql.matches("FROM msdb.dbo.sysjobhistory ORDER BY instance_id DESC").count(), 1, "{sql}");
        assert!(
            sql.contains("@records bigint=10000,") && sql.contains("SELECT TOP(@records) "),
            "only the newest: {sql}"
        );
        assert!(!sql.to_lowercase().contains("message,") && !sql.contains("command"));
    }
}

/// A server without free memory still has to say which job fails. So each list comes in the order of a key: that of a small
/// table, or that of the job tables themselves.
#[test]
fn no_list_waits_for_query_memory() {
    use crate::agent_jobs::reads::sql;
    for sql in [sql::jobs(true, true), sql::steps(true), sql::history()] {
        assert!(!sql.contains(" OVER ") && !sql.contains("DISTINCT"), "{sql}");
        assert_eq!(
            sql.matches("GROUP BY").count(),
            sql.matches("ORDER GROUP").count(),
            "in the order of the key: {sql}"
        );
        let fills = sql.matches("INSERT @").count();
        assert_eq!(sql.matches("PRIMARY KEY").count(), fills, "{sql}");
        assert_eq!(sql.matches("=1))").count(), fills - 1, "all but the grouped one are planned for one row: {sql}");
        assert!(sql.ends_with("OPTION(MAXDOP 1,FORCE ORDER,LOOP JOIN)"), "{sql}");
    }
    for (sql, key) in [
        (sql::jobs(true, true), "place,last_failure DESC,job_id"),
        (sql::steps(true), "place,last_failure DESC,job_id,step_id"),
        (sql::history(), "place,run DESC,instance_id DESC"),
    ] {
        assert!(sql.contains(&format!("PRIMARY KEY({key})")), "{sql}");
    }
}

#[tokio::test]
async fn bounded_history_tail_uses_one_overflow_witness_and_retains_the_original_admitted_limit() {
    let mut inputs = replies();
    let run = |id| replace(&history_row(), &[("instance_id", Val::Int(id)), ("all_rows", Val::Int(257))]);
    inputs[8] = Ok((1..=257).map(run).collect());
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.history_limit, 256);
    let history = read.sources.iter().find(|source| source.source == MSSQL_AGENT_HISTORY_SOURCE).unwrap();
    assert_eq!(history.records, 256);
    assert!(!history.complete_scope);
    assert_eq!(io.calls[8].limit, 257);
    assert_eq!(io.queries(), 13);
}
#[tokio::test]
async fn native_system_object_ids_keep_their_signed_identity_and_incomplete_metadata_does_not_promote_visibility() {
    let mut inputs = replies();
    let native = layout_rows()
        .iter()
        .map(|row| {
            if integer(row, "kind").unwrap() == 5 {
                replace(row, &[("object_id", Val::Int(-100))])
            } else {
                row.clone()
            }
        })
        .collect::<Vec<_>>();
    inputs[3] = Ok(native.clone());
    inputs[9] = Ok(native);
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.metadata.capability(MssqlAgentObject::Services).unwrap().object_id.as_deref(), Some("-100"));
    let mut inputs = replies();
    inputs[9] = Err(refusal(ErrorCode::PermissionDenied, 229));
    assert!(inputs.remove(10).is_ok(), "omit the scripted payload read for the denied source");
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert!(matches!(
        read.metadata.recheck,
        MssqlAgentMetadataRecheck::Unavailable { error_code: ErrorCode::PermissionDenied }
    ));
    assert!(read.sources.iter().all(|source| !source.complete_scope));
    assert_eq!(io.queries(), 12);
}

#[tokio::test]
async fn both_instance_resource_checkpoints_fail_closed_without_dispatching_agent_payload_or_retrying() {
    // The whole read has 13 statements. The driver sends one more after one that ran out of time.
    assert_eq!(bounded_budget(&CollectionBudget::upper_limits()).max_queries, 14);
    for index in [2usize, 4] {
        for stop in [
            CollectionStop::Pressure,
            CollectionStop::PressureUnavailable,
            CollectionStop::Cancelled,
            CollectionStop::TimedOut,
        ] {
            let mut inputs = replies();
            inputs[index] = Err(ReadError::Stopped(stop));
            inputs.truncate(index + 1);
            let mut io = FakeRead::new(inputs);
            let (read, _) =
                collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433)
                    .await;
            assert!(read.is_none());
            assert_eq!(io.queries() as usize, index + 1);
            assert_eq!(io.closed, 1);
            assert!(io.calls.iter().all(|call| !call.sql.contains("FROM msdb.dbo.sysjob")));
        }
        let mut inputs = replies();
        inputs[index] = Ok(vec![]);
        inputs.truncate(index + 1);
        let mut io = FakeRead::new(inputs);
        let error = capture(
            &mut io,
            ReadSubject::Connected,
            &bounded_budget(&CollectionBudget::upper_limits()),
            "fixture.invalid",
            1433,
        )
        .await
        .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::PressureUnavailable);
        assert_eq!(io.queries() as usize, index + 1);
    }
    let mut io = FakeRead::new(replies()).with_query_limit(12);
    let (read, _) =
        collect_from(&mut io, &bounded_budget(&CollectionBudget::upper_limits()), "fixture.invalid", 1433).await;
    assert!(read.is_none());
    assert_eq!(io.queries(), 12);
    assert_eq!(io.closed, 1);
}

#[tokio::test]
async fn empty_agent_tables_preserve_the_two_native_context_points_and_partial_retained_history() {
    let mut inputs = replies();
    for index in [6, 7, 8] {
        inputs[index] = Ok(vec![]);
    }
    let mut io = FakeRead::new(inputs);
    let read = capture(
        &mut io,
        ReadSubject::Connected,
        &bounded_budget(&CollectionBudget::upper_limits()),
        "fixture.invalid",
        1433,
    )
    .await
    .unwrap();
    assert_eq!(read.observations.len(), 2);
    assert!(read.observations.iter().all(|row| matches!(row.row, crate::agent_jobs::AgentRow::Context(_))));
    for source in &read.sources {
        let (state, complete_scope, records) = match source.source.as_str() {
            MSSQL_AGENT_CONTEXT_SOURCE => (SourceState::Collected, true, 2),
            MSSQL_AGENT_HISTORY_SOURCE => (SourceState::Partial, false, 0),
            MSSQL_AGENT_JOBS_SOURCE | MSSQL_AGENT_STEPS_SOURCE => (SourceState::Empty, true, 0),
            _ => panic!("unexpected Agent source"),
        };
        assert_eq!((source.state, source.complete_scope, source.records), (state, complete_scope, records));
        // "Partial" alone would look as if the read had lost something.
        let why = source.missing_rows_message().map(|why| why.render());
        let removed =
            "mssql-agent-job-history has only the entries that the server still keeps. Older ones can be missing.";
        assert_eq!(why.as_deref(), (state == SourceState::Partial).then_some(removed));
    }
    assert_eq!(io.queries(), MAX_SOURCE_QUERIES);
    assert_eq!(io.close().await, SourceShutdown::Quiescent);
}

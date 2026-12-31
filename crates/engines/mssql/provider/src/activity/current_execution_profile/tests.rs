use super::*;
use crate::activity::ReadOptions;
use crate::read::ReadError;
use crate::resources::test_support::refusal;
use crate::resources::test_support::replace;
use crate::value::Val;
use culprit_model::Counter;
use culprit_model::{ErrorCode, plan::NodeKind};
use culprit_mssql_knowledge::activity::reads::held::current_execution_profile_fixture::{
    cache, guard, native_focus_for_role, native_focus_for_statement,
};
pub(crate) use culprit_mssql_knowledge::activity::reads::held::current_execution_profile_fixture::{
    layout, native_focus, profile, replies, task,
};
use culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::{finished_runs, text_only};
use culprit_mssql_knowledge::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionProfileRead, ExecutionTaskContext,
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::sync::atomic::Ordering;

pub(crate) fn reader(
    io: culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::Io,
) -> ActivityReader<culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::Io> {
    ActivityReader::new(
        io,
        ReadOptions {
            budget: crate::capture_budgets::bounded("mssql.current-execution-profile", &CollectionBudget::default()),
            identity: IdentityDetail::Endpoint,
        },
        "fixture.invalid".into(),
        1433,
    )
}
#[tokio::test]
async fn exact_held_request_threads_and_selected_parser_context_reuse_native_owners_without_cached_runtime() {
    for writable in [true, false] {
        let focus = native_focus_for_role(writable).await;
        let mut native = replies();
        for rows in native.iter_mut().flatten() {
            for row in rows {
                *row = replace(
                    row,
                    &[
                        ("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
                        ("database_updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into())),
                    ],
                );
            }
        }
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        let point = reader.read_current_execution_profile(&focus).await.unwrap().point;
        assert!(point.is_valid());
        assert_eq!(reader.query_count(), 16);
        assert!(CurrentExecutionProfileEvidence::from_point(&point).unwrap().has_relational_input_context());
        let MssqlExecutionProfiles::Observed { rows, operators, .. } = &point.profiles else { panic!() };
        assert_eq!(rows[1].counters.rows_returned.as_deref(), Some("9007199254740993"));
        assert!(rows[0].counters.physical_reads.is_none());
        let MssqlExecutionOperators::Observed { nodes, .. } = operators else { panic!() };
        assert_eq!(nodes[0].kind, NodeKind::Scan);
        assert_eq!(nodes[0].parallel, Some(true));
        assert!(nodes[0].object.as_deref().unwrap().contains("items"));
        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.nodes[0].rows_returned.uneven());
        assert_eq!(evidence.nodes[0].threads[0].task_context, ExecutionTaskContext::CheckedAtBounds);
        let encoded = serde_json::to_string(&(
            &point.context,
            &point.work,
            &point.statement,
            &point.workers,
            &point.profiles,
            &point.relational_inputs,
        ))
        .unwrap();
        assert!(!encoded.contains("private-profile-literal"));
        let compact = serde_json::to_value(nodes).unwrap();
        assert!(compact[0].get("act_rows").is_none());
        assert!(compact[0].get("runtime").is_none(), "cached actual counters never become current execution facts");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().trace.closes.load(Ordering::SeqCst), 1);
        let calls = reader.session().trace.calls.lock().unwrap();
        let runs = calls.iter().position(|sql| sql.contains("FROM sys.dm_exec_query_stats stats")).unwrap();
        assert_eq!(calls.iter().filter(|sql| sql.contains("sys.dm_exec_query_stats")).count(), 1);
        let texts = calls.iter().rposition(|sql| sql.contains("sys.dm_exec_sql_text(b.sql_handle)")).unwrap();
        assert_eq!(calls.iter().filter(|sql| sql.contains("sys.dm_exec_sql_text(b.sql_handle)")).count(), 2);
        assert!(texts < runs, "a view that is too slow costs only the finished runs");
        assert_eq!(calls.iter().filter(|sql| sql.contains("worker.worker_address=task.worker_address")).count(), 2);
        assert_eq!(calls.iter().filter(|sql| sql.contains("FROM sys.dm_exec_query_profiles p")).count(), 1);
        assert!(calls.iter().all(|sql| !sql.contains("STATISTICS PROFILE ON")
            && !sql.contains("SET STATISTICS XML")
            && !sql.contains("total_worker_time")));
    }
}
#[tokio::test]
async fn empty_hidden_and_absent_profiling_preserve_request_work_without_healthy_zero_or_enabling() {
    for unavailable in ["empty", "absent", "hidden"] {
        let mut native = replies();
        if unavailable == "empty" {
            native[7] = Ok(vec![guard()]);
        } else {
            native[5] = Ok(vec![layout(unavailable != "hidden", false)]);
            native.remove(7).unwrap();
        }
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        let point = reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
        assert_eq!(point.work.as_ref().unwrap().reads, Some(Counter::new(9_007_199_254_740_993)));
        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.nodes.is_empty());
        if unavailable == "empty" {
            assert!(matches!(&point.profiles, MssqlExecutionProfiles::Observed { rows, .. } if rows.is_empty()));
        } else {
            assert!(matches!(point.profiles, MssqlExecutionProfiles::Unavailable { .. }));
        }
        assert_eq!(reader.query_count(), if unavailable == "empty" { 16 } else { 15 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn native_errors_and_cancellation_stop_before_any_replacement_client_or_final_dispatch() {
    for index in [4, 5, 6, 7, 8, 9, 10, 11, 12, 15] {
        let mut native = replies();
        native[index] = Err(refusal(ErrorCode::QueryFailed, 208));
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        assert!(reader.read_current_execution_profile(&native_focus().await).await.is_err());
        assert_eq!(reader.query_count(), index as u32 + 1);
        assert_eq!(reader.session().trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut native = replies();
        native[7] = Err(ReadError::Stopped(stop));
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        let error = reader.read_current_execution_profile(&native_focus().await).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.query_count(), 8);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn replaced_actor_plan_or_cache_generation_never_becomes_a_bound_operator_or_recovered_request() {
    for defect in ["login", "request", "statement", "plan", "cache-generation", "guard-plan"] {
        let mut native = replies();
        if defect == "cache-generation" {
            let later = [("compiled_later", Val::Bool(true))];
            native[11] = Ok(vec![replace(&finished_runs(5), &later)]);
        } else if defect == "guard-plan" {
            native[7] =
                Ok(vec![profile(1, 1), replace(&guard(), &[("checked_plan_handle", Val::Text("EEFF".into()))])]);
        } else {
            let changes = match defect {
                "login" => vec![("checked_session_generation", Val::Text("2020-01-01T04:00:01.0030000".into()))],
                "request" => vec![("checked_request_generation", Val::Text("2020-01-01T05:59:01.0030000".into()))],
                "statement" => vec![("checked_sql_handle", Val::Text("EEFF".into()))],
                _ => vec![("checked_plan_handle", Val::Text("EEFF".into()))],
            };
            native[10] = Ok(vec![replace(
                &culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::point(
                    "2020-01-01T06:00:00.8Z",
                ),
                &changes,
            )]);
        }
        // Without the finished runs of the same plan, nothing asks where the parameters came from.
        let unasked = match defect {
            "guard-plan" => 0,
            "cache-generation" => 1,
            _ => 2,
        };
        native.drain(13 - unasked..13);
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        let point = reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
        if matches!(defect, "login" | "request" | "statement") {
            assert_eq!(point.membership, FocusedRequestMembership::NotObserved);
            assert!(point.work.is_none());
        } else if defect == "cache-generation" {
            assert!(matches!(
                point.profiles,
                MssqlExecutionProfiles::Observed { operators: MssqlExecutionOperators::Unavailable { .. }, .. }
            ));
        } else {
            assert!(matches!(
                point.profiles,
                MssqlExecutionProfiles::Unavailable { reason: MssqlExecutionProfilesUnavailable::PlanChanged }
            ));
        }
        assert_eq!(
            reader.query_count() as usize,
            if matches!(defect, "guard-plan" | "cache-generation") { 16 - unasked } else { 14 }
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn reused_worker_tokens_and_unaligned_endpoint_clocks_withhold_attribution_or_refuse() {
    for defect in ["creation", "binding", "address", "clock", "database", "generation"] {
        let mut native = replies();
        match defect {
            "clock" => native[8] = Ok(vec![task("2020-01-01T06:00:00.1Z", 1)]),
            "database" => {
                native[7] = Ok(vec![profile(1, 1), replace(&guard(), &[("selected_database_id", Val::Int(8))])])
            }
            "generation" => (),
            _ => {
                let field = match defect {
                    "creation" => "worker_created_ms_ticks",
                    "binding" => "task_bound_ms_ticks",
                    _ => "worker_current_task_address",
                };
                let value = if defect == "address" { Val::Text("00000000000000FF".into()) } else { Val::Int(999) };
                native[8] = Ok(vec![
                    replace(&task("2020-01-01T06:00:00.6Z", 1), &[(field, value)]),
                    task("2020-01-01T06:00:00.6Z", 2),
                ]);
            }
        }
        let mut io = culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native);
        if defect == "generation" {
            io.change_at = Some(8);
        }
        let mut reader = reader(io);
        let result = reader.read_current_execution_profile(&native_focus().await).await;
        if matches!(defect, "clock" | "database" | "generation") {
            assert!(result.is_err(), "{defect}");
        } else {
            let point = result.unwrap().point;
            let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
            assert_eq!(evidence.nodes[0].threads[0].task_context, ExecutionTaskContext::Changed);
            assert!(evidence.nodes[0].threads[0].endpoint_wait.is_none());
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn profile_native_null_negative_width_duplicate_and_lookahead_have_explicit_outcomes() {
    for defect in ["null", "negative", "width", "duplicate", "lookahead"] {
        let mut native = replies();
        let row = match defect {
            "null" => replace(&profile(1, 1), &[("row_count", Val::Null)]),
            "negative" => profile(1, -1),
            "width" => replace(&profile(1, 1), &[("row_count", Val::Text("9223372036854775808".into()))]),
            _ => profile(1, 1),
        };
        native[7] = Ok(if defect == "duplicate" {
            vec![row.clone(), row, guard()]
        } else if defect == "lookahead" {
            vec![row, profile(2, 10), profile(3, 20), guard()]
        } else {
            vec![row, profile(2, 10), guard()]
        });
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        if defect == "lookahead" {
            reader.fixture_options_mut().budget.max_snapshot_rows = 4;
        }
        let result = reader.read_current_execution_profile(&native_focus().await).await;
        if matches!(defect, "width" | "duplicate") {
            assert!(result.is_err(), "{defect}");
        } else {
            let point = result.unwrap().point;
            let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
            if defect == "lookahead" {
                assert!(evidence.profiles_limited);
                assert_eq!(evidence.profile_rows, 2);
            } else {
                assert!(!evidence.nodes[0].rows_returned.uneven());
                assert_eq!(evidence.nodes[0].rows_returned.interpreted, 1);
            }
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[test]
fn selected_native_future_is_bounded_without_opening_or_polling_a_client() {
    fn bytes<Args, F, Fut>(_: F) -> usize
    where
        F: FnOnce(Args) -> Fut,
    {
        std::mem::size_of::<Fut>()
    }
    let size = bytes(
        |(reader, focus): (&'static mut ActivityReader<crate::read::ReadSession>, &'static NativeExecutionFocus)| {
            reader.read_current_execution_profile(focus)
        },
    );
    assert!(size <= 4096, "selected held native future: {size}");
    assert!(std::mem::size_of::<Result<ExecutionProfileRead>>() <= 4096);
}

mod relational_inputs;

#[tokio::test]
async fn unknown_or_internal_selected_origin_keeps_native_profiles_but_never_spends_module_verification_or_claims_input_context()
 {
    for flags in [
        [("engine_internal", Val::Int(0)), ("cloud_internal", Val::Null)],
        [("engine_internal", Val::Null), ("cloud_internal", Val::Int(0))],
        [("engine_internal", Val::Int(1)), ("cloud_internal", Val::Int(0))],
    ] {
        let mut native = replies();
        native[6] = Ok(vec![text_only(&replace(&cache("2020-01-01T06:00:00.2Z", 4), &flags))]);
        native[9] = Ok(vec![text_only(&replace(&cache("2020-01-01T06:00:00.7Z", 4), &flags))]);
        native.remove(12).unwrap(); // The genuine source predicate refuses provenance before requesting its independent verifier.
        let mut reader =
            reader(culprit_mssql_knowledge::activity::reads::held::current_request_work_fixture::io(native));
        let point = reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
        assert!(point.is_valid());
        assert!(matches!(point.profiles, MssqlExecutionProfiles::Observed { .. }));
        assert!(point.relational_inputs.is_none());
        assert!(!CurrentExecutionProfileEvidence::from_point(&point).unwrap().has_relational_input_context());
        assert_eq!(reader.query_count(), 15);
        assert!(
            reader.session().inner.calls.iter().all(|call| call.sql != crate::relational_inputs::binding_check_sql())
        );
        assert_eq!(reader.session().trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

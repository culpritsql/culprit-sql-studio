use super::super::current_request_work_fixture::{
    Io, MAX_REQUEST_CAPTURE_FUTURE_BYTES, SQL, authority, finished_runs, io, native_origin, origin_on, point, replies,
    text_of,
};
use super::super::*;
use crate::activity::reads::held::database_context::fixture::epoch_fields;
use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::{IdentityDetail, ReadOptions, telemetry::statements::request_budget};
use crate::instance::fixture::{azure_metadata, epoch, metadata};
use crate::local_source::Context;
use crate::plan_cache::runtime::CachedStatementIdentity;
use crate::request_work::MssqlCurrentPlanUnavailable;
use crate::request_work::original::{
    MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlCurrentRequestWorkObservation, MssqlRunsMissing,
    NativeCurrentWorkRead,
};
use crate::rights;
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::scripted::{FakeRead, Pinned, refusal};
use crate::session::{ReadError, ReadResult};
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{Counter, SourceState, error::SourceRefusal, workload::StatementOrigin};
use culprit_protocol::SourceShutdown;
use culprit_protocol::request_work::NativeRequestOrigin;
use std::sync::atomic::Ordering;

async fn read_native(
    replies: Vec<ReadResult<Vec<NativeRow>>>,
    origin: &NativeRequestOrigin,
) -> (Result<NativeCurrentWorkRead>, ActivityReader<Io>) {
    let mut reader = ActivityReader::new(
        io(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let result = reader.read_current_request_work(origin.as_origin()).await;
    (result, reader)
}
fn work_point(read: &NativeCurrentWorkRead) -> &MssqlCurrentRequestWorkObservation {
    &read.observations[0]
}
fn work(read: &NativeCurrentWorkRead) -> &MssqlCurrentRequestWork {
    &work_point(read).work
}

#[tokio::test]
async fn held_current_request_counts_and_cache_generation_keep_exact_native_owners_and_independent_clocks() {
    let origin = native_origin().await;
    let (result, mut reader) = read_native(replies(), &origin).await;
    let read = result.unwrap();
    assert_eq!(read.observations.len(), 1);
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.outcome.membership, FocusedRequestMembership::Observed);
    assert_eq!(read.coverage.state, SourceState::Collected);
    assert_eq!(reader.query_count(), 11);
    let native = work(&read);
    assert_eq!(native.reads, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(native.logical_reads, None);
    let MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, plan } = &native.current_plan
    else {
        panic!()
    };
    assert_eq!(context.identity.plan_generation, "4");
    assert_ne!(observed_from, observed_until);
    assert!(plan.is_available());
    assert!(
        !serde_json::to_string(&(&read.context, &read.coverage, &read.observations))
            .unwrap()
            .contains("private-current-request-secret")
    );
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.session().trace.closes.load(Ordering::SeqCst), 1);
    let sql = reader.session().trace.calls.lock().unwrap();
    let asks_for_runs: Vec<_> = (0..sql.len()).filter(|at| sql[*at].contains("sys.dm_exec_query_stats")).collect();
    assert_eq!(asks_for_runs, [7], "after the request was seen for the second time");
    assert!(sql.iter().all(|sql| !sql.contains("total_worker_time")
        && !sql.contains("execution_count")
        && !sql.contains("sys.dm_exec_query_profiles")));
}
#[tokio::test]
async fn missing_or_reused_current_actor_never_proves_outcome_or_attributes_work_to_its_predecessor() {
    let origin = native_origin().await;
    for defect in ["missing", "login", "request", "statement"] {
        let mut rows = replies();
        let changes = match defect {
            "missing" => vec![
                ("checked_session_id", Val::Null),
                ("checked_request_id", Val::Null),
                ("work_database_id", Val::Null),
            ],
            "login" => vec![("checked_session_generation", Val::Text("2020-01-01T04:00:01.0030000".into()))],
            "request" => vec![("checked_request_generation", Val::Text("2020-01-01T05:59:01.0030000".into()))],
            _ => vec![("checked_sql_handle", Val::Text("EEFF".into()))],
        };
        rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &changes)]);
        rows.drain(4..8);
        let (result, mut reader) = read_native(rows, &origin).await;
        let result = result.unwrap();
        assert!(result.observations.is_empty());
        assert_eq!(result.outcome.membership, FocusedRequestMembership::NotObserved);
        assert_eq!(result.coverage.state, SourceState::Partial);
        if defect == "missing" {
            assert_eq!(result.outcome.binding, FocusedRequestBinding::ParticipantMissing);
        } else {
            assert_eq!(result.outcome.binding, FocusedRequestBinding::ParticipantChanged);
        }
        assert_eq!(reader.query_count(), 7);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies();
    rows[6] = Ok(vec![replace(
        &point("2020-01-01T06:00:00.4Z"),
        &[("checked_request_id", Val::Null), ("work_database_id", Val::Null)],
    )]);
    assert!(rows.remove(7).is_ok(), "nobody asks for the finished runs of a request that is gone");
    let (result, mut reader) = read_native(rows, &origin).await;
    let read = result.unwrap();
    assert!(read.observations.is_empty());
    assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantMissing, "it ended during the read");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn independent_cache_change_or_successful_unavailability_preserves_request_counters() {
    let origin = native_origin().await;
    for defect in [
        "compiled-later",
        "plan",
        "missing",
        "foreign-compilation-db",
        "no-plan-token",
        "ambiguous",
        "two-runs",
        "payload-unavailable",
    ] {
        let mut rows = replies();
        let both_texts = |rows: &mut Vec<ReadResult<Vec<NativeRow>>>, changes: &[(&str, Val)]| {
            for index in [4, 5] {
                let Ok(native) = &mut rows[index] else { panic!() };
                native[0] = replace(&native[0], changes);
            }
        };
        let asks_for_runs = matches!(defect, "compiled-later" | "two-runs" | "payload-unavailable");
        match defect {
            "compiled-later" => rows[7] = Ok(vec![replace(&finished_runs(1), &[("compiled_later", Val::Bool(true))])]),
            "two-runs" => rows[7] = Ok(vec![finished_runs(4), finished_runs(5)]),
            "plan" => {
                rows[6] = Ok(vec![replace(
                    &point("2020-01-01T06:00:00.4Z"),
                    &[("checked_plan_handle", Val::Text("EEEE".into()))],
                )])
            }
            "missing" => both_texts(&mut rows, &[("database_id", Val::Null)]),
            "no-plan-token" => {
                rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &[("checked_plan_handle", Val::Null)])]);
                rows[6] = Ok(vec![replace(&point("2020-01-01T06:00:00.4Z"), &[("checked_plan_handle", Val::Null)])]);
            }
            "foreign-compilation-db" => both_texts(&mut rows, &[("database_id", Val::Int(8))]),
            "ambiguous" => rows[4] = Ok(vec![text_of("2020-01-01T06:00:00.2Z"), text_of("2020-01-01T06:00:00.2Z")]),
            _ => both_texts(
                &mut rows,
                &["statement_bytes", "statement", "plan_bytes", "plan"].map(|column| (column, Val::Null)),
            ),
        }
        if !asks_for_runs {
            assert!(rows.remove(7).is_ok());
        }
        match defect {
            "no-plan-token" => drop(rows.drain(4..6)),
            "ambiguous" => assert!(rows.remove(5).is_ok()),
            _ => (),
        }
        let asked = rows.len() as u32;
        let (result, mut reader) = read_native(rows, &origin).await;
        let read = result.unwrap();
        assert_eq!(work(&read).reads, Some(Counter::new(9_007_199_254_740_993)));
        if defect == "payload-unavailable" {
            assert!(!work_point(&read).statement.is_available());
            assert!(matches!(
                &work(&read).current_plan,
                MssqlCurrentRequestPlan::Observed { plan, .. } if !plan.is_available()
            ));
        } else {
            assert!(matches!(work(&read).current_plan, MssqlCurrentRequestPlan::Unavailable { .. }), "{defect}");
        }
        assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.query_count(), asked, "{defect}");
    }
}
/// An ALTER TABLE holds back the plans that use the table, also while it still waits. An ALTER PROCEDURE holds back the
/// text as well.
#[tokio::test]
async fn an_open_change_costs_only_the_text_or_the_plan_that_it_holds_back() {
    let origin = native_origin().await;
    for (flag, text_stays) in [("plan_changing", true), ("statement_changing", false)] {
        let mut native = replies();
        for index in [4, 5] {
            let Ok(rows) = &mut native[index] else { panic!() };
            rows[0] = replace(&rows[0], &[(flag, Val::Bool(true)), ("plan_bytes", Val::Null), ("plan", Val::Null)]);
            if !text_stays {
                let gone = ["statement_bytes", "statement", "encrypted"].map(|column| (column, Val::Null));
                rows[0] = replace(&rows[0], &gone);
            }
        }
        let (result, _) = read_native(native, &origin).await;
        let read = result.unwrap();
        let held_back = DefinitionPayload::Unavailable { reason: PayloadUnavailable::BeingChanged };
        assert_eq!(work(&read).reads, Some(Counter::new(9_007_199_254_740_993)), "{flag}");
        assert_eq!(work_point(&read).statement.is_available(), text_stays, "{flag}");
        assert!(text_stays || work_point(&read).statement == held_back, "{flag}");
        assert!(
            matches!(&work(&read).current_plan, MssqlCurrentRequestPlan::Observed { plan, .. } if *plan == held_back),
            "{flag}"
        );
    }
}

/// The plan cache can be hidden from a login that sees the request itself.
#[tokio::test]
async fn a_refused_plan_cache_keeps_the_counters_of_the_request() {
    let origin = native_origin().await;
    let mut native = replies();
    native[4] = Err(refusal(ErrorCode::PermissionDenied, 300));
    native.remove(5).unwrap();
    native.remove(6).unwrap();
    let (result, reader) = read_native(native, &origin).await;
    let read = result.unwrap();
    assert_eq!(reader.query_count(), 9, "neither the cache nor the finished runs are asked after its refusal");
    assert_eq!(work(&read).reads, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(
        work(&read).current_plan,
        MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::PermissionDenied }
    );
}

/// The text and the plan are kept in a table on the way, and tempdb can have no page for it. The text has another way.
#[tokio::test]
async fn a_full_tempdb_costs_the_plan_but_not_the_text() {
    let origin = native_origin().await;
    let full = || Err(refusal(ErrorCode::QueryFailed, 1105));
    let texts = || Ok(vec![details(0, SQL)]);
    for (looks, most) in
        [(vec![full(), texts()], 10), (vec![Ok(vec![text_of("2020-01-01T06:00:00.2Z")]), full(), texts()], 11)]
    {
        let mut native = replies();
        let runs = native.remove(7);
        assert!(runs.is_ok(), "nobody asks for the runs of a plan that isn't known");
        native.splice(4..6, looks);
        let (result, reader) = read_native(native, &origin).await;
        let read = result.unwrap();
        assert_eq!(reader.query_count(), most);
        assert!(work_point(&read).is_valid() && work_point(&read).statement.is_available());
        assert_eq!(work(&read).reads, Some(Counter::new(9_007_199_254_740_993)));
        let reason = MssqlCurrentPlanUnavailable::TempdbFull;
        assert_eq!(work(&read).current_plan, MssqlCurrentRequestPlan::Unavailable { reason });
        assert!(!serde_json::to_string(work_point(&read)).unwrap().contains("private-current-request-secret"));
    }

    let mut native = replies();
    native.splice(4..6, [full(), full()]);
    assert!(native.remove(7).is_ok());
    let read = read_native(native, &origin).await.0.unwrap();
    assert!(!work_point(&read).statement.is_available() && work(&read).reads.is_some(), "the counters stay");
}

/// What each way to lose the finished runs says about them.
async fn without_the_runs(error: ReadError) -> (MssqlCurrentRequestWork, u32) {
    let mut rows = replies();
    rows[7] = Err(error);
    let mut session = io(vec![]);
    session.inner = FakeRead::new(rows).with_binding(Pinned).with_query_limit(most_queries());
    let options = ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
    let mut reader = ActivityReader::new(session, options, "fixture.invalid".into(), 1433);
    let read = reader.read_current_request_work(native_origin().await.as_origin()).await.unwrap();
    assert_eq!((read.outcome.binding, read.coverage.state), (FocusedRequestBinding::Matched, SourceState::Collected));
    assert!(work_point(&read).statement.is_available() && work_point(&read).is_valid());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    (work(&read).clone(), reader.query_count())
}

fn most_queries() -> u32 {
    request_budget(&CollectionBudget::upper_limits()).max_queries
}

/// The view with the finished runs can take longer than all the rest, and a pool shows it only to a role on the server.
/// After a statement that took too long, the driver asks for the state of its session. That's the longest way through this
/// read.
#[tokio::test]
async fn finished_runs_that_nobody_gets_cost_neither_the_request_nor_its_plan() {
    let limit = CollectionBudget::default().statement_timeout_ms;
    let role = SourceRefusal::missing_right(rights::FINISHED_RUNS.named);
    let words = |missing: &MssqlRunsMissing| missing.words().iter().map(|word| word.render()).collect::<String>();
    for (error, reason, says, asks) in [
        (
            refusal(ErrorCode::PermissionDenied, 300),
            MssqlRunsMissing::Refused { refusal: role },
            "##MS_ServerStateReader##",
            11,
        ),
        (
            ReadError::Stopped(CollectionStop::TimedOut),
            MssqlRunsMissing::NotInTime { limit_ms: limit },
            "within",
            most_queries(),
        ),
    ] {
        let (work, asked) = without_the_runs(error).await;
        assert_eq!((work.reads, asked), (Some(Counter::new(9_007_199_254_740_993)), asks));
        let MssqlCurrentRequestPlan::RunsUnknown { plan, origin, missing, .. } = &work.current_plan else {
            panic!("{:?}", work.current_plan)
        };
        assert!(plan.is_available() && *origin == StatementOrigin::Application && work.request_plan.is_some());
        assert_eq!(*missing, reason);
        assert!(words(missing).contains(says), "{}", words(missing));
        assert!(!serde_json::to_string(&work).unwrap().contains("private-current-request-secret"));
    }
}

/// Neither a refusal nor a time limit: nobody knows then whether the server still works on it.
#[tokio::test]
async fn finished_runs_that_fail_in_another_way_cost_the_read() {
    let origin = native_origin().await;
    for error in [
        ReadError::Stopped(CollectionStop::Cancelled),
        ReadError::Stopped(CollectionStop::CancellationUnconfirmed),
        refusal(ErrorCode::QueryFailed, 208),
    ] {
        let mut rows = replies();
        rows[7] = Err(error);
        let (read, mut reader) = read_native(rows, &origin).await;
        assert!(read.is_err());
        assert_eq!(reader.query_count(), 8);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn role_member_process_database_or_clock_conflicts_never_publish_borrowed_context() {
    let origin = native_origin().await;
    for defect in ["frame-role", "payload-role", "final-role", "member", "process", "database", "frame-db", "clock"] {
        let mut rows = replies();
        match defect {
            "frame-role" => {
                rows[3] = Ok(vec![replace(
                    &point("2020-01-01T06:00:00.1Z"),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "payload-role" => {
                rows[4] = Ok(vec![replace(
                    &text_of("2020-01-01T06:00:00.2Z"),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "final-role" => rows[10] = Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_ONLY"))]),
            "member" => {
                rows[8] = Ok(vec![replace(
                    &metadata(),
                    &[
                        ("machine_name", Val::Text("other-machine".into())),
                        ("server_name", Val::Text("other-machine\\NATIVE".into())),
                    ],
                )])
            }
            "process" => rows[9] = Ok(vec![epoch(101)]),
            "frame-db" => {
                rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &[("work_database_id", Val::Int(8))])])
            }
            "database" => {
                rows[10] = Ok(vec![replace(
                    &authority("2020-01-01T06:00:01Z", Some("READ_WRITE")),
                    &[("database_guid", Val::Text("foreign".into()))],
                )])
            }
            _ => rows[5] = Ok(vec![text_of("2020-01-01T05:59:59Z")]),
        }
        let (result, mut reader) = read_native(rows, &origin).await;
        assert!(result.is_err(), "{defect}");
        let count = reader.query_count();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.query_count(), count);
    }
    let mut reader = ActivityReader::new(
        io(replies()),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    reader.fixture_session_mut().change_at = Some(7);
    let result = reader.read_current_request_work(origin.as_origin()).await;
    let Err(error) = result else {
        panic!("expected SourceChanged error");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let count = reader.query_count();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.query_count(), count);
}

#[tokio::test]
async fn current_request_capture_future_retains_large_native_contexts_on_their_heap_owner() {
    let origin = native_origin().await;
    let mut reader = ActivityReader::new(
        io(replies()),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let future = reader.read_current_request_work(origin.as_origin());
    assert!(std::mem::size_of_val(&future) <= MAX_REQUEST_CAPTURE_FUTURE_BYTES);
    drop(future);
    assert_eq!(reader.query_count(), 0);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// A pool doesn't show when its server was started. The request is the one that the poll saw all the same.
#[tokio::test]
async fn a_server_that_hides_its_start_answers_as_any_other_and_names_the_right_that_shows_it() {
    let context = |at: &str, shows_its_start: bool| {
        let mut says = epoch_fields(shows_its_start);
        says.extend([("observed_at", Val::Text(at.into())), ("updateability", Val::Text("READ_WRITE".into()))]);
        Ok(vec![replace(&crate::activity::reads::held::database_context::fixture::row(5), &says)])
    };
    let asked_by_a_poll = async |shows_its_start| {
        let mut poll = io(vec![Ok(vec![azure_metadata()]), context("2020-01-01T06:00:00Z", shows_its_start)]);
        origin_on(&Context::read(&mut poll, "fixture.invalid", 1433).await.unwrap(), None)
    };
    let read = async |origin: &NativeRequestOrigin, shows_its_start| {
        let mut rows = vec![Ok(vec![azure_metadata()]), context("2020-01-01T06:00:00Z", shows_its_start)];
        rows.extend(replies().drain(3..8));
        rows.push(context("2020-01-01T06:00:01Z", shows_its_start));
        let (read, mut reader) = read_native(rows, origin).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        read
    };
    let (shown, hidden) = (asked_by_a_poll(true).await, asked_by_a_poll(false).await);
    let whole = read(&shown, true).await.unwrap();
    let without = read(&hidden, false).await.unwrap();
    assert_eq!(whole.coverage.hidden_from(), None);
    assert_eq!(without.coverage.hidden_from().unwrap().right.as_deref(), Some("##MS_ServerStateReader##"));
    assert!(without.coverage.complete_scope && without.coverage.is_valid());
    assert_eq!((without.observations, without.outcome.binding), (whole.observations, FocusedRequestBinding::Matched));

    // Asked about a known run of the server, it needs to see that run again.
    let refused = read(&shown, false).await.err().unwrap();
    let says = refused.diagnostic().unwrap().refusal.as_ref().unwrap().message().render();
    assert!(says.contains("##MS_ServerStateReader##"), "{says}");
    assert!(read(&hidden, true).await.is_err(), "nobody knows whether it's the run that the poll saw");
}

/// The text is read twice. An entry can lose its plan, or belong to another database, before either look.
#[tokio::test]
async fn a_missing_plan_is_explained_by_the_first_look_that_missed_it() {
    use crate::request_work::MssqlCurrentPlanUnavailable::{NotObserved, Unsupported};
    let origin = native_origin().await;
    let (kept, gone, foreign) = (("ordinal", Val::Int(0)), ("database_id", Val::Null), ("database_id", Val::Int(8)));
    for (first, second, reason) in [
        (&gone, &gone, NotObserved),
        (&gone, &foreign, NotObserved),
        (&kept, &foreign, Unsupported),
        (&foreign, &gone, Unsupported),
    ] {
        let mut rows = replies();
        rows[4] = Ok(vec![replace(&text_of("2020-01-01T06:00:00.2Z"), std::slice::from_ref(first))]);
        rows[5] = Ok(vec![replace(&text_of("2020-01-01T06:00:00.3Z"), std::slice::from_ref(second))]);
        rows.remove(7).unwrap();
        let (read, mut reader) = read_native(rows, &origin).await;
        assert_eq!(work(&read.unwrap()).current_plan, MssqlCurrentRequestPlan::Unavailable { reason });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// A new query that hasn't finished once is the usual incident. The request names its plan all the same.
#[tokio::test]
async fn a_plan_without_a_finished_run_is_kept_while_both_looks_show_the_same_one() {
    use crate::request_work::MssqlCurrentPlanUnavailable::ChangedDuringRead;
    let origin = native_origin().await;
    let (first, last) = (text_of("2020-01-01T06:00:00.2Z"), text_of("2020-01-01T06:00:00.3Z"));
    let read = async |looks: [&NativeRow; 2], request_plan: &str, asks_for_runs: bool| {
        let mut rows = replies();
        rows[4] = Ok(vec![looks[0].clone()]);
        rows[5] = Ok(vec![looks[1].clone()]);
        rows[6] = Ok(vec![replace(
            &point("2020-01-01T06:00:00.4Z"),
            &[("checked_plan_handle", Val::Text(request_plan.into()))],
        )]);
        if asks_for_runs {
            rows[7] = Ok(vec![])
        } else {
            drop(rows.remove(7))
        }
        let (read, mut reader) = read_native(rows, &origin).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        work(&read.unwrap()).clone()
    };
    let found = read([&first, &last], "CCDD", true).await;
    let MssqlCurrentRequestPlan::NoFinishedRun { observed_from, observed_until, origin, plan } = &found.current_plan
    else {
        panic!("{:?}", found.current_plan)
    };
    assert_eq!(
        (observed_from.as_str(), observed_until.as_str()),
        ("2020-01-01T06:00:00.200000000Z", "2020-01-01T06:00:00.300000000Z")
    );
    assert_eq!(*origin, StatementOrigin::Application);
    assert!(plan.is_available() && found.request_plan.is_some());
    assert!(!serde_json::to_string(&found).unwrap().contains("private-current-request-secret"));

    let another_plan = replace(&last, &[("plan", Val::Text("<ShowPlanXML />".into())), ("plan_bytes", Val::Int(30))]);
    let another_origin = replace(&last, &[("cloud_internal", Val::Null)]);
    for (looks, request_plan) in
        [([&first, &another_plan], "CCDD"), ([&first, &another_origin], "CCDD"), ([&first, &last], "EEEE")]
    {
        let changed = MssqlCurrentRequestPlan::Unavailable { reason: ChangedDuringRead };
        assert_eq!(read(looks, request_plan, false).await.current_plan, changed);
    }
}

#[tokio::test]
async fn a_plan_without_a_finished_run_belongs_to_a_request_that_names_it() {
    let origin = native_origin().await;
    let mut rows = replies();
    rows[7] = Ok(vec![]);
    let (read, _) = read_native(rows, &origin).await;
    let valid = work_point(&read.unwrap()).clone();
    assert!(valid.is_valid());
    let with = |change: fn(&mut MssqlCurrentRequestWork)| {
        let mut point = valid.clone();
        change(&mut point.work);
        point.is_valid()
    };
    assert!(!with(|work| work.request_plan = None));
    let at = |work: &mut MssqlCurrentRequestWork, from: &str, until: &str| {
        let MssqlCurrentRequestPlan::NoFinishedRun { observed_from, observed_until, .. } = &mut work.current_plan
        else {
            panic!()
        };
        (*observed_from, *observed_until) = (from.into(), until.into());
    };
    let mut point = valid.clone();
    at(&mut point.work, "2020-01-01T06:00:00.300Z", "2020-01-01T06:00:00.200Z");
    assert!(!point.is_valid(), "the second look came after the first");
    at(&mut point.work, "2020-01-01T06:00:00Z", "2020-01-01T06:00:00.300Z");
    assert!(!point.is_valid(), "the cache was asked after the request");
}

#[tokio::test]
async fn a_count_that_can_not_be_right_costs_only_itself_and_only_in_an_answer_that_shows_the_work() {
    let origin = native_origin().await;
    let bad = replace(&point("2020-01-01T06:00:00.1Z"), &[("work_reads", Val::Int(-1))]);
    let mut rows = replies();
    rows[3] = Ok(vec![bad.clone()]);
    let read = read_native(rows, &origin).await.0.unwrap();
    assert_eq!(work(&read).reads, None);
    assert!(matches!(work(&read).current_plan, MssqlCurrentRequestPlan::Observed { .. }));
    assert_eq!(read.coverage.unread_counts, [lacks("work_reads", 1)]);
    assert!(read.coverage.is_valid());

    let mut rows = replies();
    rows[3] = Ok(vec![replace(&bad, &[("checked_sql_handle", Val::Text("EEFF".into()))])]);
    rows.drain(4..8);
    let read = read_native(rows, &origin).await.0.unwrap();
    assert!(read.observations.is_empty() && read.coverage.unread_counts.is_empty());
}

/// The plan cache keeps the runs of other plans and other statements too.
#[tokio::test]
async fn the_finished_runs_of_another_plan_or_statement_are_never_taken_for_those_of_the_request() {
    let origin = native_origin().await;
    for column in ["plan_handle", "sql_handle"] {
        let mut rows = replies();
        rows[7] = Ok(vec![replace(&finished_runs(4), &[(column, Val::Text("0xEEFF".into()))])]);
        let (read, mut reader) = read_native(rows, &origin).await;
        assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged, "{column}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// The counters of the cache belong to a statement only through both of its handles.
#[tokio::test]
async fn finished_runs_without_the_names_of_the_statement_are_refused() {
    let read = read_native(replies(), &native_origin().await).await.0.unwrap();
    let MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, plan } = &work(&read).current_plan
    else {
        panic!("a statement with a finished run")
    };
    let valid = |change: fn(&mut CachedStatementIdentity)| {
        let mut context = context.clone();
        change(&mut context.identity);
        assert!(context.is_valid(), "zeros are a handle, and they name nothing");
        let (observed_from, observed_until, plan) = (observed_from.clone(), observed_until.clone(), plan.clone());
        MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan }.is_valid()
    };
    assert!(valid(|_| ()));
    assert!(!valid(|statement| statement.plan_handle = "0x00".into()));
    assert!(!valid(|statement| statement.sql_handle = "0x00".into()));
}

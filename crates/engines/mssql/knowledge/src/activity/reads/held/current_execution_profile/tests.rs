//! What SQL Server refuses to show costs only that part of the answer about a running plan.
use super::super::current_execution_profile_fixture::{focus_on, native_focus, replies};
use super::super::current_request_work_fixture::{Io, io, origin_on};
use super::super::database_context::fixture::{epoch_fields, row};
use super::super::{ActivityReader, IdentityDetail, ReadOptions};
use crate::activity::reads::held::telemetry::{HeldRequest, statements::execution_budget};
use crate::instance::fixture::azure_metadata;
use crate::local_source::{Context, HiddenServer};
use crate::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionProfileRead, ExecutionTaskContext, MssqlExecutionOperators,
    MssqlExecutionProfiles, MssqlExecutionProfilesUnavailable, MssqlSelectedWorkers, NativeExecutionPoint,
    ParallelOperatorContext, ParallelOperatorContextGap,
};
use crate::request_work::{
    MssqlCurrentPlanUnavailable,
    original::{MssqlCurrentRequestPlan, MssqlRunsMissing},
};
use crate::rights;
use crate::row::{NativeRow, Val, lacks, replace};
use crate::session::scripted::{FakeRead, Pinned, refusal};
use crate::session::{ReadError, ReadResult};
use culprit_model::{Counter, Error, ErrorCode, Result, UnplacedAnswer, error::SourceRefusal, t};
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::sync::atomic::Ordering;

const REQUEST: usize = 3;
const WORKERS_BEFORE: usize = 4;
const CACHE_BEFORE: usize = 6;
const PROFILE: usize = 7;
const WORKERS_AFTER: usize = 8;
const CACHE_AFTER: usize = 9;
const RUNS: usize = 11;
const MODULE: usize = 12;

/// SQL Server's answer to a login without the right on the server.
fn denied() -> ReadResult<Vec<NativeRow>> {
    Err(refusal(ErrorCode::PermissionDenied, 300))
}

fn reader(io: Io) -> ActivityReader<Io> {
    let options = ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
    ActivityReader::new(io, options, "fixture.invalid".into(), 1433)
}

/// The refused statements, and those that the read then has no reason to send.
async fn read(refused: &[usize], unasked: &[usize]) -> (NativeExecutionPoint, u32) {
    let mut native = replies();
    for index in refused {
        native[*index] = denied();
    }
    for index in unasked.iter().rev() {
        assert!(native.remove(*index).is_ok());
    }
    let mut reader = reader(io(native));
    let point = reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
    assert_eq!(reader.session().trace.reads_requiring_replacement.load(Ordering::SeqCst), 0);
    (*point, reader.query_count())
}

fn profiled_rows(point: &NativeExecutionPoint) -> usize {
    let MssqlExecutionProfiles::Observed { rows, operators, .. } = &point.profiles else { panic!() };
    assert!(matches!(operators, MssqlExecutionOperators::Observed { .. }));
    rows.len()
}

fn requests_own_reads(point: &NativeExecutionPoint) -> Option<Counter> {
    point.work.as_ref().unwrap().reads
}

#[tokio::test]
async fn a_login_that_cannot_see_workers_still_gets_the_running_plan() {
    for (refused, unasked, queries) in [(WORKERS_BEFORE, &[WORKERS_AFTER][..], 15), (WORKERS_AFTER, &[], 16)] {
        let (point, asked) = read(&[refused], unasked).await;
        assert_eq!(asked, queries, "workers that are hidden once aren't asked for again");
        assert_eq!(point.workers, MssqlSelectedWorkers::PermissionDenied);
        assert_eq!(profiled_rows(&point), 2);
        assert_eq!(requests_own_reads(&point), Some(Counter::new(9_007_199_254_740_993)));

        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.is_valid() && evidence.workers_hidden && !evidence.tasks_limited);
        for thread in &evidence.nodes[0].threads {
            assert_eq!(thread.task_context, ExecutionTaskContext::Unavailable);
            assert!(thread.endpoint_wait.is_none() && thread.preemptive.is_none());
        }
        let operators = ParallelOperatorContext::from_point(&point).unwrap();
        assert!(operators.observations.is_empty());
        assert_eq!(operators.gaps, [ParallelOperatorContextGap::UnverifiedTask]);
    }
}

#[tokio::test]
async fn a_login_that_cannot_see_the_profile_keeps_the_request_its_plan_and_its_workers() {
    let (point, asked) = read(&[PROFILE], &[]).await;
    assert_eq!(asked, 16);
    assert_eq!(
        point.profiles,
        MssqlExecutionProfiles::Unavailable { reason: MssqlExecutionProfilesUnavailable::PermissionDenied }
    );
    assert!(point.statement.is_available());
    assert!(matches!(point.work.as_ref().unwrap().current_plan, MssqlCurrentRequestPlan::Observed { .. }));
    let (before, after) = point.workers.points().unwrap();
    assert_eq!((before.tasks.len(), after.tasks.len()), (2, 2));
    assert!(!CurrentExecutionProfileEvidence::from_point(&point).unwrap().workers_hidden);
}

#[tokio::test]
async fn a_login_that_sees_only_the_request_keeps_its_counters() {
    let unasked = [WORKERS_AFTER, CACHE_AFTER, RUNS, MODULE];
    let (point, asked) = read(&[WORKERS_BEFORE, CACHE_BEFORE, PROFILE], &unasked).await;
    assert_eq!(asked, 12, "nothing that was refused is asked twice");
    assert_eq!(requests_own_reads(&point), Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(
        point.work.as_ref().unwrap().current_plan,
        MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::PermissionDenied }
    );
    assert!(CurrentExecutionProfileEvidence::from_point(&point).unwrap().workers_hidden);
}

/// The answer is about one statement. The checks around it can't tell if another one ran in between.
#[tokio::test]
async fn workers_of_two_statements_are_no_answer_about_one_of_them() {
    for list in [WORKERS_BEFORE, WORKERS_AFTER] {
        let mut native = replies();
        let tasks = native[list].as_mut().unwrap();
        tasks[1] = replace(&tasks[1], &[("statement_start", Val::Int(8))]);
        let refused = reader(io(native)).read_current_execution_profile(&native_focus().await).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    }
}

#[tokio::test]
async fn a_refusal_that_cost_the_connection_ends_the_read() {
    let mut native = replies();
    native[WORKERS_BEFORE] = denied();
    let mut lost = io(native);
    lost.change_at = Some(WORKERS_BEFORE as u32 + 1);
    let mut reader = reader(lost);
    let error = reader.read_current_execution_profile(&native_focus().await).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(reader.query_count(), WORKERS_BEFORE as u32 + 1);
}

#[test]
fn only_a_refusal_on_the_same_known_connection_is_part_of_an_answer() {
    let refused = |code| -> Result<u8> { Err(Error::new(code, t!("provider.mssql.workers.visibility"))) };
    let on = |generation| {
        let mut io = io(vec![]);
        io.generation = generation;
        reader(io)
    };
    let held = on(Some(1));
    assert_eq!(held.unless_refused(Some(1), Ok(7)).unwrap(), Some(7));
    assert_eq!(held.unless_refused(Some(1), refused(ErrorCode::PermissionDenied)).unwrap(), None);
    assert!(held.unless_refused(Some(2), refused(ErrorCode::PermissionDenied)).is_err());
    assert!(held.unless_refused(Some(1), refused(ErrorCode::QueryFailed)).is_err());
    assert!(on(None).unless_refused(None, refused(ErrorCode::PermissionDenied)).is_err());
}

/// The question is about a request. Its answer counts only if the server is known, and nothing else in it says that.
#[tokio::test]
async fn an_answer_says_that_its_server_hides_the_start() {
    let read = reader(io(replies())).read_current_execution_profile(&native_focus().await).await.unwrap();
    assert_eq!(read.coverage().hidden_start, None);
    let answer = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let hidden = HiddenServer::without_its_start(answer.clone());
    let coverage = ExecutionProfileRead { hidden, ..read }.coverage();
    assert_eq!(coverage.hidden_start.unwrap().answer, answer);
}

/// Such a server's sessions can only be followed by a login that sees all of them, from the start to the end. The role that
/// shows the start shows the workers too.
#[tokio::test]
async fn a_login_that_loses_its_right_during_the_read_gets_no_profile_of_a_server_that_hides_its_start() {
    let context = |at: &str, sees_all: bool| {
        let mut says = epoch_fields(false);
        says.extend([
            ("observed_at", Val::Text(at.into())),
            ("updateability", Val::Text("READ_WRITE".into())),
            ("database_wide", Val::Int(sees_all.into())),
        ]);
        Ok(vec![replace(&row(5), &says)])
    };
    let starts = || vec![Ok(vec![azure_metadata()]), context("2020-01-01T06:00:00Z", true)];
    let owner = Context::read(&mut io(starts()), "fixture.invalid", 1433).await.unwrap();
    let focus = focus_on(origin_on(&owner, None));
    for sees_all in [true, false] {
        let mut between = replies();
        between[WORKERS_BEFORE] = denied();
        assert!(between.remove(WORKERS_AFTER).is_ok());
        let between = between.into_iter().skip(REQUEST).take(MODULE - REQUEST);
        let rows = starts().into_iter().chain(between).chain([context("2020-01-01T06:00:01Z", sees_all)]);
        let read = reader(io(rows.collect())).read_current_execution_profile(&focus).await;
        if sees_all {
            assert!(read.unwrap().coverage().hidden_start.is_some());
        } else {
            assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged);
        }
    }
}

#[tokio::test]
async fn a_profile_needs_workers_around_it_or_the_reason_why_there_are_none() {
    let (point, _) = read(&[], &[]).await;
    assert!(point.is_valid());
    let with = |workers| NativeExecutionPoint { workers, ..point.clone() }.is_valid();
    assert!(with(MssqlSelectedWorkers::PermissionDenied));
    assert!(!with(MssqlSelectedWorkers::NotCollected), "a profile without workers has to say why");

    let (before, after) = point.workers.points().unwrap();
    let MssqlExecutionProfiles::Observed { observed_from, observed_until, .. } = &point.profiles else { panic!() };
    let read_at = |first: &str, last: &str| {
        let (mut before, mut after) = (before.clone(), after.clone());
        before.observed_at = first.into();
        after.observed_at = last.into();
        with(MssqlSelectedWorkers::Observed { before, after })
    };
    assert!(read_at(observed_from, observed_until));
    assert!(!read_at(&after.observed_at, &after.observed_at));
    assert!(!read_at(&before.observed_at, &before.observed_at));
    assert!(!read_at("2020-01-01T05:59:59Z", &after.observed_at), "the workers were read before the request");
}

/// The live numbers of a first run are there before SQL Server has counted a run of this plan.
#[tokio::test]
async fn a_first_run_gets_its_operators_and_says_that_nothing_can_be_compared() {
    let mut native = replies();
    native[RUNS] = Ok(vec![]);
    // Without a finished run, nothing asks where the parameters came from.
    assert!(native.remove(MODULE).is_ok());
    let mut reader = reader(io(native));
    let point = *reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
    assert_eq!(reader.query_count(), 15);
    assert!(matches!(point.work.as_ref().unwrap().current_plan, MssqlCurrentRequestPlan::NoFinishedRun { .. }));
    assert_eq!(profiled_rows(&point), 2);
    let MssqlExecutionProfiles::Observed {
        operators: MssqlExecutionOperators::Observed { context, nodes, .. }, ..
    } = &point.profiles
    else {
        panic!()
    };
    assert!(context.is_none());
    assert_eq!(nodes[0].object.as_deref(), Some("dbo.items"));
    assert_eq!(point.relational_inputs, None);

    let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
    assert!(evidence.is_valid() && evidence.no_finished_run);
    let (counted, _) = read(&[], &[]).await;
    assert!(!CurrentExecutionProfileEvidence::from_point(&counted).unwrap().no_finished_run);

    let MssqlCurrentRequestPlan::Observed { context, .. } = counted.work.unwrap().current_plan else { panic!() };
    let mut claimed = point.clone();
    let MssqlExecutionProfiles::Observed { operators: MssqlExecutionOperators::Observed { context: said, .. }, .. } =
        &mut claimed.profiles
    else {
        panic!()
    };
    *said = Some(context);
    assert!(!claimed.is_valid(), "its operators can't name a run that the plan doesn't have");
}

/// The view with the finished runs can take longer than all the rest. After a statement that took too long, the driver asks
/// for the state of its session.
#[tokio::test]
async fn finished_runs_that_nobody_gets_leave_the_operators_and_say_why_nothing_can_be_compared() {
    let limit = CollectionBudget::default().statement_timeout_ms;
    let role = SourceRefusal::missing_right(rights::FINISHED_RUNS.named);
    let most = execution_budget(&CollectionBudget::upper_limits()).max_queries;
    for (error, reason, asks) in [
        (refusal(ErrorCode::PermissionDenied, 300), MssqlRunsMissing::Refused { refusal: role }, 15),
        (ReadError::Stopped(CollectionStop::TimedOut), MssqlRunsMissing::NotInTime { limit_ms: limit }, most),
    ] {
        let mut native = replies();
        native[RUNS] = Err(error);
        assert!(native.remove(MODULE).is_ok(), "without a finished run, nothing asks where the parameters came from");
        let mut session = io(vec![]);
        session.inner = FakeRead::new(native).with_binding(Pinned).with_query_limit(most);
        let mut reader = reader(session);
        let point = *reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
        assert_eq!(reader.query_count(), asks);
        assert!(point.is_valid() && point.statement.is_available() && point.relational_inputs.is_none());
        assert_eq!(profiled_rows(&point), 2);
        let MssqlCurrentRequestPlan::RunsUnknown { missing, .. } = &point.work.as_ref().unwrap().current_plan else {
            panic!("{:?}", point.work)
        };
        assert_eq!(*missing, reason);

        let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
        assert!(evidence.is_valid() && !evidence.no_finished_run);
        assert_eq!(evidence.runs_missing, Some(reason));
        let both = CurrentExecutionProfileEvidence { no_finished_run: true, ..evidence };
        assert!(!both.is_valid(), "none has finished, or nobody knows it");
    }
}

#[tokio::test]
async fn a_number_that_the_request_or_a_worker_lacks_does_not_end_the_question() {
    let bad = |native: &mut Vec<ReadResult<Vec<NativeRow>>>, answer: usize, column| {
        let rows = native[answer].as_ref().unwrap();
        native[answer] = Ok(rows.iter().map(|row| replace(row, &[(column, Val::Int(-1))])).collect());
    };
    let mut native = replies();
    bad(&mut native, REQUEST, "work_reads");
    bad(&mut native, WORKERS_BEFORE, "worker_scheduler_queue_count");
    bad(&mut native, WORKERS_AFTER, "worker_scheduler_queue_count");
    let (read, ()) = native_focus().await.observe(&mut reader(io(native))).await.unwrap();
    assert_eq!(requests_own_reads(&read.point), None);
    let coverage = read.coverage();
    assert_eq!(coverage.unread_counts, [lacks("work_reads", 1), lacks("worker_scheduler_queue_count", 1)]);
    assert!(coverage.is_valid());
}

/// The parameters belong to the statement in the cache. If that is another one, they say nothing about this request.
#[tokio::test]
async fn nobody_asks_for_the_parameters_of_another_statement() {
    let mut native = replies();
    let runs = native[RUNS].as_ref().unwrap();
    native[RUNS] = Ok(vec![replace(&runs[0], &[("query_hash", Val::Text("0xFEDCBA9876543210".into()))])]);
    assert!(native.remove(MODULE).is_ok());
    let mut reader = reader(io(native));
    let point = *reader.read_current_execution_profile(&native_focus().await).await.unwrap().point;
    assert_eq!(reader.query_count(), 15);
    assert_eq!(point.relational_inputs, None);
    assert_eq!(requests_own_reads(&point), Some(Counter::new(9_007_199_254_740_993)));
}

#[tokio::test]
async fn what_the_parameters_were_is_known_only_beside_a_finished_run() {
    let (point, _) = read(&[], &[]).await;
    let evidence = CurrentExecutionProfileEvidence::from_point(&point).unwrap();
    assert!(evidence.is_valid() && evidence.has_relational_input_context());
    let first_run = CurrentExecutionProfileEvidence { no_finished_run: true, ..evidence.clone() };
    let limit_ms = CollectionBudget::default().statement_timeout_ms;
    let unknown =
        CurrentExecutionProfileEvidence { runs_missing: Some(MssqlRunsMissing::NotInTime { limit_ms }), ..evidence };
    assert!(!first_run.is_valid() && !unknown.is_valid());
}

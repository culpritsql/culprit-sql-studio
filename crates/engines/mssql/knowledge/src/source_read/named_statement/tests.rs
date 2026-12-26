use super::*;
use crate::activity::MssqlActivityPoint;
use crate::request_work::task_space::TaskRequestState;
use crate::source_read::prerequisite::{MssqlPrerequisite, selection::ReadTrigger};
use crate::test_support::{long_request::session, page_waits::identified_request, statement, task_space::keeping};

type Task = TaskSpaceObservation<MssqlActivityPoint>;

fn kept(named: &NamedStatement) -> &TemporaryShare {
    let StatementShare::TemporarySpace(share) = &named.had else { panic!("{:?}", named.had) };
    share
}

#[test]
fn a_task_names_its_statement_and_what_it_kept_for_which_kind_of_object() {
    let task: Task = keeping(1, 2);
    let named = NamedStatement::of_task(&task).unwrap();
    assert_eq!(named.locator, statement::locator(0));
    let share = kept(&named);
    assert_eq!((share.user_bytes.get(), share.internal_bytes.get()), (1 << 30, 2 << 30));
    assert_eq!(Some(3 << 30), task.retained_bytes(), "the incident counts the same");
    assert_eq!(share.request.session.id, "42");
    assert!(NamedStatement::are_askable(&[named]));
}

/// Then the space can belong to anything, or nobody can find the plan.
#[test]
fn a_task_that_wasnt_checked_or_has_no_plan_names_nothing() {
    let without = |change: fn(&mut Task)| {
        let mut task: Task = keeping(0, 2);
        change(&mut task);
        NamedStatement::of_task(&task)
    };
    assert!(without(|_| ()).is_some());
    assert_eq!(without(|task| task.after_check.as_mut().unwrap().state = TaskRequestState::Changed), None);
    assert_eq!(without(|task| task.plan_identity = None), None);
    assert_eq!(without(|task| task.internal_deallocated_pages = None), None);
    let other = |task: &mut Task| task.statement_identity = Some(statement::identity(40));
    assert_eq!(without(other), None);
}

#[test]
fn only_the_request_of_the_incident_kept_its_space() {
    let task: Task = keeping(0, 2);
    let named = NamedStatement::of_task(&task).unwrap();
    let request = task.request.as_ref().unwrap();
    let own = task.statement_identity.as_ref().unwrap();
    assert!(named.is_kept_by(&request.key, own));
    let mut later = request.key.clone();
    later.request.as_mut().unwrap().generation = "request-2".into();
    assert!(!named.is_kept_by(&later, own));
    assert!(!named.is_kept_by(&request.key, &statement::identity(40)));
    let of_memory = fixture::held_by("42", statement::locator(0));
    assert!(!of_memory.is_kept_by(&request.key, own), "query memory isn't tempdb");
}

impl Lends<MssqlSessionContext> for MssqlSessionContext {
    fn lend(&self) -> Option<&MssqlSessionContext> {
        Some(self)
    }
}

/// As the poll recorded it. A request that had run for long has the handle of its plan.
fn asked(handle: Option<&str>) -> ActivityRequestFocus<MssqlActivityPoint> {
    let mut asked = identified_request();
    asked.original.elapsed_ms = Some(Counter::new(12_000));
    asked.original.session_context = Some(Box::new(session(&asked.original.key, handle, |details| details)));
    asked
}

fn asked_with_plan() -> ActivityRequestFocus<MssqlActivityPoint> {
    asked(statement::plan("01").for_the_server())
}

fn ended(named: &NamedStatement) -> &EndedRun {
    let StatementShare::Time(ended) = &named.had else { panic!("{:?}", named.had) };
    ended
}

#[test]
fn a_request_that_is_over_names_its_statement_only_with_the_handle_of_its_plan() {
    let named = NamedStatement::of_request(&asked_with_plan()).unwrap();
    assert!(named.locator.plan_handle.is_same(&statement::plan("01")));
    assert_eq!((named.locator.database_id, named.locator.statement_start_bytes), (5, 0));
    assert_eq!((ended(&named).request.session.id.as_str(), ended(&named).ran_for_ms.get()), ("42", 12_000));
    assert!(NamedStatement::are_askable(&[named]));

    assert_eq!(NamedStatement::of_request(&asked(None)), None, "it hadn't run for long when the poll saw it");
    let mut without = asked_with_plan();
    without.original.session_context = None;
    assert_eq!(NamedStatement::of_request(&without), None);
    let mut without = asked_with_plan();
    without.statement_identity = None;
    assert_eq!(NamedStatement::of_request(&without), None);
}

/// Sessions 42 and 43 ran the same statement with the same plan, so the server counts their runs together. It keeps the
/// times of the run that began last.
#[test]
fn the_numbers_of_a_run_that_belongs_to_somebody_else_are_never_taken() {
    let mut own = ended(&NamedStatement::of_request(&asked_with_plan()).unwrap()).clone();
    own.request.request.as_mut().unwrap().generation = "2020-01-01T10:00:00.0000000".into();
    let counted = |began: &str, elapsed_ms: u64| FinishedRuns {
        runs: Counter::new(1),
        most_reserved_kibibytes: None,
        most_used_kibibytes: None,
        last: Some(LastRun {
            began_without_offset: began.into(),
            elapsed_us: Counter::new(elapsed_ms * 1000),
            cpu_us: None,
            logical_reads: None,
            reads: None,
            rows_returned: None,
        }),
    };
    let own_run = counted("2020-01-01T10:00:00.0300000", 14_000);
    assert_eq!(own.run_in(Some(&own_run)), RunOfRequest::Counted(own_run.last.as_ref().unwrap()));

    let before = counted("2020-01-01T09:59:59.9970000", 3_600_000);
    assert_eq!(own.run_in(Some(&before)), RunOfRequest::NotCounted, "it began before the request");
    assert_eq!(own.run_in(None), RunOfRequest::NotCounted);

    let later = counted("2020-01-01T10:00:02.0000000", 14_000);
    assert_eq!(own.run_in(Some(&later)), RunOfRequest::Unknown, "session 43 began two seconds later");
    let shorter = counted("2020-01-01T10:00:00.0300000", 11_000);
    assert_eq!(own.run_in(Some(&shorter)), RunOfRequest::Unknown, "it had ended before the poll saw session 42");
    let without_times = FinishedRuns { last: None, ..own_run.clone() };
    assert_eq!(own.run_in(Some(&without_times)), RunOfRequest::Unknown);
}

/// A later look can find another run at work, or a later poll can have shown the request. The incident keeps the question
/// about the run that nobody found.
#[test]
fn a_question_about_a_request_that_is_over_outlives_a_later_answer() {
    let request = asked_with_plan();
    let statement = Box::new(NamedStatement::of_request(&request).unwrap());
    let (parent, target) = (request.parent.clone(), request.target.clone());
    let proof = MssqlPrerequisite::ObservedEndedRequest { request: Box::new(request), statement };
    for trigger in [ReadTrigger::UnseenWork, ReadTrigger::CurrentWork(&parent)] {
        assert!(trigger.accepts(&proof));
    }
    assert!(!ReadTrigger::WorkerQueue.accepts(&proof));

    let mut opened = parent.clone();
    opened.capture.observation_id = "an-earlier-poll".into();
    assert!(proof.matches_episode_basis(&parent, &opened) && !proof.matches_episode_basis(&opened, &opened));
    assert!(proof.accepts_basis(&parent, &target) && !proof.accepts_basis(&opened, &target));
}

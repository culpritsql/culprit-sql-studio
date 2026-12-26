use super::*;
use crate::activity::MssqlActivityPoint;
use crate::request_work::{mssql_request_statement_identity, task_space::TaskRequestState};
use crate::row::hex;
use crate::test_support::task_space::{keeping, locator};

type Task = TaskSpaceObservation<MssqlActivityPoint>;

fn kept(named: &NamedStatement) -> &TemporaryShare {
    let StatementShare::TemporarySpace(share) = &named.had else { panic!("{:?}", named.had) };
    share
}

#[test]
fn a_task_names_its_statement_and_what_it_kept_for_which_kind_of_object() {
    let task: Task = keeping(1, 2);
    let named = NamedStatement::of_task(&task).unwrap();
    assert_eq!(named.locator, locator());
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
    let other = |task: &mut Task| task.statement_identity = mssql_request_statement_identity(&hex(&[2; 32]), 40, -1, 7);
    assert_eq!(without(other), None);
}

#[test]
fn only_the_request_of_the_incident_kept_its_space() {
    let task: Task = keeping(0, 2);
    let named = NamedStatement::of_task(&task).unwrap();
    let request = task.request.as_ref().unwrap();
    let statement = task.statement_identity.as_ref().unwrap();
    assert!(named.is_kept_by(&request.key, statement));
    let mut later = request.key.clone();
    later.request.as_mut().unwrap().generation = "request-2".into();
    assert!(!named.is_kept_by(&later, statement));
    let other = mssql_request_statement_identity(&hex(&[2; 32]), 40, -1, 7).unwrap();
    assert!(!named.is_kept_by(&request.key, &other));
    assert!(!fixture::held_by("42", locator()).is_kept_by(&request.key, statement), "query memory isn't tempdb");
}

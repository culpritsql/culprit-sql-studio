use super::{
    test_support::{given_up_writes, read_between},
    *,
};
use crate::reads::session::Rec;

fn found(accounts: &[(&str, &str)]) -> ConflictLosers {
    let asked = ConflictRequest::about(&given_up_writes(Flavor::Mysql)).unwrap();
    let losers = accounts.iter().map(|&(login, host)| ConflictLoser { login: login.into(), host: host.into() });
    ConflictLosers {
        trace: asked.trace,
        from: asked.from,
        until: asked.until,
        observed_at: "2026-12-26T07:05:02Z".into(),
        started_at: "2026-12-25T07:00:00Z".into(),
        losers: losers.collect(),
    }
}

/// Each product keeps something else, and neither keeps who won.
#[test]
fn the_question_is_about_the_time_in_which_a_member_gave_up_changes() {
    for (flavor, trace) in
        [(Flavor::Mysql, ConflictTrace::RefusedByTheGroup), (Flavor::Mariadb, ConflictTrace::FailedCommits)]
    {
        let interval = given_up_writes(flavor);
        let asked = ConflictRequest::about(&interval).unwrap();
        assert_eq!((asked.trace, ConflictTrace::of(flavor)), (trace, trace));
        assert_eq!([&asked.from, &asked.until], [&interval.before.observed_from, &interval.after.observed_until]);
        let paused = ReplicationMemberInterval { condition: ReplicationMemberCondition::FlowControl, ..interval };
        assert_eq!(ConflictRequest::about(&paused), None, "nobody loses a change in a pause");
        let backwards = ReplicationMemberInterval {
            condition: ReplicationMemberCondition::WriteConflicts,
            before: paused.after,
            after: paused.before,
        };
        assert_eq!(ConflictRequest::about(&backwards), None);
    }
}

/// The server keeps whole seconds. An error in the second in which the time began can belong to it.
#[test]
fn the_time_begins_with_a_whole_second() {
    let mut asked = ConflictRequest::about(&given_up_writes(Flavor::Mysql)).unwrap();
    let second = asked.from_second().unwrap();
    asked.from = "2026-12-26T07:00:00.900000Z".into();
    assert_eq!(asked.from_second().unwrap(), second);
}

#[test]
fn the_statements_name_accounts_and_nothing_that_they_wrote() {
    for (trace, bound) in [(ConflictTrace::RefusedByTheGroup, 2), (ConflictTrace::FailedCommits, 1)] {
        let sql = trace.query();
        assert_eq!(sql.matches('?').count(), bound, "the time and the number of rows are bound: {sql}");
        assert!(!sql.contains("TEXT"), "{sql}");
    }
    let row = Rec::from_values(vec![("login", "app".into()), ("host", "10.0.0.7".into())]);
    let read = ConflictLoser::from_native(&row).unwrap();
    assert_eq!((read.login.as_str(), read.host.as_str()), ("app", "10.0.0.7"));
}

#[test]
fn a_row_has_each_account_once_and_no_more_than_were_asked_for() {
    assert!(found(&[]).is_valid());
    assert!(found(&[("app", "10.0.0.7"), ("app", "10.0.0.8")]).is_valid(), "a login can come from two hosts");
    assert!(!found(&[("app", "10.0.0.7"), ("app", "10.0.0.7")]).is_valid());
    assert!(!found(&[("", "10.0.0.7")]).is_valid());
    let hosts: Vec<String> = (0..9).map(|number| format!("10.0.0.{number}")).collect();
    let many: Vec<_> = hosts.iter().map(|host| ("app", host.as_str())).collect();
    assert!(found(&many[1..]).is_valid() && !found(&many).is_valid());
    let early = ConflictLosers { observed_at: "2026-12-26T07:04:00Z".into(), ..found(&[]) };
    assert!(!early.is_valid(), "it was asked before the time was over");
}

#[test]
fn a_capture_holds_only_what_its_own_read_found() {
    let its_own = read_between("2026-12-26T07:05:02Z", "2026-12-26T07:05:03Z");
    assert!(found(&[("app", "10.0.0.7")]).matches_read(&its_own));
    assert!(!found(&[("", "10.0.0.7")]).matches_read(&its_own));
    let later = read_between("2026-12-26T07:05:03Z", "2026-12-26T07:05:04Z");
    assert!(!found(&[("app", "10.0.0.7")]).matches_read(&later));
}

use super::{EndUnknown::Hidden, ReadEnd::*, *};

#[test]
fn an_operation_ends_with_its_last_session() {
    assert_eq!(ReadEnd::of_all(&[]), Ended);
    assert_eq!(ReadEnd::of_all(&[Ended, Unknown(Hidden)]), Unknown(Hidden));
    assert_eq!(ReadEnd::of_all(&[Unknown(Hidden), Ended, Running]), Running);
}

const SECOND: u64 = 1_000;

fn session(name: &str, ends: EndsAtLimit, statement_ms: u64, sending_ms: u64) -> RecordedSession {
    let limit = StatementLimit { session: 1, ends, statement_ms, sending_ms };
    RecordedSession::new(name.into()).unwrap().with_limit(Some(limit))
}

fn on(known: Vec<RecordedSession>) -> RecordedSessions {
    RecordedSessions { known, ..Default::default() }
}

fn seconds(sessions: &RecordedSessions) -> Option<u64> {
    sessions.longest_statement().map(|wait| wait.as_secs())
}

#[test]
fn the_longest_statement_counts_with_the_time_to_send_its_rows() {
    use EndsAtLimit::All;
    let two = on(vec![session("1", All, 200 * SECOND, 0), session("2", All, 20 * SECOND, 60 * SECOND)]);
    assert_eq!(seconds(&two), Some(200));
    let two = on(vec![session("1", All, 200 * SECOND, 0), session("2", All, 200 * SECOND, 60 * SECOND)]);
    assert_eq!(seconds(&two), Some(260));
}

#[test]
fn nothing_ends_by_itself_without_a_limit_that_the_server_confirmed() {
    use EndsAtLimit::All;
    let limited = || session("1", All, 20 * SECOND, 0);
    assert_eq!(seconds(&on(vec![limited()])), Some(20));
    assert_eq!(seconds(&on(vec![limited(), RecordedSession::new("2".into()).unwrap()])), None, "one has no limit");
    assert_eq!(seconds(&on(vec![session("1", All, 0, 60 * SECOND)])), None, "zero is no limit");
    assert_eq!(seconds(&on(vec![])), None, "no session is named");
    // A pooler or a proxy may run the read on another session than the one that confirmed the limit.
    assert_eq!(seconds(&RecordedSessions { unnamed: true, ..on(vec![limited()]) }), None);
    // A connection that was being set up has no confirmed limit yet.
    assert_eq!(seconds(&RecordedSessions { opening: 1, ..on(vec![limited()]) }), None);
    assert_eq!(seconds(&RecordedSessions { logins: 1, ..on(vec![limited()]) }), Some(20), "it sent nothing");
}

#[test]
fn a_limit_that_ends_only_select_counts_only_for_select() {
    let session = session("1", EndsAtLimit::Select, 20 * SECOND, 60 * SECOND);
    let mut sessions = on(vec![session.clone()]);
    assert_eq!(seconds(&sessions), None, "nobody said what is sent");
    for other in [StatementKind::Other, StatementKind::Prepare] {
        assert!(!sessions.send(&session, other), "the limit ends neither");
    }
    assert!(sessions.send(&session, StatementKind::Select));
    assert_eq!(seconds(&sessions), Some(80));
    assert!(!sessions.send(&session, StatementKind::Select));
    assert!(sessions.send(&session, StatementKind::Other));
    assert_eq!(seconds(&sessions), None);
    let stranger = RecordedSession::new("2".into()).unwrap();
    assert!(!sessions.send(&stranger, StatementKind::Select));
    assert_eq!(seconds(&sessions), None);
}

#[test]
fn a_limit_that_ends_what_runs_doesnt_count_for_a_statement_that_is_prepared() {
    let session = session("1", EndsAtLimit::Running, 20 * SECOND, 60 * SECOND);
    let mut sessions = on(vec![session.clone()]);
    assert_eq!(seconds(&sessions), Some(80));
    assert!(!sessions.send(&session, StatementKind::Select), "the limit ends both");
    assert!(sessions.send(&session, StatementKind::Prepare));
    assert_eq!(seconds(&sessions), None);
    assert!(sessions.send(&session, StatementKind::Other));
    assert_eq!(seconds(&sessions), Some(80));
}

#[test]
fn the_kind_of_a_statement_is_written_down_only_where_it_matters() {
    let all = session("1", EndsAtLimit::All, 20 * SECOND, 0);
    let without = RecordedSession::new("2".into()).unwrap();
    let mut sessions = on(vec![all.clone(), without.clone()]);
    for kind in [StatementKind::Select, StatementKind::Prepare, StatementKind::Other] {
        assert!(!sessions.send(&all, kind) && !sessions.send(&without, kind));
    }
    for ends in [EndsAtLimit::All, EndsAtLimit::Running, EndsAtLimit::Select] {
        let session = session("1", ends, 20 * SECOND, 0);
        let mut sessions = on(vec![session.clone()]);
        sessions.send(&session, StatementKind::Select);
        assert_eq!(seconds(&sessions), Some(20));
        assert!(sessions.send(&session, StatementKind::Unlimited));
        assert_eq!(seconds(&sessions), None, "{ends:?}");
    }
}

#[test]
fn a_login_that_never_ended_adds_no_statement_to_a_record() {
    let one = on(vec![session("1", EndsAtLimit::All, 20 * SECOND, 0)]);
    assert!(RecordedSessions { logins: 1, ..one.clone() }.same_statements(&one));
    let two = on(vec![session("1", EndsAtLimit::All, 20 * SECOND, 0), session("2", EndsAtLimit::All, 20 * SECOND, 0)]);
    let opening = RecordedSessions { opening: 1, ..one.clone() };
    let unnamed = RecordedSessions { unnamed: true, ..one.clone() };
    for other in [two, opening, unnamed, on(vec![session("1", EndsAtLimit::All, 21 * SECOND, 0)])] {
        assert!(!other.same_statements(&one), "{other:?}");
    }
}

#[test]
fn a_session_is_listed_once_whatever_it_sends() {
    let session = session("1", EndsAtLimit::Select, 20 * SECOND, 0);
    let mut sessions = on(vec![session.clone()]);
    sessions.send(&session, StatementKind::Select);
    sessions.add(Some(session));
    assert_eq!(sessions.known.len(), 1);
    assert_eq!(seconds(&sessions), Some(20), "what was written down stays");
    sessions.extend(RecordedSessions { opening: 1, logins: 2, ..Default::default() });
    assert_eq!((sessions.opening, sessions.logins), (1, 2));
}

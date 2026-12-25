use super::*;

const ME: &str = "culprit-a";
const LOST: &str = "culprit-b";

fn who() -> IdentityRow {
    IdentityRow {
        server: "server-1".into(),
        login: "reader".into(),
        observed_at: "2026-01-01 00:10:00.500000".into(),
        uptime_s: 600,
    }
}

fn named(row: IdentityRow, statements: &str) -> RecordedSession {
    name(vec![row], statements).unwrap()
}

fn sessions(known: Vec<RecordedSession>, opening: u32) -> RecordedSessions {
    RecordedSessions { opening, known, unnamed: false }
}

fn answer(sessions: &RecordedSessions, running: &[&str]) -> ReadEnd {
    let running = running.iter().map(|id| id.to_string()).collect::<Vec<_>>();
    Question::new(sessions).unwrap().answer(Some(&named(who(), ME)), &running)
}

fn end(lost: IdentityRow, running: &[&str]) -> ReadEnd {
    answer(&sessions(vec![named(lost, LOST)], 0), running)
}

fn unknown(reason: EndUnknown) -> ReadEnd {
    ReadEnd::Unknown(reason)
}

#[test]
fn a_session_without_a_statement_has_ended() {
    assert_eq!(end(who(), &["culprit-a1"]), ReadEnd::Ended);
    assert_eq!(end(who(), &["culprit-a1", "culprit-b7"]), ReadEnd::Running);
}

#[test]
fn a_server_is_the_same_one_as_long_as_its_start_may_be() {
    let later = |observed_at: &str, uptime_s| IdentityRow { observed_at: observed_at.into(), uptime_s, ..who() };
    // It started between 23:59:59.5 and 00:00:00.5.
    for (at, uptime_s, same) in [
        ("2026-01-01 00:11:00.500000", 660, true),
        ("2026-01-01 00:11:01.499999", 660, true),
        ("2026-01-01 00:11:01.500000", 660, true),
        ("2026-01-01 00:11:01.500001", 660, false),
        ("2026-01-01 00:10:59.500000", 660, true),
        ("2026-01-01 00:10:59.499999", 660, false),
        ("2026-01-01 00:11:00.500000", 5, false),
    ] {
        let expected = if same { ReadEnd::Ended } else { unknown(EndUnknown::OtherProcess) };
        assert_eq!(end(later(at, uptime_s), &["culprit-a1"]), expected, "{at} {uptime_s}");
    }
    let other = IdentityRow { server: "server-2".into(), ..who() };
    assert_eq!(end(other, &["culprit-a1"]), unknown(EndUnknown::OtherProcess));
}

#[test]
fn a_statement_that_the_login_wouldnt_see_stays_unknown() {
    let hidden = unknown(EndUnknown::Hidden);
    let other_login = || IdentityRow { login: "admin".into(), ..who() };
    assert_eq!(end(other_login(), &["culprit-a1"]), hidden);
    assert_eq!(end(other_login(), &["culprit-a1", "culprit-b7"]), ReadEnd::Running);
    assert_eq!(end(who(), &[]), hidden, "the login doesn't even see the question");
    let question = Question::new(&sessions(vec![named(who(), LOST)], 0)).unwrap();
    assert_eq!(question.answer(None, &["culprit-a1".into()]), hidden);

    let full = |rows: usize| (0..rows).map(|row| format!("culprit-a{row}")).collect::<Vec<_>>();
    let answered = |rows| question.answer(Some(&named(who(), ME)), &full(rows));
    assert_eq!(answered(MAX_STATEMENTS), ReadEnd::Ended);
    assert_eq!(answered(MAX_STATEMENTS + 1), hidden, "the answer isn't complete");
}

#[test]
fn a_first_statement_that_was_lost_waits_for_the_other_statements_of_culprit() {
    let lost = sessions(vec![], 1);
    assert_eq!(answer(&lost, &["culprit-a1", "culprit-c1"]), ReadEnd::Running);
    assert_eq!(answer(&lost, &["culprit-a1"]), ReadEnd::Ended);
    // A session with a name of its own is no reason to wait for others.
    assert_eq!(end(who(), &["culprit-a1", "culprit-c1"]), ReadEnd::Ended);
}

#[test]
fn a_record_that_doesnt_name_every_session_leaves_nothing_to_ask() {
    let unnamed = |sessions: &RecordedSessions| Question::new(sessions).err();
    let known = sessions(vec![named(who(), LOST)], 0);
    assert_eq!(unnamed(&known), None);
    assert_eq!(unnamed(&RecordedSessions { unnamed: true, ..known }), Some(EndUnknown::Unnamed));
    let foreign = RecordedSession::new("something else".into()).unwrap();
    assert_eq!(unnamed(&sessions(vec![foreign], 0)), Some(EndUnknown::Unnamed));
}

#[test]
fn a_server_that_doesnt_say_who_it_is_gives_no_name() {
    assert!(name(vec![], ME).is_none());
    assert!(name(vec![who(), who()], ME).is_none());
    assert!(name(vec![IdentityRow { observed_at: "yesterday".into(), ..who() }], ME).is_none());
}

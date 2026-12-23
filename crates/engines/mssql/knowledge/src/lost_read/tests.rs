use super::*;
use crate::row::Val;

const HOME: &str = "91487244-730d-4b83-8e49-d482241c7288";
const AWAY: &str = "0c1d2e3f-1111-2222-3333-444455556666";

fn session(id: i64) -> SessionIdentity {
    SessionIdentity {
        session_id: id,
        login_time: format!("2030-01-02T03:04:{id}"),
        server: Some("fixture".into()),
        single_instance: false,
        database: "app".into(),
        replica: Some(HOME.into()),
        process: None,
        read_write: Some(true),
    }
}

fn seen(session: &SessionIdentity, active: bool, asked: bool) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(session.session_id)),
        ("login_time", Val::Text(session.login_time.clone())),
        ("active", Val::Bool(active)),
        ("asked", Val::Bool(asked)),
    ])
}

fn record(sessions: &[&SessionIdentity], opening: u32) -> RecordedSessions {
    let mut recorded = RecordedSessions { opening, ..Default::default() };
    sessions.iter().for_each(|session| recorded.add(session.record()));
    recorded
}

/// Session 51 was lost, 60 asks, and 61 is the control.
fn ask(lost: &SessionIdentity, probe: &SessionIdentity, rows: &[NativeRow]) -> ReadEnd {
    Question::new(&record(&[lost], 0)).unwrap().answer(probe, &session(61), rows).unwrap()
}

#[test]
fn a_lost_session_has_ended_when_it_sleeps_or_is_gone_from_an_answer_that_would_show_it() {
    let (lost, probe, control) = (session(51), session(60), seen(&session(61), false, true));
    assert_eq!(ask(&lost, &probe, &[control.clone(), seen(&lost, true, true)]), ReadEnd::Running);
    assert_eq!(ask(&lost, &probe, &[control.clone(), seen(&lost, false, true)]), ReadEnd::Ended);
    assert_eq!(ask(&lost, &probe, std::slice::from_ref(&control)), ReadEnd::Ended);
    // Its number belongs to somebody else now.
    let other = SessionIdentity { login_time: "2030-01-02T09:00:00".into(), ..lost.clone() };
    assert_eq!(ask(&lost, &probe, &[control, seen(&other, true, true)]), ReadEnd::Ended);
}

#[test]
fn an_answer_without_the_control_session_proves_nothing() {
    let hidden = ReadEnd::Unknown(EndUnknown::Hidden);
    assert_eq!(ask(&session(51), &session(60), &[]), hidden);
    assert_eq!(ask(&session(51), &session(60), &[seen(&session(51), false, true)]), hidden);
    let full = vec![seen(&session(61), false, true); MAX_ROWS];
    assert_eq!(ask(&session(51), &session(60), &full), hidden, "a full answer may have left the lost session out");
}

#[test]
fn another_process_proves_an_end_only_when_the_first_one_is_gone() {
    let other = ReadEnd::Unknown(EndUnknown::OtherProcess);
    let started =
        |process: &str, session: SessionIdentity| SessionIdentity { process: Some(process.into()), ..session };
    let moved = |session: SessionIdentity| SessionIdentity { replica: Some(AWAY.into()), ..session };
    let nowhere = |session: SessionIdentity| SessionIdentity { replica: None, ..session };
    let read_only = |session: SessionIdentity| SessionIdentity { read_write: Some(false), ..session };
    let boxed = |session: SessionIdentity| SessionIdentity { single_instance: true, ..nowhere(session) };
    let (lost, probe) = (session(51), session(60));
    for (name, lost, probe, answer) in [
        ("restarted", started("a", lost.clone()), started("b", probe.clone()), ReadEnd::Ended),
        ("restarted replica", read_only(started("a", lost.clone())), started("b", probe.clone()), ReadEnd::Ended),
        ("restarted instance", boxed(started("a", lost.clone())), boxed(started("b", probe.clone())), ReadEnd::Ended),
        ("failed over", lost.clone(), moved(probe.clone()), ReadEnd::Ended),
        ("no replica ID", nowhere(started("a", lost.clone())), nowhere(started("b", probe.clone())), ReadEnd::Ended),
        ("was read-only", read_only(lost.clone()), moved(probe.clone()), other),
        ("is read-only", lost.clone(), read_only(moved(probe.clone())), other),
        ("access unknown", SessionIdentity { read_write: None, ..lost.clone() }, moved(probe.clone()), other),
        ("neither value", nowhere(lost.clone()), nowhere(probe.clone()), other),
        ("another server", SessionIdentity { server: Some("b".into()), ..lost.clone() }, moved(probe.clone()), other),
        ("another database", SessionIdentity { database: "b".into(), ..lost.clone() }, probe.clone(), other),
    ] {
        // No row at all: these answers come from the identities alone.
        assert_eq!(ask(&lost, &probe, &[]), answer, "{name}");
    }
    let same = |session| nowhere(started("a", session));
    let rows = [seen(&session(61), false, true), seen(&lost, true, true)];
    assert_eq!(
        ask(&same(lost.clone()), &same(probe.clone()), &rows),
        ReadEnd::Running,
        "the start time names the process"
    );
}

#[test]
fn a_lost_login_has_ended_when_no_other_session_of_ours_does_anything() {
    let question = Question::new(&record(&[], 1)).unwrap();
    let (probe, control) = (session(60), session(61));
    let answer = |rows: &[NativeRow]| question.answer(&probe, &control, rows).unwrap();
    // The control session is one of ours too, and it may be busy closing.
    assert_eq!(answer(&[seen(&control, true, true)]), ReadEnd::Ended);
    assert_eq!(answer(&[seen(&control, false, true), seen(&session(52), true, false)]), ReadEnd::Running);
    assert_eq!(answer(&[seen(&session(52), true, false)]), ReadEnd::Unknown(EndUnknown::Hidden));
}

#[test]
fn every_session_of_the_operation_has_to_end() {
    let (first, second, control) = (session(51), session(52), session(61));
    let question = Question::new(&record(&[&first, &second], 0)).unwrap();
    let answer = |rows: &[NativeRow]| question.answer(&session(60), &control, rows).unwrap();
    assert_eq!(answer(&[seen(&control, false, true), seen(&second, true, true)]), ReadEnd::Running);
    assert_eq!(answer(&[seen(&control, false, true)]), ReadEnd::Ended);

    let unnamed = |sessions: &RecordedSessions| Question::new(sessions).err();
    assert_eq!(unnamed(&RecordedSessions::unnamed()), Some(EndUnknown::Unnamed));
    let mut foreign = RecordedSessions::default();
    foreign.add(RecordedSession::new("another engine".into()));
    assert_eq!(unnamed(&foreign), Some(EndUnknown::Unnamed));
    let many = (0..=RecordedSessions::MAX as i64).map(session).collect::<Vec<_>>();
    let many = record(&many.iter().collect::<Vec<_>>(), 0);
    assert_eq!((many.known.len(), unnamed(&many)), (RecordedSessions::MAX, Some(EndUnknown::Unnamed)));
}

#[test]
fn the_question_is_one_text_with_the_sessions_as_parameters() {
    let control = session(61);
    let text = |lost: &[&SessionIdentity]| {
        let (sql, parameters, limit) = Question::new(&record(lost, 0)).unwrap().read(&control);
        assert_eq!((parameters.len(), limit), (2 * ASKED, MAX_ROWS));
        assert!(parameters.contains(&SqlParameter::Integer(61)));
        sql
    };
    let sql = text(&[]);
    assert_eq!(sql, text(&[&session(51)]));
    assert!(sql.starts_with("SELECT /* culprit */ TOP(64) ") && sql.contains(&format!("@P{}", 2 * ASKED)));
    assert!(!sql.contains("61") && !sql.contains("2030"), "{sql}");
}

#[test]
fn a_session_tells_who_it_is_in_the_batch_that_sets_it_up() {
    let row = |started: Val| {
        let visible = !matches!(started, Val::Null);
        let time = |text: &str| if visible { Val::Text(text.into()) } else { Val::Null };
        NativeRow::of(&[
            ("session_id", Val::Int(51)),
            ("login_time", Val::Text("2030-01-02T03:04:05.677".into())),
            ("server_name", Val::Text("fixture".into())),
            ("single_instance", Val::Bool(false)),
            ("database_name", Val::Text("app".into())),
            ("replica_id", Val::Text(HOME.into())),
            ("database_access", Val::Text("READ_WRITE".into())),
            ("local_process_id", Val::Null),
            ("local_started_ticks", started.clone()),
            ("local_now_ticks", if visible { Val::Int(900) } else { Val::Null }),
            ("local_started_without_offset", time("2030-01-01T00:00:00")),
            ("local_epoch_visible", Val::Bool(visible)),
        ])
    };
    let hidden = SessionIdentity::decode(&row(Val::Null)).unwrap();
    assert_eq!((hidden.session_id, hidden.process.is_none(), hidden.read_write), (51, true, Some(true)));
    let shown = SessionIdentity::decode(&row(Val::Int(100))).unwrap();
    assert!(shown.process.is_some());
    assert_ne!(shown.process, SessionIdentity::decode(&row(Val::Int(101))).unwrap().process);
    assert_eq!(SessionIdentity::recorded(&shown.record().unwrap()), Some(shown));
}

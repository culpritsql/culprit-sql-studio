use super::*;

const SERVER: &str = "2026-01-01T00:00:00.000001Z";
const LOGIN: &str = "2026-01-02T00:00:00.000001Z";

fn backend(pid: i32) -> Backend {
    Backend { pid, started: Some(LOGIN.into()), server_started: SERVER.into() }
}

fn seen(pid: i32, state: Option<&str>) -> SeenBackend {
    SeenBackend { backend: backend(pid), state: state.map(Into::into), asks: false, lost: true }
}

fn me() -> SeenBackend {
    SeenBackend { asks: true, lost: false, ..seen(1, Some("active")) }
}

fn row(json: &str) -> Row {
    Row::from_fields([("session".into(), Some(json.into()))])
}

fn unknown(reason: EndUnknown) -> ReadEnd {
    ReadEnd::Unknown(reason)
}

#[test]
fn a_session_has_a_name_only_if_the_login_and_the_backend_agree() {
    let answered = row(&format!(r#"{{"pid":7,"started":"{LOGIN}","server_started":"{SERVER}"}}"#));
    let name = session(&answered, Some(7)).unwrap();
    assert_eq!(serde_json::from_str::<Backend>(name.as_str()).unwrap(), backend(7));
    assert_eq!(session(&answered, Some(8)), None, "a pooler answered the login");
    assert_eq!(session(&answered, None), None);
    let hidden = row(&format!(r#"{{"pid":7,"started":null,"server_started":"{SERVER}"}}"#));
    assert_eq!(session(&hidden, Some(7)), None);
}

#[test]
fn a_backend_that_is_idle_or_gone_has_ended() {
    let end = |state| answer(&[backend(7)], false, &[me(), seen(7, Some(state))]);
    assert_eq!(answer(&[backend(7)], false, &[me()]), ReadEnd::Ended);
    for state in ["idle", "idle in transaction", "idle in transaction (aborted)"] {
        assert_eq!(end(state), ReadEnd::Ended, "{state}");
    }
    for state in ["active", "fastpath function call"] {
        assert_eq!(end(state), ReadEnd::Running, "{state}");
    }
}

#[test]
fn nothing_but_a_clear_answer_ends_a_read() {
    let lost = [backend(7)];
    assert_eq!(answer(&lost, false, &[]), unknown(EndUnknown::Hidden), "the login doesn't even see itself");

    let mut restarted = me();
    restarted.backend.server_started = LOGIN.into();
    assert_eq!(answer(&lost, false, &[restarted]), unknown(EndUnknown::OtherProcess));

    let mut again = seen(7, Some("idle"));
    again.backend.started = Some(SERVER.into());
    assert_eq!(answer(&lost, false, &[me(), again]), unknown(EndUnknown::OtherProcess), "the process ID is used again");

    let mut other_login = seen(7, None);
    other_login.backend.started = None;
    for hidden in [other_login, seen(7, None), seen(7, Some("disabled"))] {
        assert_eq!(answer(&lost, false, &[me(), hidden]), unknown(EndUnknown::Hidden));
    }
}

#[test]
fn a_running_backend_outweighs_every_other_answer() {
    let hidden = || seen(8, None);
    let rows = [me(), hidden(), seen(9, Some("active"))];
    assert_eq!(answer(&[backend(7), backend(8), backend(9)], false, &rows), ReadEnd::Running);
    assert_eq!(answer(&[backend(7), backend(8)], false, &[me(), hidden()]), unknown(EndUnknown::Hidden));
}

#[test]
fn a_login_that_was_lost_waits_for_the_other_sessions_of_culprit() {
    let other = || SeenBackend { lost: false, ..seen(5, Some("active")) };
    assert_eq!(answer(&[], true, &[me(), other()]), ReadEnd::Running);
    assert_eq!(answer(&[], true, &[me()]), ReadEnd::Ended);
    // A session with a name of its own is no reason to wait for others.
    assert_eq!(answer(&[backend(7)], false, &[me(), other()]), ReadEnd::Ended);
    assert_eq!(answer(&[backend(7)], true, &[me(), seen(7, Some("idle"))]), ReadEnd::Ended);
}

#[test]
fn a_record_that_doesnt_name_every_session_leaves_nothing_to_ask() {
    let name = |text: &str| RecordedSession::new(text.into());
    let mut sessions = RecordedSessions::default();
    sessions.add(name(&serde_json::to_string(&backend(7)).unwrap()));
    assert_eq!(lost_backends(&sessions).unwrap(), [backend(7)]);
    let unnamed = RecordedSessions { unnamed: true, ..sessions.clone() };
    assert!(lost_backends(&unnamed).is_none());
    sessions.add(name("something else"));
    assert!(lost_backends(&sessions).is_none());
}

#[test]
fn a_row_that_isnt_one_is_no_answer() {
    let good = row(&format!(
        r#"{{"backend":{{"pid":7,"started":null,"server_started":"{SERVER}"}},"state":null,"asks":false,"lost":true}}"#
    ));
    assert_eq!(seen_backends(std::slice::from_ref(&good)).unwrap().len(), 1);
    assert!(seen_backends(&[good, row("{}")]).is_err());
}

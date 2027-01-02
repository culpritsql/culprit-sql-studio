//! Ending a session reaches only the session the user chose: every doubt refuses, and the refusal says why.
use super::*;
use crate::{
    activity::reads::held::fixture::{authority, metadata},
    local_source::fixture::{azure_platform, test_azure_authority},
    row::{Val, replace},
    session::{
        ReadResult,
        scripted::{FakeRead, refusal},
    },
};

const HOST: &str = "fixture.invalid";
const PORT: u16 = 1433;

/// Session 42 as the user saw it, on a database that is writable or not.
fn chosen(updateability: &str) -> SessionActionTarget {
    let source = test_azure_authority(&at_role(updateability)).unwrap();
    SessionActionTarget {
        context: source.completed(&source).unwrap(),
        activity: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T07:00:00.1533333".into() },
            request: None,
            transaction: None,
        },
        statement: None,
    }
}

fn target() -> SessionActionTarget {
    chosen("READ_WRITE")
}

fn at_role(updateability: &str) -> NativeRow {
    replace(&metadata(0), &[("updateability", Val::Text(updateability.into()))])
}

/// Session 42 as the server describes it now.
fn session(changes: &[(&str, Val)]) -> NativeRow {
    let row = NativeRow::of(&[
        ("session_id", Val::Int(42)),
        ("session_generation", Val::Text(target().activity.session.generation)),
        ("user_process", Val::Bool(true)),
        ("program_name", Val::Text("app".into())),
        ("own", Val::Bool(false)),
        ("session_established", Val::Bool(true)),
    ]);
    replace(&row, changes)
}

/// The server's answers in order: what it is, which database this is, the session, and the database once more.
struct Server {
    before: NativeRow,
    sessions: Vec<NativeRow>,
    after: ReadResult<Vec<NativeRow>>,
}

impl Server {
    fn with(sessions: Vec<NativeRow>) -> Self {
        let source = authority(&metadata(0));
        Self { before: source.clone(), sessions, after: Ok(vec![source]) }
    }

    async fn confirm(self, target: &SessionActionTarget) -> Result<ConfirmedTarget> {
        let mut reader =
            FakeRead::new(vec![Ok(vec![azure_platform()]), Ok(vec![self.before]), Ok(self.sessions), self.after]);
        confirm(&mut reader, HOST, PORT, target, SessionAction::Terminate).await
    }
}

#[track_caller]
fn assert_refused<T>(answer: Result<T>, reason: Error, case: &str) {
    let error = answer.err().unwrap_or_else(|| panic!("{case} is refused"));
    assert_eq!((error.code, error.message), (reason.code, reason.message), "{case}");
}

#[tokio::test]
async fn the_chosen_session_is_confirmed_with_everything_the_last_guard_compares() {
    for (updateability, writable) in [("READ_WRITE", 1), ("READ_ONLY", 0)] {
        let source = authority(&at_role(updateability));
        let server = Server { before: source.clone(), after: Ok(vec![source]), ..Server::with(vec![session(&[])]) };
        let confirmed = server.confirm(&chosen(updateability)).await.unwrap();
        assert_eq!(
            confirmed.into_parameters(),
            (
                42,
                vec![
                    SqlParameter::Integer(42),
                    SqlParameter::Text("2020-01-01T07:00:00.1533333".into()),
                    SqlParameter::Text("shop".into()),
                    SqlParameter::Integer(writable),
                ]
            )
        );
    }
}

#[tokio::test]
async fn a_session_that_is_not_the_chosen_one_is_refused_with_the_reason() {
    let one = |changes: &[(&str, Val)]| vec![session(changes)];
    for (case, sessions, reason) in [
        ("a session that has ended", vec![], session_gone(42)),
        ("two sessions under one number", vec![session(&[]), session(&[])], SessionActionTarget::changed()),
        ("Culprit's own connection", one(&[("own", Val::Bool(true))]), own_session(42)),
        ("another Culprit", one(&[("program_name", Val::Text("CULPRIT".into()))]), own_session(42)),
        ("a session of the server itself", one(&[("user_process", Val::Bool(false))]), system_session(42)),
        ("a login in progress", one(&[("session_established", Val::Bool(false))]), SessionActionTarget::changed()),
        ("another session", one(&[("session_id", Val::Int(43))]), SessionActionTarget::changed()),
        (
            "a login one tick later under the same number",
            one(&[("session_generation", Val::Text("2020-01-01T07:00:00.1533334".into()))]),
            SessionActionTarget::changed(),
        ),
    ] {
        assert_refused(Server::with(sessions).confirm(&target()).await, reason, case);
    }
    // Without a confirmed target nobody can write the statement that ends a session.
    let without_its_login = || session(&[("session_generation", Val::Null)]);
    for sessions in [vec![without_its_login()], vec![session(&[]), without_its_login()]] {
        assert!(Server::with(sessions).confirm(&target()).await.is_err(), "a row that isn't valid");
    }
}

#[tokio::test]
async fn a_source_that_cannot_say_which_server_it_is_ends_nothing() {
    for (case, field) in [("no replica", "replica_id"), ("no process", "local_started_ticks")] {
        let before = replace(&authority(&metadata(0)), &[(field, Val::Null)]);
        let server = Server { before, ..Server::with(vec![session(&[])]) };
        assert_refused(server.confirm(&target()).await, SessionActionTarget::unavailable(), case);
    }
}

#[tokio::test]
async fn a_source_that_changed_while_the_session_was_looked_up_ends_nothing() {
    for (field, value) in [
        ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("local_started_ticks", Val::Int(200)),
    ] {
        let after = replace(&authority(&metadata(0)), &[(field, value)]);
        let server = Server { after: Ok(vec![after]), ..Server::with(vec![session(&[])]) };
        assert_refused(server.confirm(&target()).await, SessionActionTarget::changed(), field);
    }
}

#[tokio::test]
async fn a_failed_read_keeps_its_own_reason() {
    let after = Err(refusal(ErrorCode::PermissionDenied, 300));
    let server = Server { after, ..Server::with(vec![session(&[])]) };
    let error = server.confirm(&target()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
}

#[test]
fn a_choice_that_names_no_single_session_is_refused_before_anything_is_asked() {
    let changed = |change: fn(&mut SessionActionTarget)| {
        let mut target = target();
        change(&mut target);
        validate(&target, SessionAction::Terminate)
    };
    for (id, accepted) in [("0", false), ("1", true), ("32767", true), ("32768", false), ("042", false), ("4 2", false)]
    {
        let mut target = target();
        target.activity.session.id = id.into();
        assert_eq!(validate(&target, SessionAction::Terminate).is_ok(), accepted, "{id:?}");
    }
    let unavailable = SessionActionTarget::unavailable;
    assert_refused(changed(|t| t.context.database_writable = None), unavailable(), "an unknown role");
    assert_refused(changed(|t| t.activity.session.generation.clear()), unavailable(), "no login time");
    assert_refused(
        changed(|t| t.activity.session.generation = "1900-01-01T00:00:00.0000000".into()),
        unavailable(),
        "a login that never finished",
    );
}

#[test]
fn a_single_statement_cannot_be_cancelled() {
    let mut target = target();
    target.activity.request =
        Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T07:58:00.3066667".into() });
    assert!(target.is_valid_for(SessionAction::Cancel), "only SQL Server's own rule refuses this");
    assert_refused(validate(&target, SessionAction::Cancel), cancel_unsupported(), "cancelling a statement");
}

#[test]
fn only_an_acknowledged_signal_counts_as_sent() {
    let signalled = |value| NativeRow::of(&[("signalled", Val::Bool(value))]);
    assert_eq!(outcome(&[signalled(true)]).unwrap(), SessionActionOutcome::SignalSent);
    assert_refused(outcome(&[signalled(false)]), SessionActionTarget::changed(), "the last guard refused");
    assert_refused(outcome(&[]), SessionActionTarget::signal_failed(), "no answer");
    assert_refused(outcome(&[signalled(true), signalled(true)]), SessionActionTarget::signal_failed(), "two answers");
}

//! What every engine promises about a statement a person started. Each provider runs this suite against a server it
//! scripts, so the promises are written once and a new engine starts from all of them.
use culprit_model::{Error, Result, error::ErrorCode, limits::QUERY_TIMEOUT, statement_end::LeftBehind, t};
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::{fmt::Debug, future::Future, sync::Arc, time::Duration};

/// The person's own statement reads this table. Everything else a server receives is Culprit's setup.
pub(crate) const TABLE: &str = "scripted_orders";

/// What the server does with the person's statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Behavior {
    Answer,
    /// The server refuses the statement: it has finished, without a result.
    Refuse,
    /// The server ends the statement at a limit of its own, such as how long it may wait for a lock.
    TimeOut,
    /// The server refuses the limits Culprit sets before it sends the statement.
    RefuseLimits,
    /// The connection closes after the statement was sent. Whether it still runs is unknown.
    LoseConnection,
    /// The connection closes after a row, before the server says that the statement is complete.
    LoseAfterRow,
    /// The statement runs until the server is asked to stop it, and the server confirms that it did.
    RunUntilStopped,
    /// The statement runs, and the request to stop it changes nothing.
    NeverConfirm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    StatementStarted,
    StopRequested,
}

pub(crate) trait Engine: Send + Sync + Sized + 'static {
    type Call: Copy + Debug + Send + Sync + 'static;
    /// Every way a person starts work on this engine.
    const CALLS: &'static [Self::Call];

    /// Whether this call can meet this behavior at all. Say why next to each case that can't.
    fn can_happen(_behavior: Behavior, _call: Self::Call) -> bool {
        true
    }
    /// What is known about the database once the server has confirmed that this call was stopped.
    fn leaves(call: Self::Call) -> LeftBehind;
    fn start(behavior: Behavior) -> impl Future<Output = Self> + Send;
    fn call(&self, call: Self::Call) -> impl Future<Output = Result<()>> + Send;
    fn source_shutdown(&self) -> SourceShutdown;
    /// Whether the person's statement ever got to the server.
    fn received(&self) -> bool;
    fn reached(&self, event: Event) -> impl Future<Output = ()> + Send;
    /// Let the statement's limit pass. Only the limit passes at once: the cancellation itself runs on the real clock.
    fn pass_limit(&self) -> impl Future<Output = ()> + Send {
        async {
            tokio::time::pause();
            tokio::time::advance(QUERY_TIMEOUT + Duration::from_secs(2)).await;
            tokio::time::resume();
        }
    }
}

fn cases<E: Engine>(behavior: Behavior) -> impl Iterator<Item = E::Call> {
    E::CALLS.iter().copied().filter(move |&call| E::can_happen(behavior, call))
}

/// What Workspace concludes: the connection stays closed unless the statement is known to have ended.
fn has_ended<E: Engine>(engine: &E, error: &Error) -> bool {
    engine.source_shutdown() == SourceShutdown::Quiescent && !culprit_read::shutdown_unknown(error)
}

async fn until<E: Engine>(engine: &E, event: Event, call: E::Call) {
    let waited = tokio::time::timeout(Duration::from_secs(5), engine.reached(event)).await;
    waited.unwrap_or_else(|_| panic!("{call:?}: never saw {event:?}"));
}

/// A statement that runs, and its caller's way to ask for a stop.
struct Started<E> {
    engine: Arc<E>,
    running: tokio::task::JoinHandle<Option<Result<()>>>,
    stop: Arc<tokio::sync::Notify>,
}

async fn started<E: Engine>(behavior: Behavior, call: E::Call) -> Started<E> {
    let engine = Arc::new(E::start(behavior).await);
    let stop = Arc::new(tokio::sync::Notify::new());
    let (owner, asked) = (engine.clone(), stop.clone());
    let running = tokio::spawn(async move { culprit_read::stoppable(asked.notified(), owner.call(call)).await });
    until(&*engine, Event::StatementStarted, call).await;
    Started { engine, running, stop }
}

/// Wait for a statement that is being stopped. It has ended only if the server says so.
async fn stopped<E: Engine>(started: Started<E>, behavior: Behavior, call: E::Call, reason: CollectionStop) {
    let Started { engine, running, .. } = started;
    until(&*engine, Event::StopRequested, call).await;
    if behavior == Behavior::NeverConfirm {
        // Nothing arrives after this, so the wait for a confirmation can pass at once too.
        tokio::time::pause();
        while !running.is_finished() {
            tokio::time::advance(Duration::from_millis(500)).await;
        }
        tokio::time::resume();
    }
    let answer = running.await.unwrap().unwrap_or_else(|| panic!("{call:?}: nobody waited for the server's answer"));
    let error = answer.unwrap_err();
    let confirmed = behavior == Behavior::RunUntilStopped;
    assert_eq!(has_ended(&*engine, &error), confirmed, "{behavior:?} {call:?}: {error:?}");
    if confirmed {
        assert_eq!(CollectionStop::from_error(&error), reason, "{call:?}: {error:?}");
        assert_eq!(told(&error), expected_words(reason, E::leaves(call)), "{call:?}");
    }
}

/// A time that passes in a test is another one on each machine.
fn told(error: &Error) -> (String, Option<String>) {
    let words = &error.message;
    let time = words.split_once(" after ").and_then(|(_, rest)| rest.split_once(','));
    (time.map_or_else(|| words.clone(), |(time, _)| words.replace(time, "TIME")), error.hint.clone())
}

fn expected_words(reason: CollectionStop, left: LeftBehind) -> (String, Option<String>) {
    let message = match reason {
        CollectionStop::Cancelled => t!("model.statement_end.stopped"),
        _ => t!("model.statement_end.out_of_time", after = "TIME"),
    };
    let hint = match left {
        LeftBehind::OnlyRead if reason == CollectionStop::Cancelled => None,
        LeftBehind::OnlyRead => Some(t!("model.statement_end.only_read")),
        LeftBehind::Nothing => Some(t!("model.statement_end.nothing_written")),
        LeftBehind::Unknown => Some(t!("model.statement_end.may_have_written")),
    };
    (message, hint)
}

pub(crate) async fn a_statement_the_server_answered_leaves_the_connection_usable<E: Engine>() {
    for call in cases::<E>(Behavior::Answer) {
        let engine = E::start(Behavior::Answer).await;
        engine.call(call).await.unwrap_or_else(|error| panic!("{call:?}: {error:?}"));
        assert!(engine.received(), "{call:?}");
        assert_eq!(engine.source_shutdown(), SourceShutdown::Quiescent, "{call:?}");
    }
    for (behavior, code) in [(Behavior::Refuse, ErrorCode::QueryFailed), (Behavior::TimeOut, ErrorCode::Timeout)] {
        for call in cases::<E>(behavior) {
            let engine = E::start(behavior).await;
            let error = engine.call(call).await.unwrap_err();
            assert_eq!(error.code, code, "{behavior:?} {call:?}: {error:?}");
            assert!(has_ended(&engine, &error), "{behavior:?} {call:?}: the server answered with {error:?}");
        }
    }
}

pub(crate) async fn a_statement_never_runs_without_its_limits<E: Engine>() {
    for call in cases::<E>(Behavior::RefuseLimits) {
        let engine = E::start(Behavior::RefuseLimits).await;
        engine.call(call).await.expect_err(&format!("{call:?}: the server refused the limits"));
        assert!(!engine.received(), "{call:?}");
    }
}

pub(crate) async fn a_lost_reply_is_never_taken_for_a_finished_statement<E: Engine>() {
    for behavior in [Behavior::LoseConnection, Behavior::LoseAfterRow] {
        for call in cases::<E>(behavior) {
            let engine = E::start(behavior).await;
            let error = engine.call(call).await.expect_err(&format!("{behavior:?} {call:?}"));
            assert_eq!(engine.source_shutdown(), SourceShutdown::Unconfirmed, "{behavior:?} {call:?}: {error:?}");
            engine.call(call).await.expect_err("a provider that can't account for its work starts no more");
        }
    }
}

pub(crate) async fn cancelling_a_statement_stops_it_on_the_server<E: Engine>() {
    for call in cases::<E>(Behavior::RunUntilStopped) {
        let Started { engine, running, .. } = started::<E>(Behavior::RunUntilStopped, call).await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(engine.source_shutdown(), SourceShutdown::Unconfirmed, "{call:?}: nobody waited for the proof");
        until(&*engine, Event::StopRequested, call).await;
    }
}

pub(crate) async fn a_statement_past_its_limit_has_ended_only_when_the_server_says_so<E: Engine>() {
    for behavior in [Behavior::RunUntilStopped, Behavior::NeverConfirm] {
        for call in cases::<E>(behavior) {
            let started = started::<E>(behavior, call).await;
            started.engine.pass_limit().await;
            stopped(started, behavior, call, CollectionStop::TimedOut).await;
        }
    }
}

/// The other way to leave: whoever cancels a test or a preview in the app stays until the server has answered.
pub(crate) async fn a_caller_who_asks_for_a_stop_learns_whether_the_statement_has_ended<E: Engine>() {
    for behavior in [Behavior::RunUntilStopped, Behavior::NeverConfirm] {
        for call in cases::<E>(behavior) {
            let started = started::<E>(behavior, call).await;
            started.stop.notify_one();
            stopped(started, behavior, call, CollectionStop::Cancelled).await;
        }
    }
}

/// Run every promise as a test of its own.
macro_rules! interruptions {
    ($engine:ty) => {
        $crate::interruptions::interruptions!($engine:
            a_statement_the_server_answered_leaves_the_connection_usable,
            a_statement_never_runs_without_its_limits,
            a_lost_reply_is_never_taken_for_a_finished_statement,
            cancelling_a_statement_stops_it_on_the_server,
            a_statement_past_its_limit_has_ended_only_when_the_server_says_so,
            a_caller_who_asks_for_a_stop_learns_whether_the_statement_has_ended,
        );
    };
    ($engine:ty: $($promise:ident),+ $(,)?) => {
        $(#[tokio::test]
        async fn $promise() {
            $crate::interruptions::$promise::<$engine>().await;
        })+
    };
}
pub(crate) use interruptions;

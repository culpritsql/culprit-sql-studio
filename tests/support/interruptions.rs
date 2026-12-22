//! What every engine promises about a statement a person started. Each provider runs this suite against a server it
//! scripts, so the promises are written once and a new engine starts from all of them.
use culprit_model::{Error, Result, error::ErrorCode, limits::QUERY_TIMEOUT};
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

async fn started<E: Engine>(behavior: Behavior, call: E::Call) -> (Arc<E>, tokio::task::JoinHandle<Result<()>>) {
    let engine = Arc::new(E::start(behavior).await);
    let owner = engine.clone();
    let running = tokio::spawn(async move { owner.call(call).await });
    until(&*engine, Event::StatementStarted, call).await;
    (engine, running)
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
        let (engine, running) = started::<E>(Behavior::RunUntilStopped, call).await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(engine.source_shutdown(), SourceShutdown::Unconfirmed, "{call:?}: nobody waited for the proof");
        until(&*engine, Event::StopRequested, call).await;
    }
}

pub(crate) async fn a_statement_past_its_limit_has_ended_only_when_the_server_says_so<E: Engine>() {
    for behavior in [Behavior::RunUntilStopped, Behavior::NeverConfirm] {
        for call in cases::<E>(behavior) {
            let (engine, running) = started::<E>(behavior, call).await;
            engine.pass_limit().await;
            until(&*engine, Event::StopRequested, call).await;
            if behavior == Behavior::NeverConfirm {
                // Nothing arrives after this, so the wait for a confirmation can pass at once too.
                tokio::time::pause();
                while !running.is_finished() {
                    tokio::time::advance(Duration::from_millis(500)).await;
                }
                tokio::time::resume();
            }
            let error = running.await.unwrap().unwrap_err();
            let confirmed = behavior == Behavior::RunUntilStopped;
            assert_eq!(has_ended(&*engine, &error), confirmed, "{behavior:?} {call:?}: {error:?}");
            assert!(
                !confirmed || CollectionStop::from_error(&error) == CollectionStop::TimedOut,
                "{call:?}: {error:?}"
            );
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

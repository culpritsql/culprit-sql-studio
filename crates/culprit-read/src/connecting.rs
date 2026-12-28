//! How far a new connection got before somebody stopped waiting for it, and with that whether a statement of Culprit
//! can still run on its server.
use culprit_model::{
    Error, ErrorCode, ErrorDetail, error::DatabaseFailure, error_detail::CollectionStop, i18n::MessageValue, message,
};
use culprit_protocol::{ReadConnectionStage, SourceShutdown};
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// In the order in which a new connection goes through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectionStep {
    /// The server hasn't answered yet. With a driver that doesn't tell, the login still belongs to this step.
    Connecting = 0,
    /// The server has answered and checks the login. Its owner can have code that runs for every login, for example a
    /// trigger. That is no statement of Culprit, and every other application starts it as well.
    SigningIn = 1,
    /// Statements are sent from here on. The settings of a session and the question who it is are some, too.
    SettingUp = 2,
}

impl ConnectionStep {
    /// Whether one of Culprit's statements can run on the server. The same answer counts for every engine.
    pub fn may_run(self) -> bool {
        match self {
            Self::Connecting | Self::SigningIn => false,
            Self::SettingUp => true,
        }
    }
}

impl From<ReadConnectionStage> for ConnectionStep {
    fn from(stage: ReadConnectionStage) -> Self {
        match stage {
            // The acquisition is everything together. What it sends belongs to one of the later stages.
            ReadConnectionStage::Acquire | ReadConnectionStage::RouteSelection | ReadConnectionStage::Transport => {
                Self::Connecting
            }
            ReadConnectionStage::HandshakeAndLogin => Self::SigningIn,
            ReadConnectionStage::SessionSetup | ReadConnectionStage::FirstQuery => Self::SettingUp,
        }
    }
}

/// Set in the state once nobody waits any more.
const LEFT: u8 = 0b100;

/// One new connection. Whoever waits for it has a copy, and still knows how far it got when it is gone.
#[derive(Clone, Debug)]
pub struct Connecting(Arc<Attempt>);

#[derive(Debug)]
struct Attempt {
    address: Box<str>,
    began: OnceLock<Instant>,
    /// The step, and whether somebody still waits. Both change together, so a statement is either sent or it isn't.
    state: AtomicU8,
}

impl Connecting {
    /// A connection that is opened from now on. `address` is the server that a person would look for, also behind an SSH
    /// tunnel.
    pub fn to(address: impl Into<Box<str>>) -> Self {
        let connecting = Self::waiting(address);
        connecting.0.began.get_or_init(Instant::now);
        connecting
    }

    /// A connection that still waits for its turn in Culprit. It begins with its first step.
    pub fn waiting(address: impl Into<Box<str>>) -> Self {
        Self(Arc::new(Attempt { address: address.into(), began: OnceLock::new(), state: AtomicU8::new(0) }))
    }

    /// Call it before the first byte of this step is sent. A server that sends the login on to another one begins again.
    /// `false` if nobody waits any more. Then nothing else may be sent, and the connection has to be closed.
    #[must_use = "nothing may be sent for a caller that has left"]
    pub fn reached(&self, step: ConnectionStep) -> bool {
        self.0.began.get_or_init(Instant::now);
        let go_on = |state| match state & LEFT {
            0 => Some(step as u8),
            // What is on its way already goes on. Its answer proves that it has ended.
            _ => (state == step as u8 | LEFT).then_some(state),
        };
        self.0.state.try_update(Ordering::AcqRel, Ordering::Acquire, go_on).is_ok()
    }

    /// Nobody waits from here on. What this says stays true, because the connection gets no further.
    pub fn leave(&self) -> ConnectionStep {
        step_of(self.0.state.fetch_or(LEFT, Ordering::AcqRel))
    }

    pub fn may_run(&self) -> bool {
        step_of(self.0.state.load(Ordering::Acquire)).may_run()
    }

    /// `None` if it never began.
    pub fn took(&self) -> Option<Duration> {
        self.0.began.get().map(Instant::elapsed)
    }

    /// What is left on the server once nobody waits for this connection any more. Its socket has to be closed as well,
    /// so that the server can end a login that still waits.
    pub fn shutdown(&self) -> SourceShutdown {
        if self.may_run() { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }

    /// Leave, and say why there is no connection.
    pub fn given_up(&self, stop: CollectionStop) -> Error {
        let step = self.leave();
        if step.may_run() {
            return CollectionStop::CancellationUnconfirmed.error();
        }
        let Some(waited) = self.took().filter(|_| stop == CollectionStop::TimedOut) else { return stop.error() };
        let (address, waited) = (&*self.0.address, MessageValue::Duration(waited.as_secs_f64() * 1_000.0));
        let (message, hint) = match step {
            ConnectionStep::Connecting => (
                message!("collection.no_connection.unanswered", address = address, waited = waited),
                message!("collection.no_connection.unanswered_hint"),
            ),
            ConnectionStep::SigningIn | ConnectionStep::SettingUp => (
                message!("collection.no_connection.signing_in", address = address, waited = waited),
                message!("collection.no_connection.signing_in_hint"),
            ),
        };
        Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Timeout, None)
            .with_message(message)
            .with_hint(hint)
            .with_detail(ErrorDetail::CollectionStopped(CollectionStop::NoConnection))
    }
}

fn step_of(state: u8) -> ConnectionStep {
    match state & !LEFT {
        0 => ConnectionStep::Connecting,
        1 => ConnectionStep::SigningIn,
        _ => ConnectionStep::SettingUp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shutdown_unknown;
    use culprit_model::format;

    fn stopped_at(step: ConnectionStep, stop: CollectionStop) -> (SourceShutdown, Error) {
        let connecting = Connecting::to("db.example.com:5432");
        assert!(connecting.reached(step));
        // Whoever waits asks a copy, because the connection itself is gone by then.
        let waiting = connecting.clone();
        drop(connecting);
        (waiting.shutdown(), waiting.given_up(stop))
    }

    #[test]
    fn only_a_connection_that_sent_a_statement_leaves_something_on_the_server() {
        for step in [ConnectionStep::Connecting, ConnectionStep::SigningIn] {
            for (stop, says) in [
                (CollectionStop::TimedOut, CollectionStop::NoConnection),
                (CollectionStop::Cancelled, CollectionStop::Cancelled),
            ] {
                let (shutdown, error) = stopped_at(step, stop);
                assert_eq!(shutdown, SourceShutdown::Quiescent, "{step:?} {stop:?}");
                assert_eq!(CollectionStop::from_error(&error), says, "{step:?} {stop:?}");
                assert!(!shutdown_unknown(&error), "{step:?} {stop:?}");
            }
        }
        for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled] {
            let (shutdown, error) = stopped_at(ConnectionStep::SettingUp, stop);
            assert_eq!(shutdown, SourceShutdown::Unconfirmed, "the settings of a session are a statement");
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
            assert!(shutdown_unknown(&error));
        }
    }

    #[test]
    fn a_login_that_another_server_takes_over_begins_again() {
        let connecting = Connecting::to("db.example.com:1433");
        assert!(connecting.reached(ConnectionStep::SigningIn) && connecting.reached(ConnectionStep::Connecting));
        assert_eq!(connecting.leave(), ConnectionStep::Connecting);
    }

    #[test]
    fn a_connection_gets_no_further_once_nobody_waits_for_it() {
        let connecting = Connecting::to("db.example.com:8443");
        assert_eq!(connecting.leave(), ConnectionStep::Connecting);
        assert!(!connecting.reached(ConnectionStep::SettingUp), "so its statement is never sent");
        assert_eq!(connecting.shutdown(), SourceShutdown::Quiescent);

        let sending = Connecting::to("db.example.com:8443");
        assert!(sending.reached(ConnectionStep::SettingUp));
        assert_eq!(sending.leave(), ConnectionStep::SettingUp);
        assert!(sending.reached(ConnectionStep::SettingUp), "a statement that is on its way is sent to its end");
        assert_eq!(sending.shutdown(), SourceShutdown::Unconfirmed);
    }

    #[test]
    fn a_connection_that_never_began_says_nothing_about_the_server() {
        let error = Connecting::waiting("db.example.com:8443").given_up(CollectionStop::TimedOut);
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    }

    #[test]
    fn a_person_reads_which_server_gave_no_connection_and_what_to_look_at() {
        let said = [ConnectionStep::Connecting, ConnectionStep::SigningIn].map(|step| {
            let (_, error) = stopped_at(step, CollectionStop::TimedOut);
            assert_eq!(error.code, ErrorCode::ConnectionFailed, "its server can't be used, whichever read asked");
            assert!(!error.message.contains("cancel"), "{}", error.message);
            // The elapsed time can contain a decimal point. Only the sentence ends with a period and a space.
            let (before, after) = error.message.split_once("within ").unwrap();
            let (elapsed, detail) = after.split_once(". ").unwrap();
            assert!(elapsed.starts_with(|c: char| c.is_ascii_digit()), "{elapsed}");
            (format!("{before}within N. {detail}"), error.hint.unwrap())
        });
        assert_eq!(
            said.each_ref().map(|(message, hint)| (message.as_str(), hint.as_str())),
            [
                (
                    "db.example.com:5432 didn't accept a connection within N. No statement was sent to it.",
                    "Either the server can't be reached, or it is too busy or too full to answer. Check the host, the \
                     port, and any firewall or VPN in between, and whether other applications still get a connection."
                ),
                (
                    "db.example.com:5432 answered, but didn't finish the sign-in within N. No statement was sent to it.",
                    "The server can be reached, so it is probably too busy, or something that it runs for every sign-in \
                     hangs, for example a trigger. Check whether other applications can still sign in."
                ),
            ]
        );
    }
}

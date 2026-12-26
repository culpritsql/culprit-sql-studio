//! How far a new connection got before somebody stopped waiting for it, and with that whether a statement of Culprit
//! can still run on its server.
use culprit_model::{
    Error, ErrorCode, ErrorDetail, error::DatabaseFailure, error_detail::CollectionStop, format, message,
};
use culprit_protocol::{ReadConnectionStage, SourceShutdown};
use std::{
    sync::{
        Arc,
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
    /// The settings of a session and the question who it is are statements, too.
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

/// One new connection. Whoever waits for it has a copy, and still knows how far it got when it is gone.
#[derive(Clone, Debug)]
pub struct Connecting {
    address: Arc<str>,
    began: Instant,
    step: Arc<AtomicU8>,
}

impl Connecting {
    /// `address` is the server that a person would look for, also behind an SSH tunnel.
    pub fn to(address: impl Into<Arc<str>>) -> Self {
        Self { address: address.into(), began: Instant::now(), step: Arc::default() }
    }

    /// Call it before the first byte of this step is sent. A server that sends the login on to another one begins again.
    pub fn reached(&self, step: ConnectionStep) {
        self.step.store(step as u8, Ordering::Release);
    }

    pub fn step(&self) -> ConnectionStep {
        match self.step.load(Ordering::Acquire) {
            0 => ConnectionStep::Connecting,
            1 => ConnectionStep::SigningIn,
            _ => ConnectionStep::SettingUp,
        }
    }

    pub fn may_run(&self) -> bool {
        self.step().may_run()
    }

    pub fn took(&self) -> Duration {
        self.began.elapsed()
    }

    /// What is left on the server if nobody waits for this connection any more. Its socket has to be closed as well, so
    /// that the server can end a login that still waits.
    pub fn shutdown(&self) -> SourceShutdown {
        if self.may_run() { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }

    /// The error of whoever stopped waiting, and why.
    pub fn given_up(&self, stop: CollectionStop) -> Error {
        match (self.step(), stop) {
            (ConnectionStep::SettingUp, _) => CollectionStop::CancellationUnconfirmed.error(),
            (ConnectionStep::Connecting, CollectionStop::TimedOut) => self.no_connection(
                message!("collection.no_connection.unanswered", address = &*self.address, waited = self.waited()),
                message!("collection.no_connection.unanswered_hint"),
            ),
            (ConnectionStep::SigningIn, CollectionStop::TimedOut) => self.no_connection(
                message!("collection.no_connection.signing_in", address = &*self.address, waited = self.waited()),
                message!("collection.no_connection.signing_in_hint"),
            ),
            (ConnectionStep::Connecting | ConnectionStep::SigningIn, stop) => stop.error(),
        }
    }

    fn waited(&self) -> String {
        format::duration(self.took().as_secs_f64() * 1_000.0)
    }

    fn no_connection(&self, message: culprit_model::i18n::Message, hint: culprit_model::i18n::Message) -> Error {
        Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Timeout, None)
            .with_message(message)
            .with_hint(hint)
            .with_detail(ErrorDetail::CollectionStopped(CollectionStop::NoConnection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shutdown_unknown;

    fn stopped_at(step: ConnectionStep, stop: CollectionStop) -> (SourceShutdown, Error) {
        let connecting = Connecting::to("db.example.com:5432");
        connecting.reached(step);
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
        connecting.reached(ConnectionStep::SigningIn);
        connecting.reached(ConnectionStep::Connecting);
        assert_eq!(connecting.step(), ConnectionStep::Connecting);
    }

    #[test]
    fn a_person_reads_which_server_gave_no_connection_and_what_to_look_at() {
        let mut said = [ConnectionStep::Connecting, ConnectionStep::SigningIn].map(|step| {
            let (_, error) = stopped_at(step, CollectionStop::TimedOut);
            assert_eq!(error.code, ErrorCode::ConnectionFailed, "its server can't be used, whichever read asked");
            let waited = format::duration(0.0);
            assert!(!error.message.contains("cancel"), "{}", error.message);
            (error.message.replace(&waited, "0 ms"), error.hint.unwrap())
        });
        for (message, _) in &mut said {
            // The test itself takes a few microseconds.
            let (before, after) = message.split_once("within ").unwrap();
            *message = format!("{before}within N{}", &after[after.find([',', '.']).unwrap()..]);
        }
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

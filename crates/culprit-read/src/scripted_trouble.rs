//! What the scripted server of an engine shares with the test that runs a whole collector against it.
//!
//! The engine's package says what its server answers before, during and after a trouble, and what a person then reads
//! about it. The test knows no engine: it moves the time and compares.

use chrono::{DateTime, Utc};
use culprit_model::{Error, Result};
use culprit_protocol::{
    CollectionSubject,
    connection::{ConnectionAttempt, ConnectionEndpoint, ConnectionTransport},
};
use std::{
    any::Any,
    collections::BTreeSet,
    pin::Pin,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

/// How far the trouble of a server is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// As bad as it can be without being an incident, so one that opens here is a false one.
    BelowTheLimit,
    Lasts,
    Over,
}

pub type ServerTime = DateTime<Utc>;

/// One look at a server.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    pub now: ServerTime,
    pub lasts_from: ServerTime,
    pub over_from: ServerTime,
}

impl Moment {
    pub fn stage(&self) -> Stage {
        if self.now < self.lasts_from {
            Stage::BelowTheLimit
        } else if self.now < self.over_from {
            Stage::Lasts
        } else {
            Stage::Over
        }
    }
}

/// Says at each look what time it is at the server.
pub type Clock = Arc<dyn Fn() -> Moment + Send + Sync>;

/// A kind of incident that only one engine has, and the server that has its trouble.
pub struct Trouble {
    /// As the engine declares it.
    pub kind: &'static str,
    /// The recipe of the read that shows it.
    pub shown_by: &'static str,
    pub subject: CollectionSubject,
    /// What an operator adds to the connection so that this read says more.
    pub options: Vec<(&'static str, String)>,
    pub title: &'static str,
    /// Who is responsible, as a person reads it, or that nobody knows it. If the collector asks about it, words that only
    /// a useful answer brings.
    pub who: &'static [&'static str],
    /// What the server shows about who is responsible and the incident leaves out. Whoever repairs that removes it here.
    pub left_out: Option<&'static str>,
    /// The recipes with which the collector asks about it.
    pub asks: &'static [&'static str],
    /// How long the server is nearly in trouble, how long it has it, and how long it's healthy again. Each has to be long
    /// enough for several reads, and what comes and goes is only over after a quiet time.
    pub stages: [Duration; 3],
    pub start: Box<dyn FnOnce(Clock) -> Starting + Send>,
}

pub type Starting = Pin<Box<dyn Future<Output = Running> + Send>>;

/// It ends when nobody has it any more.
pub struct Running {
    pub port: u16,
    pub unknown: UnknownStatements,
    pub server: Box<dyn Any + Send>,
}

/// The statements that a server refused because nobody has said what it answers to them.
#[derive(Clone, Default)]
pub struct UnknownStatements(Arc<Mutex<BTreeSet<String>>>);

impl UnknownStatements {
    pub fn note(&self, sql: &str) {
        if self.0.lock().unwrap().insert(sql.to_owned()) {
            // The test can already end at the read that failed because of this.
            eprintln!("nobody has said what the server answers to this:\n{sql}");
        }
    }

    pub fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
}

/// Dials a scripted server on this machine, whatever host the connection names.
pub struct Loopback(pub u16);

#[async_trait::async_trait]
impl ConnectionTransport for Loopback {
    async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
        Ok(ConnectionEndpoint {
            address: ([127, 0, 0, 1], self.0).into(),
            attempt: Some(Arc::new(HeldClock::default())),
        })
    }
}

/// Holds the paused clock of a test while a connection is open. Tokio moves such a clock on as soon as every task waits,
/// and it doesn't know that an answer is on its way. The read would then run into its time limit.
pub struct HeldClock(#[expect(dead_code, reason = "its end is what counts")] mpsc::Sender<()>);

impl HeldClock {
    /// In real time. A conversation takes milliseconds, so after this one hangs, and the clock has to end it.
    const LONGEST: Duration = Duration::from_secs(20);
}

impl Default for HeldClock {
    fn default() -> Self {
        let (open, closed) = mpsc::channel::<()>();
        // Tokio's clock waits for every blocking task.
        drop(tokio::task::spawn_blocking(move || closed.recv_timeout(Self::LONGEST)));
        Self(open)
    }
}

impl ConnectionAttempt for HeldClock {
    fn failure(&self) -> Option<Error> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Instant, sleep};

    #[tokio::test(start_paused = true)]
    async fn the_clock_waits_for_an_open_connection_and_goes_on_after_it() {
        let began = Instant::now();
        let held = HeldClock::default();
        let later = tokio::spawn(sleep(Duration::from_secs(60)));
        // Real work on another thread, which says nothing to the clock.
        let (done, answer) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            done.send(()).unwrap();
        });
        answer.await.unwrap();
        assert_eq!(began.elapsed(), Duration::ZERO);
        drop(held);
        later.await.unwrap();
        assert!(began.elapsed() >= Duration::from_secs(60));
    }
}

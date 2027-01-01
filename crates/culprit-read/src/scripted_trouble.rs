//! What the scripted server of an engine shares with the test that runs a whole collector against it.
//!
//! The engine's package says what its server answers before, during and after a trouble, and what a person then reads
//! about it. The test knows no engine: it moves the time and compares.

use chrono::{DateTime, Utc};
use culprit_protocol::CollectionSubject;
use std::{
    any::Any,
    collections::BTreeSet,
    pin::Pin,
    sync::{Arc, Mutex},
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

/// What a server without a trouble has for one read, so that a test can compare what each of the ways to it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Has {
    ItsExample,
    NoRow,
    /// The login may not see what it needs.
    NoRight,
}

/// A kind of incident, and a server of one product that has its trouble.
pub struct Trouble {
    /// As the profile of its engine names it.
    pub product: &'static str,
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
    /// The server's own log, if only its files show the trouble.
    pub log: Option<ScriptedLog>,
}

/// What a server writes to its log, once a minute.
pub struct ScriptedLog {
    /// As a person names the format in the configuration of the collector.
    pub format: &'static str,
    /// The server that writes it, if every other read belongs to one of its databases.
    pub server: Option<CollectionSubject>,
    pub entries: fn(Moment) -> String,
}

pub type Starting = Pin<Box<dyn Future<Output = Running> + Send>>;

/// How the driver of an engine gets to a server that nobody else has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialled {
    /// Its connection says who dials. So the test stands between both, and holds the clock while they talk.
    ByTheTest,
    /// It dials the address of the connection itself. A thread of its own waits for the answer, and the clock for that.
    ByItself,
}

/// It ends when nobody has it any more.
pub struct Running {
    pub port: u16,
    pub dialled: Dialled,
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

//! Where a read was when it ended early. Names and times only: no statement text, no value and no place.
use super::RefusedAnswer;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The parts of a read, in their order.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum ReadStep {
    /// Until there is a connection that is signed in.
    Connect,
    /// Which database this is, what it shows to this login, and how busy it is.
    Describe,
    /// The rows. Each page also begins with a look at the load.
    Page,
    /// Whether it is still the same database after the last page.
    Recheck,
}

/// Which of its time limits a read ran into.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum TimeLimit {
    /// One statement took longer than each of them may.
    Statement,
    /// All of them together took longer than the read may.
    Capture,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct StepTime {
    pub step: ReadStep,
    /// For the pages, all of them together.
    pub elapsed_ms: f64,
}

/// The statement that didn't end well, or whose answer was refused. Times are the client's, each from sending it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct StoppedStatement {
    /// The ID that the read metrics of the same capture give this statement.
    pub template_id: String,
    pub elapsed_ms: f64,
    /// None when no row came: the server hadn't begun to answer.
    pub first_row_ms: Option<f64>,
    /// The shortest statement that this reader finished before, so one round trip takes at most this long.
    pub round_trip_ms: Option<f64>,
}

/// From when until when something was read, or what a read of retained history asked for.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct ReadInterval {
    pub from: String,
    pub until: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct StoppedRead {
    /// None when the provider doesn't say which part was running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub step: Option<ReadStep>,
    /// Which page it was, from 1. With a stream, it is that stream's own page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page: Option<u32>,
    /// The stream that the page belongs to, by the name that the manifest gives its file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub stream: Option<String>,
    /// None when the read didn't ask for history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub interval: Option<ReadInterval>,
    /// None when none was running, or when the provider doesn't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<StoppedStatement>,
    /// None when something else than time ended it, or when the provider doesn't say which limit it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub limit: Option<TimeLimit>,
    /// Set when the server answered, but with something that the reader couldn't use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub refused: Option<RefusedAnswer>,
    /// Whether everything that it sent has ended for certain.
    pub stop_confirmed: bool,
    /// How long each part took that it reached, the one that it stopped in included.
    pub steps: Vec<StepTime>,
}

impl StoppedRead {
    /// A read of which only its end is known.
    pub fn ended() -> Self {
        Self {
            step: None,
            page: None,
            stream: None,
            interval: None,
            statement: None,
            limit: None,
            refused: None,
            stop_confirmed: true,
            steps: vec![],
        }
    }

    /// All that is known when the provider says nothing about its parts.
    pub fn at_limit(limit: TimeLimit) -> Self {
        Self { limit: Some(limit), ..Self::ended() }
    }
}

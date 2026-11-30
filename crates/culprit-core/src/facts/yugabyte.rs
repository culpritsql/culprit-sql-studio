//! YugabyteDB native facts (`YugabyteFact`, `YugabyteOperationalFact`).

use crate::telemetry::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// YugabyteDB records carried on [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum YugabyteFact {
    Termination(Box<YsqlTerminationObservation>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum YugabyteOperationalFact {
    YsqlTermination(Box<YsqlTerminationObservation>),
}

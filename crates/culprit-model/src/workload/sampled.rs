//! What a server saw when it looked at its active sessions again and again.
use super::{
    family::StatementId,
    share::{EarlierHours, HourCompared},
};
use crate::UtcInstant;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const HOUR_SECONDS: u16 = 3_600;

/// How long sessions were active, estimated from samples. It isn't measured time, so nothing adds it to that or ranks
/// the two against each other.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct SampledTime {
    pub estimated_ms: f64,
    /// So many samples are behind the estimate. A few of them say little.
    pub samples: u32,
}

/// An hour in which the sessions of one statement were active for much longer than before.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct SampledHour {
    pub statement: StatementId,
    pub from: UtcInstant,
    /// How much of the hour was watched. The rest is in none of the numbers.
    pub watched_seconds: u16,
    pub own: SampledTime,
    /// Of all statements of the database.
    pub whole: SampledTime,
    /// The amounts are estimates of the same kind, in milliseconds.
    pub earlier: EarlierHours,
}

impl SampledHour {
    pub fn is_valid(&self) -> bool {
        let is_time = |time: &SampledTime| time.estimated_ms.is_finite() && time.estimated_ms >= 0.0;
        is_time(&self.own)
            && is_time(&self.whole)
            && self.own.estimated_ms > 0.0
            && self.own.estimated_ms <= self.whole.estimated_ms
            && self.own.samples <= self.whole.samples
            && (1..=HOUR_SECONDS).contains(&self.watched_seconds)
            && self.earlier.is_valid()
            && self.earlier.compared == HourCompared::Unusual
    }

    /// Of everything that was sampled in the same hour.
    pub fn ratio(&self) -> f64 {
        self.own.estimated_ms / self.whole.estimated_ms
    }

    pub fn is_whole(&self) -> bool {
        self.watched_seconds == HOUR_SECONDS
    }
}

#[cfg(test)]
mod tests;

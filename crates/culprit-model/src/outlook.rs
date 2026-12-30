//! What a check measured of something that can become full, and what it says about the days to come.
use crate::{UtcInstant, cause::CauseSubject};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Why a finding is an early warning. Nobody has to act at once, and it never starts an incident.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum Outlook {
    /// It's full between these times, if it goes on like the days before.
    ReachesLimit { from: UtcInstant, until: UtcInstant, per_day: f64, used: f64, room: f64, watched_days: f64 },
    /// Statements waited for each other for so much of the run time of these hours.
    WaitsForEachOther { waited_ms: f64, elapsed_ms: f64, hours: u16, read: u16 },
    /// The work of these days in a row took far more time than on the same days of the weeks before.
    GrowsEachWeek { elapsed_ms: f64, week_before_ms: f64, days: u16 },
    /// Many sessions waited for the same thing at once in so many of these hours. `of_the_server` means that the thing
    /// doesn't belong to the database alone.
    SameThingAgain { thing: CauseSubject, of_the_server: bool, hours: u16, of: u16, at_once: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum Goes {
    /// It stays as high as it is, such as a sequence or a file with data.
    Up,
    /// It's emptied again and again, such as a log. Only the highest value of each day says something.
    UpAndDown,
}

/// How much of something limited was used when a check looked.
#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct LimitReading {
    pub limit: CauseSubject,
    pub used: f64,
    /// What it can hold.
    pub room: f64,
    pub goes: Goes,
    /// How many days before it's full somebody has to know. The check decides, because more space is quickly added and
    /// another type for a key isn't.
    pub warn_days: u16,
}

impl LimitReading {
    pub fn is_valid(&self) -> bool {
        self.limit.is_valid() && self.used.is_finite() && self.used >= 0.0 && self.room.is_finite() && self.room > 0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reading_says_how_much_of_a_real_limit_is_used() {
        let whole = LimitReading { limit: CauseSubject::Database, used: 0.0, room: 0.5, goes: Goes::Up, warn_days: 7 };
        assert!(whole.is_valid(), "something can be empty");
        let nameless = CauseSubject::Shared { resource: String::new() };
        for broken in [
            LimitReading { limit: nameless, ..whole.clone() },
            LimitReading { used: -1.0, ..whole.clone() },
            LimitReading { used: f64::INFINITY, ..whole.clone() },
            LimitReading { room: 0.0, ..whole.clone() },
            LimitReading { room: f64::INFINITY, ..whole.clone() },
        ] {
            assert!(!broken.is_valid(), "{broken:?}");
        }
    }
}

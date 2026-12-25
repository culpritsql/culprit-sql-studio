//! What a check measured of something that can become full.
use crate::cause::CauseSubject;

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

//! A statement that needed far more of an hour than it usually does.
use super::{
    family::{MAX_FAMILY_MEMBERS, StatementId, WorkExtent},
    share::{EarlierHours, HourCompared, WorkMeasure},
};
use crate::{NativeQueryIdentity, Unit, UtcInstant, derived_diagnosis::CollectedQueryPopulation, ledger::TextRules};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// What the analysis of a capture says about the statements of its hour. The collector keeps it until the incidents of the
/// statements are up to date.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordedHour {
    pub history: CollectedQueryPopulation,
    /// When the hour started.
    pub hour: UtcInstant,
    /// The statements that needed a large part of it, also if that is normal for them.
    pub heavy: Vec<HeavyStatement>,
}

/// What one statement did in one hour, as far as it was a large part of all work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct HeavyStatement {
    pub statement: StatementId,
    /// The rules that made this ID. Under other rules, the same statement can have another ID.
    pub text_rules: TextRules,
    /// When the hour started.
    pub hour: UtcInstant,
    /// Its queries in this hour, the ones with the most time first.
    pub queries: Vec<NativeQueryIdentity>,
    /// The largest part first.
    pub work: Vec<HeavyWork>,
}

/// One kind of time that the statement needed, in whole seconds.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct HeavyWork {
    pub measure: WorkMeasure,
    pub own_seconds: u32,
    /// Of all statements that the source recorded in the same hour.
    pub whole_seconds: u32,
    /// `AtLeast` if the source lost a part of the hour. The two amounts are then those of the rest.
    pub extent: WorkExtent,
    /// The most that it can have needed in one of the hours before, without those of an incident.
    pub highest_before_seconds: u32,
    /// So many of these hours were read as a whole.
    pub hours_read: u16,
    /// When it last needed about as much before this time. `None` if nobody saw that.
    pub last: Option<UtcInstant>,
    /// It's far more than in any of them, enough of them were read to say so, and it's no job on a schedule.
    pub is_unusual: bool,
}

impl HeavyWork {
    pub fn new(measure: WorkMeasure, own_ms: f64, whole_ms: f64, extent: WorkExtent, earlier: EarlierHours) -> Self {
        Self {
            measure,
            own_seconds: seconds(own_ms),
            whole_seconds: seconds(whole_ms),
            extent,
            highest_before_seconds: seconds(earlier.highest),
            hours_read: earlier.read,
            last: earlier.last,
            is_unusual: earlier.compared == HourCompared::Unusual,
        }
    }

    /// 0 to 1.
    pub fn ratio(&self) -> f64 {
        f64::from(self.own_seconds) / f64::from(self.whole_seconds)
    }
}

fn seconds(ms: f64) -> u32 {
    (ms / 1_000.0) as u32
}

impl HeavyStatement {
    pub fn is_valid(&self) -> bool {
        let measures: BTreeSet<_> = self.work.iter().map(|work| work.measure).collect();
        (1..=MAX_FAMILY_MEMBERS).contains(&self.queries.len())
            && self.queries.iter().all(NativeQueryIdentity::is_valid)
            && !self.work.is_empty()
            && measures.len() == self.work.len()
            && self
                .work
                .iter()
                .all(|work| work.measure.unit() == Unit::Ms && (1..=work.whole_seconds).contains(&work.own_seconds))
    }
}

#[cfg(test)]
mod tests;

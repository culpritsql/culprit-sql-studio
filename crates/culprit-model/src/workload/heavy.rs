//! A statement that needed far more of an hour than it usually does.
use super::{
    family::{MAX_FAMILY_MEMBERS, StatementId, WorkExtent},
    share::{EarlierHours, HourCompared, WorkMeasure},
};
use crate::{
    NativeQueryIdentity, Unit, UtcInstant,
    ledger::{LedgerMeasure, TextRules},
    waits::WaitClass,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// What a statement can have so much of in an hour that somebody should look at it. Calls, rows, reads, CPU time, written
/// bytes, planning and time in data files aren't among them. Who waits for the statement notices only its time, and that
/// it failed.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum HeavyMeasure {
    Elapsed,
    Wait {
        class: WaitClass,
    },
    /// They are a part of its own runs, not of those of the database.
    FailedRuns,
}

impl HeavyMeasure {
    /// Every one, each after the one before it.
    pub fn all() -> impl Iterator<Item = Self> {
        let wait = |place: usize| WaitClass::ALL.get(place).map(|&class| Self::Wait { class });
        std::iter::successors(Some(Self::Elapsed), move |before| match before {
            Self::Elapsed => wait(0),
            Self::Wait { class } => {
                let place = WaitClass::ALL.iter().position(|one| one == class)?;
                wait(place + 1).or(Some(Self::FailedRuns))
            }
            Self::FailedRuns => None,
        })
    }

    /// `None` if it's no work.
    pub fn work(self) -> Option<WorkMeasure> {
        match self {
            Self::Elapsed => Some(WorkMeasure::Elapsed),
            Self::Wait { class } => Some(WorkMeasure::Wait { class }),
            Self::FailedRuns => None,
        }
    }

    /// An incident keeps whole numbers: seconds, megabytes or runs. So many milliseconds or bytes are one of them.
    pub fn unit_size(self) -> f64 {
        match self.work().map(WorkMeasure::unit) {
            Some(Unit::Ms) => 1_000.0,
            Some(Unit::Bytes) => 1_048_576.0,
            _ => 1.0,
        }
    }
}

impl From<HeavyMeasure> for LedgerMeasure {
    fn from(measure: HeavyMeasure) -> Self {
        measure.work().map_or(Self::Failures, Self::Work)
    }
}

/// What a statement had of an hour in the end.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FinishedHour {
    pub statement: StatementId,
    pub text_rules: TextRules,
    /// The largest part first.
    pub work: Vec<HeavyWork>,
}

/// What one statement did in one hour, as far as it was a large part of all work. Or how often it failed, as far as that
/// was a large part of its own runs.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct HeavyStatement {
    pub statement: StatementId,
    /// The rules that made this ID. Under other rules, the same statement can have another ID.
    pub text_rules: TextRules,
    /// When the hour started.
    pub hour: UtcInstant,
    /// The part of the hour that had been read by then. `None` if the hour was over.
    pub so_far: Option<ReadPart>,
    /// Its queries in this capture, the ones with the most time first. If it's about failures, only those that failed, and
    /// the one that failed most often first.
    pub queries: Vec<NativeQueryIdentity>,
    /// The largest part first.
    pub work: Vec<HeavyWork>,
}

/// How much of an hour a source has read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ReadPart {
    pub from: UtcInstant,
    pub until: UtcInstant,
    /// Fewer than there are between the two if some of them weren't read.
    pub seconds: u32,
}

/// One kind of time that the statement needed, in whole seconds, or its runs that failed.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct HeavyWork {
    pub measure: HeavyMeasure,
    pub own: u32,
    /// The time of all statements that the source recorded in the same hour, or all runs of this one.
    pub whole: u32,
    /// `AtLeast` if the source lost a part of the hour. The two amounts are then those of the rest.
    pub extent: WorkExtent,
    /// The most that it can have needed in one of the hours before, without those of an incident.
    pub highest_before: u32,
    /// So many of these hours were read as a whole.
    pub hours_read: u16,
    /// When it last needed about as much before this time. `None` if nobody saw that.
    pub last: Option<UtcInstant>,
    /// It's far more than in any of them, enough of them were read to say so, and it's no job on a schedule.
    pub is_unusual: bool,
}

impl HeavyWork {
    /// The amounts are as the ledger has them: milliseconds, bytes or runs.
    pub fn new(measure: HeavyMeasure, own: f64, whole: f64, extent: WorkExtent, earlier: EarlierHours) -> Self {
        let units = |amount: f64| (amount / measure.unit_size()) as u32;
        Self {
            measure,
            own: units(own),
            whole: units(whole),
            extent,
            highest_before: units(earlier.highest),
            hours_read: earlier.read,
            last: earlier.last,
            is_unusual: earlier.compared == HourCompared::Unusual,
        }
    }

    /// 0 to 1.
    pub fn ratio(&self) -> f64 {
        f64::from(self.own) / f64::from(self.whole)
    }
}

impl HeavyStatement {
    pub fn is_valid(&self) -> bool {
        (1..=MAX_FAMILY_MEMBERS).contains(&self.queries.len())
            && self.queries.iter().all(NativeQueryIdentity::is_valid)
            && self.so_far.as_ref().is_none_or(|part| part.is_of(&self.hour))
            && are_valid(&self.work)
    }
}

impl FinishedHour {
    pub fn is_valid(&self) -> bool {
        are_valid(&self.work)
    }
}

impl ReadPart {
    fn is_of(&self, hour: &UtcInstant) -> bool {
        let seconds = |from: &UtcInstant, until: &UtcInstant| (until.datetime() - from.datetime()).num_seconds();
        *hour <= self.from
            && (1..=seconds(&self.from, &self.until)).contains(&i64::from(self.seconds))
            && seconds(hour, &self.until) < 3_600
    }

    /// Some minutes between the first and the last one weren't read.
    pub fn has_gaps(&self) -> bool {
        i64::from(self.seconds) < (self.until.datetime() - self.from.datetime()).num_seconds()
    }
}

fn are_valid(work: &[HeavyWork]) -> bool {
    let measures: BTreeSet<_> = work.iter().map(|work| work.measure).collect();
    !work.is_empty() && measures.len() == work.len() && work.iter().all(|work| (1..=work.whole).contains(&work.own))
}

#[cfg(test)]
mod tests;

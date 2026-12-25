//! From when on the work of one statement is worth an incident, and when that incident is over.
//!
//! The statement that costs most of an hour is always a finding. It's an incident only if that isn't normal for it:
//! every database has a most expensive statement, in every hour.
use super::{Growth, HoursBefore, Ledger, schedule::is_same_schedule};
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerKey, LedgerMeasure, Reading, UtcHour},
    waits::WaitClass,
    workload::{
        family::StatementId,
        heavy::HeavyWork,
        share::{ComparedStatement, EarlierHours, HourCompared, WorkMeasure},
    },
};
use std::{collections::BTreeMap, ops::Range};

/// A tenth of an hour. A statement that needs less than that of one session can't be what an application waits for.
pub const HEAVY_HOUR_MS: f64 = 360_000.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HeavyHour {
    /// Of everything that the database recorded of the same kind in the same hour.
    pub share: f64,
    pub least_ms: f64,
    pub growth: Growth,
    /// How far back the growth is measured.
    pub compared_hours: u16,
    /// So many hours below the share or the time end it.
    pub quiet_hours: usize,
}

/// What one hour of a statement was like. It's a finding in every case.
#[derive(Clone, Debug, PartialEq)]
pub enum HeavyHourState {
    /// It had enough of the hour. Only if that isn't normal for it, it's worth an incident.
    Heavy {
        work: HourOfWork,
        earlier: EarlierHours,
    },
    Light,
    /// The hour, or a part of it, wasn't read. Or it was, but nobody knows whether enough of the work was done by this
    /// statement.
    Unknown,
}

impl HeavyHourState {
    pub fn is_incident(&self) -> bool {
        matches!(self, Self::Heavy { earlier, .. } if earlier.compared == HourCompared::Unusual)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HourOfWork {
    pub own_ms: f64,
    pub whole_ms: f64,
}

/// Calls, rows, reads, CPU time, written bytes, planning and time in data files never open an incident alone. Who waits
/// for the statement notices only its time.
pub fn incident_measures() -> impl Iterator<Item = WorkMeasure> {
    let waits = WaitClass::ALL.iter().filter(|class| !matches!(class, WaitClass::Cpu | WaitClass::Other));
    std::iter::once(WorkMeasure::Elapsed).chain(waits.map(|&class| WorkMeasure::Wait { class }))
}

impl HeavyHour {
    pub const LIMIT: Self = Self {
        share: 0.25,
        least_ms: HEAVY_HOUR_MS,
        growth: Growth { times: 2.0, earlier_hours: 3 },
        compared_hours: 24,
        quiet_hours: 3,
    };

    /// What the ledger has to be opened with to judge an hour.
    pub fn window(self, hour: UtcHour) -> HoursBefore {
        HoursBefore { before: UtcHour(hour.0 + 1), hours: self.compared_hours.saturating_add(1) }
    }

    /// The hour is the last one of the ledger's window.
    pub fn judge(self, ledger: &Ledger, statement: &StatementId, measure: WorkMeasure) -> HeavyHourState {
        let key = own_key(statement, measure);
        let (now, whole) = (last_hour(ledger, &key), last_hour(ledger, &whole_key(measure)));
        let (Some(now), Some(whole)) = (now, whole) else { return HeavyHourState::Unknown };
        let work = match self.weigh(now, whole) {
            Weight::Heavy(work) => work,
            Weight::Light => return HeavyHourState::Light,
            Weight::Unknown => return HeavyHourState::Unknown,
        };
        let earlier = self.earlier(ledger, &key);
        earlier.map_or(HeavyHourState::Unknown, |earlier| HeavyHourState::Heavy { work, earlier })
    }

    /// What the hours before the ledger's last one say about it. A job that runs once a week or once a month is far above
    /// all of these hours, although nobody has to look at it. Only its schedule tells it from a problem that comes back.
    fn earlier(self, ledger: &Ledger, key: &LedgerKey) -> Option<EarlierHours> {
        let mut hours: Vec<_> = ledger.hours(key).collect();
        let (hour, now) = hours.pop()?;
        let mut earlier = self.growth.compare(now, hours.into_iter().map(|(_, reading)| reading))?;
        if earlier.compared != HourCompared::Unusual {
            return Some(earlier);
        }
        let now = now.proven()?;
        let older = ledger.older.get(key).into_iter().flatten();
        let like_it = older.filter(|(_, amount)| self.growth.is_like(now, *amount)).map(|(earlier, _)| *earlier);
        let planned = like_it.clone().filter(|&earlier| is_same_schedule(earlier, hour)).max();
        if planned.is_some() {
            earlier.compared = HourCompared::Scheduled;
        }
        earlier.last = planned.or_else(|| like_it.max()).and_then(UtcHour::start);
        Some(earlier)
    }

    /// Whether so much is normal for the statement. That can be said of every kind of work, also of one that never
    /// opens an incident alone. `None` unless the whole hour was read, which is the last one of the ledger's window.
    pub fn compare(self, ledger: &Ledger, statement: &StatementId, measure: WorkMeasure) -> Option<ComparedStatement> {
        let key = own_key(statement, measure);
        last_hour(ledger, &key).filter(|now| now.is_whole())?;
        let can_open = incident_measures().any(|one| one == measure);
        Some(ComparedStatement {
            statement: statement.clone(),
            measure,
            earlier: self.earlier(ledger, &key)?,
            is_incident: can_open && self.judge(ledger, statement, measure).is_incident(),
        })
    }

    /// Everything that somebody waits for and that the statement needed a large part of in the ledger's last hour, the
    /// largest part first.
    pub(super) fn heavy_work(self, ledger: &Ledger, statement: &StatementId) -> Vec<HeavyWork> {
        let heavy = incident_measures().filter_map(|measure| match self.judge(ledger, statement, measure) {
            HeavyHourState::Heavy { work, earlier } => {
                Some(HeavyWork::new(measure, work.own_ms, work.whole_ms, earlier))
            }
            HeavyHourState::Light | HeavyHourState::Unknown => None,
        });
        let mut heavy: Vec<_> = heavy.collect();
        heavy.sort_by(|one, other| other.ratio().total_cmp(&one.ratio()));
        heavy
    }

    /// The first of the quiet hours that ended an incident with these kinds of work. The work that stays high for days is
    /// still the same incident, although it doesn't grow any more. An hour that nobody read says neither that it goes on
    /// nor that it is over. `hours` starts after the hour that opened it.
    pub(super) fn over_since(
        self,
        ledger: &Ledger,
        statement: &StatementId,
        measures: impl Iterator<Item = WorkMeasure>,
        hours: Range<UtcHour>,
    ) -> Option<UtcHour> {
        let mut weights = BTreeMap::<UtcHour, Vec<Weight>>::new();
        for measure in measures {
            let (own, whole) = (own_key(statement, measure), whole_key(measure));
            let read = ledger.hours(&own).zip(ledger.hours(&whole));
            for ((hour, own), (_, whole)) in read.filter(|((hour, _), _)| hours.contains(hour)) {
                weights.entry(hour).or_default().push(self.weigh(own, whole));
            }
        }
        let mut quiet = Vec::new();
        for (hour, weights) in weights {
            if weights.iter().any(|weight| matches!(weight, Weight::Heavy(_))) {
                quiet.clear();
            } else if weights.iter().all(|weight| matches!(weight, Weight::Light)) {
                quiet.push(hour);
            }
            if quiet.len() >= self.quiet_hours {
                return quiet.first().copied();
            }
        }
        None
    }

    /// Both numbers belong to the same complete hour. A share of a part of an hour can be very different.
    fn weigh(self, own: Reading, whole: Reading) -> Weight {
        let (Some(whole), Reading::Read { least, most, open: false }) = (whole.exact(), own) else {
            return Weight::Unknown;
        };
        let work = |own_ms| HourOfWork { own_ms, whole_ms: whole.size() };
        let is_heavy = |own_ms| own_ms >= self.least_ms && own_ms >= self.share * whole.size();
        match (is_heavy(least.size()), is_heavy(most)) {
            (true, _) => Weight::Heavy(work(least.size())),
            (false, false) => Weight::Light,
            (false, true) => Weight::Unknown,
        }
    }
}

enum Weight {
    Heavy(HourOfWork),
    Light,
    /// Not everything was read, or nobody knows whose a part of the work is.
    Unknown,
}

fn own_key(statement: &StatementId, measure: WorkMeasure) -> LedgerKey {
    LedgerKey {
        subject: CauseSubject::Statement { id: statement.clone() },
        by: None,
        measure: LedgerMeasure::Work(measure),
    }
}

fn whole_key(measure: WorkMeasure) -> LedgerKey {
    LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Work(measure) }
}

fn last_hour(ledger: &Ledger, key: &LedgerKey) -> Option<Reading> {
    ledger.hours(key).next_back().map(|(_, reading)| reading)
}

#[cfg(test)]
mod tests;

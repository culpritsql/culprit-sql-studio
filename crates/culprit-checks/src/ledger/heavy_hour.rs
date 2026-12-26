//! From when on the work of one statement is worth an incident, and when that incident is over.
//!
//! The statement that costs most of an hour is always a finding. It's an incident only if that isn't normal for it:
//! every database has a most expensive statement, in every hour.
use super::{Growth, HoursBefore, Ledger, past::Past};
use culprit_model::{
    cause::CauseSubject,
    ledger::{LedgerKey, LedgerMeasure, Reading, Rest, UtcHour},
    waits::WaitClass,
    workload::{
        family::{StatementId, WorkExtent},
        heavy::HeavyWork,
        share::{ComparedStatement, EarlierHours, HourCompared, WorkMeasure},
    },
};
use std::{collections::BTreeMap, ops::Range};

/// A tenth of an hour. A statement that needs less than that of one session can't be what an application waits for.
pub const HEAVY_HOUR_MS: f64 = culprit_check_kit::incident_limit::HEAVY_HOUR_SECONDS as f64 * 1_000.0;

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
    /// `AtLeast` if a part of the hour is lost. Both amounts are then those of the rest.
    pub extent: WorkExtent,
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
        let work = match self.weigh_last(ledger, statement, measure) {
            Weight::Heavy(work) => work,
            Weight::Light => return HeavyHourState::Light,
            Weight::Unknown => return HeavyHourState::Unknown,
        };
        let earlier = Past::of(self, ledger, &own_key(statement, measure), &whole_key(measure)).earlier();
        earlier.map_or(HeavyHourState::Unknown, |earlier| HeavyHourState::Heavy { work, earlier })
    }

    /// Whether so much is normal for the statement. That can be said of every kind of work, also of one that never
    /// opens an incident alone. `None` unless the whole hour was read, which is the last one of the ledger's window. If a
    /// part of it is lost, only that it's far more is certain.
    pub fn compare(self, ledger: &Ledger, statement: &StatementId, measure: WorkMeasure) -> Option<ComparedStatement> {
        let Reading::Read { rest, .. } = last_hour(ledger, &own_key(statement, measure))? else { return None };
        let earlier = Past::of(self, ledger, &own_key(statement, measure), &whole_key(measure)).earlier()?;
        if rest == Rest::ToCome || (rest == Rest::Lost && earlier.compared != HourCompared::Unusual) {
            return None;
        }
        let can_open = incident_measures().any(|one| one == measure);
        let is_heavy = || matches!(self.weigh_last(ledger, statement, measure), Weight::Heavy(_));
        let is_incident = can_open && earlier.compared == HourCompared::Unusual && is_heavy();
        Some(ComparedStatement { statement: statement.clone(), measure, earlier, over_day: None, is_incident })
    }

    /// Everything that somebody waits for and that the statement needed a large part of in the ledger's last hour, the
    /// largest part first.
    pub(super) fn heavy_work(self, ledger: &Ledger, statement: &StatementId) -> Vec<HeavyWork> {
        let heavy = incident_measures().filter_map(|measure| match self.judge(ledger, statement, measure) {
            HeavyHourState::Heavy { work, earlier } => {
                Some(HeavyWork::new(measure, work.own_ms, work.whole_ms, work.extent, earlier))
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
        let mut quiet = QuietHours::default();
        weights.into_iter().find_map(|(hour, weights)| quiet.are_over(self, hour, &heaviest(weights)))
    }

    fn weigh_last(self, ledger: &Ledger, statement: &StatementId, measure: WorkMeasure) -> Weight {
        let (own, whole) = (last_hour(ledger, &own_key(statement, measure)), last_hour(ledger, &whole_key(measure)));
        own.zip(whole).map_or(Weight::Unknown, |(own, whole)| self.weigh(own, whole))
    }

    /// Both numbers belong to the same hour. A share of a part of an hour can be very different, so nobody judges it as
    /// long as the rest can come. If the rest is lost, what was recorded is enough to call the hour heavy, but never to
    /// call it quiet.
    pub(super) fn weigh(self, own: Reading, whole: Reading) -> Weight {
        let (Reading::Read { least, most, rest }, Reading::Read { least: whole, most: at_most, rest: other_rest }) =
            (own, whole)
        else {
            return Weight::Unknown;
        };
        let (whole_ms, rest) = (whole.size(), rest.max(other_rest));
        if rest == Rest::ToCome || at_most > whole_ms {
            return Weight::Unknown;
        }
        let is_heavy = |own_ms| own_ms >= self.least_ms && own_ms >= self.share * whole_ms;
        let extent = if rest == Rest::Lost { WorkExtent::AtLeast } else { WorkExtent::Exact };
        match (is_heavy(least.size()), is_heavy(most)) {
            (true, _) => Weight::Heavy(HourOfWork { own_ms: least.size(), whole_ms, extent }),
            (false, false) if extent == WorkExtent::Exact => Weight::Light,
            _ => Weight::Unknown,
        }
    }
}

pub(super) enum Weight {
    Heavy(HourOfWork),
    Light,
    /// Not everything was read, or nobody knows whose a part of the work is.
    Unknown,
}

/// One kind of work that is still high is enough, and an hour is only quiet if all of them are known to be low.
fn heaviest(weights: Vec<Weight>) -> Weight {
    let both = |one, other| match (one, other) {
        (Weight::Heavy(work), _) | (_, Weight::Heavy(work)) => Weight::Heavy(work),
        (Weight::Light, Weight::Light) => Weight::Light,
        _ => Weight::Unknown,
    };
    weights.into_iter().reduce(both).unwrap_or(Weight::Unknown)
}

/// The quiet hours of an incident so far. An hour that nobody read neither counts nor starts the count again.
#[derive(Default)]
pub(super) struct QuietHours {
    since: Option<UtcHour>,
    count: usize,
}

impl QuietHours {
    /// The first quiet hour, once there were enough of them. The hours come one after the other.
    pub fn are_over(&mut self, limit: HeavyHour, hour: UtcHour, weight: &Weight) -> Option<UtcHour> {
        match weight {
            Weight::Heavy(_) => *self = Self::default(),
            Weight::Light => {
                self.since.get_or_insert(hour);
                self.count += 1;
            }
            Weight::Unknown => {}
        }
        self.since.filter(|_| self.count >= limit.quiet_hours)
    }
}

pub(super) fn own_key(statement: &StatementId, measure: WorkMeasure) -> LedgerKey {
    LedgerKey {
        subject: CauseSubject::Statement { id: statement.clone() },
        by: None,
        measure: LedgerMeasure::Work(measure),
    }
}

pub(super) fn whole_key(measure: WorkMeasure) -> LedgerKey {
    LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Work(measure) }
}

fn last_hour(ledger: &Ledger, key: &LedgerKey) -> Option<Reading> {
    ledger.hours(key).next_back().map(|(_, reading)| reading)
}

#[cfg(test)]
mod tests;

//! Numbers of earlier hours, so that a rule can compare. The caller saves the pages. How the parts of an hour become one
//! page, what a page proves, and when a number has grown is decided here.
use crate::query_family::{followed::has_text, recorded::TEXT_RULES};
use culprit_model::{
    Digest, Result,
    cause::CauseSubject,
    ledger::{
        Combined, Covered, DayPage, HourPage, HoursOfDay, LedgerKey, LedgerMeasure, LedgerValue, NotRead, OlderDay,
        Reading, Rest, UtcDay, UtcHour,
    },
    workload::family::{FollowedAs, StatementId, WorkExtent},
};
use std::collections::{BTreeMap, BTreeSet};

mod again;
mod compared;
mod contended;
mod crowds;
mod deadlocks;
mod details;
mod growing;
mod growth;
mod heavy_hour;
mod incident;
mod levels;
mod limits;
mod logged;
mod long_run;
mod older;
mod over_day;
mod pages;
mod past;
mod plans;
mod ranked;
mod reading;
mod room;
mod sampled;
mod schedule;
mod seen_run;
mod unread;

pub use compared::{ComparedHour, compare};
pub(crate) use compared::{call_pattern_of, of_window};
pub use crowds::{SeenCrowd, SeenCrowds, hours_for_crowds, see_crowds};
pub use deadlocks::{ReadDeadlock, SeenDeadlocks, hours_for_deadlocks, see_deadlocks, times_until};
pub use details::{come_without_details, first_hour_with_details, forget_details, has_details};
pub use growing::{GROWN_FOR_DAYS, GROWN_TIMES};
pub use growth::Growth;
pub use heavy_hour::{HEAVY_HOUR_MS, HeavyHour, HeavyHourState, HourOfWork};
pub use incident::{
    AfterHour, COMES_BACK_WITHIN, OpenIncident, after_hour, comes_back, hours_to_follow, is_known_beside,
    is_normal_by_now, opening, whole_hour,
};
pub use levels::{levels_before, page_of_levels};
pub use limits::{SeenLimits, hours_for_limits, see_limits};
pub use logged::{not_read_before, whole_report};
pub use long_run::{KNOWN_RUN_LEAST_MS, usual_run};
pub use older::read_earlier;
pub use pages::{Taken, day, take};
pub use plans::{keep_plans, plans_of_day};
pub use ranked::{ReadInterval, hour_of, is_history_of, next_page_of, page_of, scope};
pub use room::{PageSize, Saving, next_saving, subjects, thin};
pub use sampled::{SeenSamples, see_samples};
pub use seen_run::{began_in, scope_of_polls, with_run};
pub use unread::{CountedReads, SavedIndex, count_unread};

/// A day is closed when its hours are older than this many days. Today is one of them.
pub const DAYS_WITH_HOURS: u16 = 11;
/// With those that have hours.
pub const DAYS_KEPT: u16 = 35;

/// The day of an earlier hour is closed, and a closed day doesn't change any more.
pub fn first_open_hour(newest: UtcHour) -> UtcHour {
    UtcHour(newest.in_day().0.earlier(i64::from(DAYS_WITH_HOURS) - 1).0 * 24)
}

/// The hours before a given one, which isn't part of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoursBefore {
    pub before: UtcHour,
    pub hours: u16,
}

impl HoursBefore {
    /// The oldest first.
    pub fn iter(self) -> impl DoubleEndedIterator<Item = UtcHour> {
        (1..=i64::from(self.hours)).rev().map(move |hours| self.before.earlier(hours))
    }
}

/// Where the pages are saved. They come in any order.
pub trait LedgerPages {
    fn hours(&self, scope: &str, hours: HoursBefore) -> Result<Vec<HourPage>>;
    /// The days of which the hours are gone.
    fn days(&self, scope: &str, days: DaysBefore) -> Result<Vec<DayPage>>;
}

/// The days before a given one, which isn't part of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaysBefore {
    pub before: UtcDay,
    pub days: u16,
}

impl DaysBefore {
    /// The oldest first.
    pub fn iter(self) -> impl DoubleEndedIterator<Item = UtcDay> {
        (1..=i64::from(self.days)).rev().map(move |days| self.before.earlier(days))
    }

    pub fn hours(self) -> HoursBefore {
        HoursBefore { before: UtcHour(self.before.0 * 24), hours: self.days.saturating_mul(24) }
    }
}

/// What is known about the hours of one scope.
pub struct Ledger {
    window: HoursBefore,
    /// By source and hour.
    pages: BTreeMap<String, BTreeMap<UtcHour, HourPage>>,
    /// What is known about the hours before the window, if that was read too.
    older: OlderAmounts,
}

/// Only of the source of the window, and since it last started over.
#[derive(Default)]
struct OlderAmounts {
    amounts: BTreeMap<LedgerKey, Vec<(UtcHour, f64)>>,
    /// The hours in which everything without an amount had nothing.
    read: BTreeMap<LedgerMeasure, BTreeSet<UtcHour>>,
    large_so_far: BTreeMap<LedgerKey, BTreeSet<UtcHour>>,
    days: BTreeMap<UtcDay, OlderDay>,
}

impl Ledger {
    pub fn open(saved: &dyn LedgerPages, scope: &str, window: HoursBefore) -> Result<Self> {
        Ok(Self::of(saved.hours(scope, window)?, window))
    }

    /// The pages are all of one scope, and there's one for each source and hour.
    pub fn of(read: impl IntoIterator<Item = HourPage>, window: HoursBefore) -> Self {
        let mut pages = BTreeMap::<String, BTreeMap<UtcHour, HourPage>>::new();
        for page in read {
            pages.entry(page.source.clone()).or_default().insert(page.hour, page);
        }
        Self { window, pages, older: OlderAmounts::default() }
    }

    fn with_older(self, older: OlderAmounts) -> Self {
        Self { older, ..self }
    }

    /// The hours of the window, and before them those that were read earlier, the oldest first. A missing hour is never
    /// left out.
    fn hours_with_older<'a>(&'a self, key: &'a LedgerKey) -> impl Iterator<Item = (UtcHour, Reading)> + 'a {
        let start = self.window.before.earlier(self.window.hours.into());
        let read = self.older.read.get(&key.measure);
        let had: BTreeMap<_, _> = self.older.amounts.get(key).into_iter().flatten().copied().collect();
        let first = read.and_then(BTreeSet::first).map_or(start.0, |first| first.0);
        let older = (first..start.0).map(UtcHour).map(move |hour| {
            let amount = LedgerValue::Sum { amount: had.get(&hour).copied().unwrap_or(0.0), extent: WorkExtent::Exact };
            let is_read = read.is_some_and(|read| read.contains(&hour));
            let reading = match (is_read, had.contains_key(&hour)) {
                (true, _) => Reading::known(amount),
                (false, true) => Reading::at_least(amount),
                (false, false) => Reading::NotRead(NotRead::NoPage),
            };
            (hour, reading)
        });
        older.chain(self.hours(key))
    }

    /// Every hour of the window with what is known about it, the oldest first. A missing hour is never left out.
    pub fn hours<'a>(&'a self, key: &'a LedgerKey) -> impl DoubleEndedIterator<Item = (UtcHour, Reading)> + 'a {
        let sources: Vec<_> = self.pages.values().filter(|pages| measures(pages, key.measure)).collect();
        self.window.iter().map(move |hour| {
            let of_source = |pages: &&BTreeMap<UtcHour, HourPage>| {
                // Numbers from before something started over can't be compared with those after it.
                let current = pages.values().next_back().map(|page| page.epoch.as_str());
                let page = pages.get(&hour).map(|page| reading::Page::of_hour(page, key.measure));
                reading::read(page, current, key)
            };
            (hour, reading::together(sources.iter().map(of_source)))
        })
    }

    /// Whether it had a large part of the hour at some time while that went on.
    fn was_large_in(&self, key: &LedgerKey, hour: UtcHour) -> bool {
        let is_it =
            |page: &HourPage| page.large_so_far.iter().any(|named| page.followed_key(named).as_ref() == Some(key));
        self.older.large_so_far.get(key).is_some_and(|hours| hours.contains(&hour))
            || self.pages.values().filter_map(|pages| pages.get(&hour)).any(is_it)
    }

    /// Which part of an hour the sources of this measure have read. A sum over a part of the hour doesn't say what
    /// the rest was like.
    pub fn covered(&self, measure: LedgerMeasure, hour: UtcHour) -> impl Iterator<Item = (&str, &Covered)> {
        let pages = self.pages.iter().filter_map(move |(source, pages)| Some((source.as_str(), pages.get(&hour)?)));
        pages.filter(move |(_, page)| page.measured.contains(&measure)).map(|(source, page)| (source, &page.covered))
    }

    /// The queries of a statement that ran as often as all its others in this hour.
    pub fn matching_calls(&self, goes_on_as: &StatementId, hour: UtcHour) -> Option<&BTreeMap<Digest, f64>> {
        let is_it = |page: &HourPage, id: &StatementId| page.followed_as(id).is(goes_on_as);
        let mut pages = self.pages.values().filter_map(|pages| pages.get(&hour));
        pages.find_map(|page| page.matching_calls.iter().find(|(id, _)| is_it(page, id)).map(|(_, matching)| matching))
    }

    /// False if the statement ran in this hour and its text was missing.
    pub fn has_text(&self, goes_on_as: &StatementId, hour: UtcHour) -> bool {
        let pages = self.pages.values().filter_map(|pages| pages.get(&hour));
        let mut named = pages.flat_map(HourPage::statements).filter(|(_, followed)| followed.is(goes_on_as));
        named.all(|(id, _)| has_text(&id))
    }

    /// Whether the statements of this hour have the IDs that they would have now.
    pub fn has_current_ids(&self, hour: UtcHour) -> bool {
        let mut pages = self.pages.values().filter_map(|pages| pages.get(&hour));
        pages.all(|page| page.text_rules == Some(TEXT_RULES))
    }

    /// Everything that a source recorded a number for in these hours.
    pub fn keys(&self, measure: LedgerMeasure) -> BTreeSet<&LedgerKey> {
        let pages = self.pages.values().flat_map(BTreeMap::values);
        pages.flat_map(|page| page.entries.keys()).filter(|key| key.measure == measure).collect()
    }

    /// Every statement that a source recorded a number for in these hours, by the ID under which it goes on.
    pub fn statements(&self, measure: LedgerMeasure) -> BTreeSet<StatementId> {
        let pages = self.pages.values().flat_map(BTreeMap::values);
        let named = pages.flat_map(|page| page.entries.keys().map(move |key| (page, key)));
        let statements = named.filter_map(|(page, key)| match &key.subject {
            CauseSubject::Statement { id } if key.measure == measure && key.by.is_none() => Some(page.followed_as(id)),
            _ => None,
        });
        let known = statements.filter_map(|followed| match followed {
            FollowedAs::Statement { id } => Some(id),
            // Nobody knows which of them it was.
            FollowedAs::OneOfSeveral => None,
        });
        known.collect()
    }

    /// The first hour with a page about this measure. Before it, nobody watched.
    pub fn watched_since(&self, measure: LedgerMeasure) -> Option<UtcHour> {
        let watched = |pages: &BTreeMap<UtcHour, HourPage>| {
            pages.values().find(|page| page.measured.contains(&measure)).map(|page| page.hour)
        };
        self.pages.values().filter_map(watched).min()
    }
}

/// What is known about the days of one scope. A day is calculated from its hours for as long as those are saved.
pub struct DailyLedger {
    window: DaysBefore,
    pages: BTreeMap<String, BTreeMap<UtcDay, DayPage>>,
    /// The days of which the hours are still saved. The others are closed and don't change any more.
    open: BTreeSet<UtcDay>,
}

impl DailyLedger {
    pub fn open(saved: &dyn LedgerPages, scope: &str, window: DaysBefore) -> Result<Self> {
        let mut pages = BTreeMap::<String, BTreeMap<UtcDay, DayPage>>::new();
        for page in saved.days(scope, window)? {
            pages.entry(page.source.clone()).or_default().insert(page.day, page);
        }
        let mut hours = BTreeMap::<(String, UtcDay), Vec<HourPage>>::new();
        for page in saved.hours(scope, window.hours())? {
            hours.entry((page.source.clone(), page.hour.in_day().0)).or_default().push(page);
        }
        let mut open = BTreeSet::new();
        for ((source, of_day), hours) in hours {
            if let Some(page) = day(hours) {
                pages.entry(source).or_default().insert(of_day, page);
                open.insert(of_day);
            }
        }
        Ok(Self { window, pages, open })
    }

    /// Every day of the window with the hours that were read as a whole, the oldest first.
    pub fn days<'a>(
        &'a self,
        key: &'a LedgerKey,
    ) -> impl DoubleEndedIterator<Item = (UtcDay, Reading, HoursOfDay)> + 'a {
        let measure = key.measure;
        let sources: Vec<_> = self
            .pages
            .values()
            .filter(move |pages| pages.values().any(|page| page.measured.contains_key(&measure)))
            .collect();
        self.window.iter().map(move |of_day| {
            let missing = if self.open.contains(&of_day) { Rest::ToCome } else { Rest::Lost };
            let of_source = |pages: &&BTreeMap<UtcDay, DayPage>| {
                let current = pages.values().next_back().map(|page| page.epoch.as_str());
                let page = pages.get(&of_day).map(|page| reading::Page::of_day(page, measure, missing));
                reading::read(page, current, key)
            };
            let read = sources.iter().map(|pages| {
                let page = pages
                    .get(&of_day)
                    .filter(|page| pages.values().next_back().is_some_and(|last| last.epoch == page.epoch));
                page.and_then(|page| page.measured.get(&measure)).copied().unwrap_or_default()
            });
            // One source is enough to know a level. Everything else takes all of them.
            let read = match measure.combined() {
                Combined::Level => read.reduce(HoursOfDay::or),
                Combined::Sum | Combined::Highest => read.reduce(HoursOfDay::and),
            };
            (of_day, reading::together(sources.iter().map(of_source)), read.unwrap_or_default())
        })
    }

    /// Everything that a source recorded a number for in these days.
    pub fn keys(&self, measure: LedgerMeasure) -> BTreeSet<&LedgerKey> {
        let pages = self.pages.values().flat_map(BTreeMap::values);
        pages.flat_map(|page| page.entries.keys()).filter(|key| key.measure == measure).collect()
    }
}

fn measures(pages: &BTreeMap<UtcHour, HourPage>, measure: LedgerMeasure) -> bool {
    pages.values().any(|page| page.measured.contains(&measure))
}

#[cfg(test)]
mod tests;

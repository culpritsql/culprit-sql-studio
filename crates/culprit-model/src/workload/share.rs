//! How much of all recorded work one statement has, with both amounts. The percentage alone would hide a large part of
//! very little.
use super::family::{
    FollowedAs, MAX_FAMILY_PERIODS, RecordedPeriod, RecordedWork, StatementFamily, StatementId, WorkExtent,
};
use crate::{NativeQueryIdentity, TelemetryInterval, Unit, UtcInstant, WaitClass, time::ObservationBounds};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// A list of ranked statements never has more than this.
pub const MAX_RANKED_STATEMENTS: usize = 32;

/// One kind of work that a source adds up for each statement.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum WorkMeasure {
    Elapsed,
    Cpu,
    Calls,
    Rows,
    LogicalReads,
    PhysicalReads,
    LogBytes,
    TemporaryBytes,
    Planning,
    Io,
    Wait { class: WaitClass },
}

/// The ways in which a source measures for each statement how much of the storage it needed.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum StorageWork {
    PagesRead,
    LogBytes,
}

/// How much one statement needed of the storage. `listed` is what all listed statements needed together. That's a part of
/// what the storage did, because nobody lists every statement.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct StorageUse {
    pub work: StorageWork,
    pub own: f64,
    pub listed: f64,
}

impl StorageUse {
    pub fn is_valid(&self) -> bool {
        self.own > 0.0 && self.own <= self.listed && self.listed.is_finite()
    }
}

impl WorkMeasure {
    pub const WITHOUT_WAITS: [Self; 10] = [
        Self::Elapsed,
        Self::Cpu,
        Self::Calls,
        Self::Rows,
        Self::LogicalReads,
        Self::PhysicalReads,
        Self::LogBytes,
        Self::TemporaryBytes,
        Self::Planning,
        Self::Io,
    ];

    /// Each kind of wait is a kind of work of its own.
    pub fn all() -> impl Iterator<Item = Self> {
        Self::WITHOUT_WAITS.into_iter().chain(WaitClass::ALL.iter().map(|&class| Self::Wait { class }))
    }

    pub fn unit(self) -> Unit {
        match self {
            Self::Elapsed | Self::Cpu | Self::Planning | Self::Io | Self::Wait { .. } => Unit::Ms,
            Self::LogBytes | Self::TemporaryBytes => Unit::Bytes,
            Self::Calls | Self::Rows | Self::LogicalReads | Self::PhysicalReads => Unit::Count,
        }
    }
}

impl RecordedWork {
    /// `None` when it isn't known. A kind of wait that nobody recorded is zero when all waits are known.
    pub fn amount(&self, measure: WorkMeasure) -> Option<f64> {
        if self.unread.iter().any(|one| one.measure == measure) {
            return None;
        }
        match measure {
            WorkMeasure::Elapsed => self.elapsed_ms,
            WorkMeasure::Cpu => self.cpu_ms,
            WorkMeasure::Calls => Some(self.calls),
            WorkMeasure::Rows => self.totals.rows,
            WorkMeasure::LogicalReads => self.totals.logical_reads,
            WorkMeasure::PhysicalReads => self.totals.physical_reads,
            WorkMeasure::LogBytes => self.totals.log_bytes,
            WorkMeasure::TemporaryBytes => self.totals.temporary_bytes,
            WorkMeasure::Planning => self.totals.planning_ms,
            WorkMeasure::Io => self.totals.io_ms,
            WorkMeasure::Wait { class } => {
                self.totals.waits.as_ref().map(|waits| waits.known_ms.get(&class).copied().unwrap_or(0.0))
            }
        }
    }
}

/// What a share is a part of.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum ShareOf {
    /// What the source recorded for all statements of the application. It isn't all that the server did.
    RecordedStatements,
}

/// What one statement did, and what the whole did. The percentage isn't saved, because it follows from the two.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RecordedShare {
    pub measure: WorkMeasure,
    pub own: f64,
    pub own_extent: WorkExtent,
    pub of: ShareOf,
    pub whole: f64,
    pub whole_extent: WorkExtent,
    /// So many rows aren't in the whole, because they had no number that can be right. The share can be smaller then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub whole_unread: Option<u32>,
    pub from: String,
    pub until: String,
    /// How many of the source's intervals are in both amounts, and how many there are between `from` and `until`.
    pub periods: u32,
    pub expected_periods: u32,
    /// Of the statement itself. `None` where nobody counted them.
    pub calls: Option<f64>,
    /// Other statements called this one, and the source counts its time in theirs too. The shares of such statements
    /// can add up to more than the whole.
    pub also_in_callers: bool,
    /// `None` when nobody compared it with the hours before.
    pub earlier: Option<EarlierHours>,
}

/// How much a statement did in the hours before an hour, as far as Culprit read them.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct EarlierHours {
    pub compared: HourCompared,
    /// It was compared with so many hours before it, and so many of them were read as a whole.
    pub hours: u16,
    pub read: u16,
    /// So many more were left out, because an incident of the statement was open in them.
    pub in_incident: u16,
    /// What was compared with them, if the hour isn't over yet: everything that it has done in it so far.
    pub so_far: Option<f64>,
    /// The most that it can have done in one of the hours that it was compared with.
    pub highest: f64,
    /// When it last did about as much before this time, or when its schedule last did. `None` if nobody saw that.
    pub last: Option<UtcInstant>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum HourCompared {
    /// Far more than in any of them.
    Unusual,
    /// Far more than in any of them, but it did about as much at the same time a few weeks or a month before.
    Scheduled,
    /// Far more than in any of them, but on both days before, it started to do about as much at the same time.
    Daily,
    /// Not far more, or it isn't certain that it was.
    Usual,
    /// Too few of them were read to know what is normal.
    TooFewHours,
}

impl EarlierHours {
    pub fn is_valid(&self) -> bool {
        let is_dated = match self.compared {
            HourCompared::Unusual => true,
            HourCompared::Scheduled | HourCompared::Daily => self.last.is_some(),
            HourCompared::Usual | HourCompared::TooFewHours => self.last.is_none(),
        };
        let amounts = self.so_far.into_iter().chain([self.highest]);
        self.read <= self.hours && amounts.into_iter().all(|amount| amount.is_finite() && amount >= 0.0) && is_dated
    }
}

/// One kind of work of a statement that did a large part of it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ComparedStatement {
    pub statement: StatementId,
    pub measure: WorkMeasure,
    pub earlier: EarlierHours,
    /// Its share of the last day, this hour included. `None` when no other hour of the day was read as a whole.
    pub over_day: Option<RecordedShare>,
    /// It's far more than before, and enough of the hour that somebody has to look at it now.
    pub is_incident: bool,
}

impl ComparedStatement {
    fn is_valid(&self) -> bool {
        self.earlier.is_valid()
            && self.over_day.as_ref().is_none_or(|share| share.measure == self.measure && share.is_valid())
    }
}

/// A listed statement that goes on under another ID than its own.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct FollowedStatement {
    pub statement: StatementId,
    pub followed: FollowedAs,
}

/// How long the statements of a day waited for each other, for example for a lock. Storage and the network make a
/// statement wait too, but nobody else has to finish first.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ContendedTime {
    /// So many hours were looked at, and so many of them were read as a whole.
    pub hours: u16,
    pub read: u16,
    /// Of all statements, in the hours that were read.
    pub elapsed_ms: f64,
    pub waits: Vec<ContendedWait>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct ContendedWait {
    pub class: WaitClass,
    pub waited_ms: f64,
    /// The statement that waited longest. `None` if no listed one did.
    pub longest: Option<LongestWaiter>,
}

/// It isn't the one that made the others wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct LongestWaiter {
    pub statement: StatementId,
    pub waited_ms: f64,
}

impl ContendedTime {
    pub fn waited_ms(&self) -> f64 {
        self.waits.iter().map(|wait| wait.waited_ms).sum()
    }

    /// The part of the run time, or `None` if nothing ran.
    pub fn ratio(&self) -> Option<f64> {
        (self.elapsed_ms > 0.0).then(|| (self.waited_ms() / self.elapsed_ms).min(1.0))
    }

    fn is_valid(&self) -> bool {
        let is_time = |ms: f64| ms.is_finite() && ms >= 0.0;
        let classes: BTreeSet<_> = self.waits.iter().map(|wait| wait.class).collect();
        self.read <= self.hours
            && is_time(self.elapsed_ms)
            && classes.len() == self.waits.len()
            && self.waits.iter().all(|wait| {
                is_time(wait.waited_ms)
                    && wait.longest.as_ref().is_none_or(|one| is_time(one.waited_ms) && one.waited_ms <= wait.waited_ms)
            })
    }
}

/// Work that took far more time on each of the last days than on the same days of the weeks before.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct GrowingWork {
    /// As it's listed. `None` for all statements together.
    pub statement: Option<StatementId>,
    /// The newest first. The first one ends with this hour.
    pub days: Vec<GrownDay>,
    /// `None` if it isn't known for every hour.
    pub calls: Option<CallsCompared>,
}

/// Twenty-four hours. Both times are of the hours that were read as a whole, here and a week before.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct GrownDay {
    pub until: UtcInstant,
    pub read: u16,
    pub elapsed_ms: f64,
    pub week_before_ms: f64,
}

/// In the hours of all the days that were compared.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct CallsCompared {
    pub now: f64,
    pub week_before: f64,
}

impl GrowingWork {
    pub fn elapsed_ms(&self) -> f64 {
        self.days.iter().map(|day| day.elapsed_ms).sum()
    }

    pub fn week_before_ms(&self) -> f64 {
        self.days.iter().map(|day| day.week_before_ms).sum()
    }

    pub fn is_valid(&self) -> bool {
        let is_amount = |amount: f64| amount.is_finite() && amount >= 0.0;
        !self.days.is_empty()
            && self.days.iter().all(|day| {
                (1..=24).contains(&day.read)
                    && day.elapsed_ms.is_finite()
                    && day.week_before_ms > 0.0
                    && day.week_before_ms < day.elapsed_ms
            })
            && self.calls.is_none_or(|calls| is_amount(calls.now) && is_amount(calls.week_before))
    }
}

/// One query of a statement ran as often as all its other queries together, hour after hour. One request may then do
/// the same work twice, but equal counts don't prove it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct CallPattern {
    pub statement: StatementId,
    /// The one that ran as often as all the others.
    pub query: NativeQueryIdentity,
    /// In so many hours, one after the other as far as they were read.
    pub hours: u16,
    /// It ran at least this often in each of them.
    pub calls_per_hour: f64,
}

impl RecordedShare {
    pub fn is_valid(&self) -> bool {
        self.own.is_finite()
            && self.whole.is_finite()
            && (0.0..=self.whole).contains(&self.own)
            && self.whole > 0.0
            && (1..=self.expected_periods).contains(&self.periods)
            && self.whole_unread != Some(0)
            && self.calls.is_none_or(|calls| calls.is_finite() && calls >= 0.0)
            && self.earlier.as_ref().is_none_or(EarlierHours::is_valid)
            && ObservationBounds::new(&self.from, &self.until).is_some_and(|bounds| bounds.has_positive_duration())
    }

    /// 0 to 1.
    pub fn ratio(&self) -> f64 {
        self.own / self.whole
    }

    /// The amount of one run. It says what a share can't: whether each run is slow or there are many.
    pub fn per_call(&self) -> Option<f64> {
        self.calls.filter(|calls| *calls > 0.0).map(|calls| self.own / calls)
    }
}

/// The statements that did most of the work of a period, by each kind of work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RankedStatements {
    /// What the source recorded for all statements of the application, by its own intervals, the oldest first.
    pub whole: Vec<RecordedPeriod>,
    /// The ones with the most time first.
    pub statements: Vec<StatementFamily>,
    pub omitted: Option<OmittedStatements>,
    /// Empty when nobody compared this hour with the hours before.
    pub compared: Vec<ComparedStatement>,
    pub call_patterns: Vec<CallPattern>,
    /// Every other listed statement goes on under its own ID.
    pub followed: Vec<FollowedStatement>,
    /// Of the day that ends with this hour. `None` when nobody compared them.
    pub contended: Option<ContendedTime>,
    /// Empty if nothing grew. `None` when nobody compared the weeks, or as long as too few of them are known.
    pub growing: Option<Vec<GrowingWork>>,
}

/// What was found in one closed interval.
pub struct RecognizedStatements {
    pub ranked: RankedStatements,
    /// Which statement each query is, in the order in which the interval lists them, also for those that aren't ranked.
    /// `None` for a query that nobody can tell from the others.
    pub ids: Vec<Option<StatementId>>,
    /// `None` if nobody ranked them yet.
    pub without_text: Option<StatementsWithoutText>,
}

/// The statements with much of the work of which nobody knows the text. Nobody knows either whether they are the
/// application's, so a report has them only in its sums. But their hash says that they aren't one of the others, and a
/// later hour needs that: otherwise each statement could have done their work too.
#[derive(Clone, Debug, PartialEq)]
pub struct StatementsWithoutText {
    pub statements: Vec<(StatementId, RecordedWork)>,
    /// What [`RankedStatements::omitted`] is without them.
    pub others: Option<OmittedStatements>,
}

/// The statements that aren't listed.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct OmittedStatements {
    pub statements: u32,
    /// Without the ones that other statements called, because the source counts their work in their callers too.
    pub work: RecordedWork,
    /// The part of this work that can belong to a listed statement, because nobody knows whose it is.
    pub unidentified: RecordedWork,
    /// The work of the ones that other statements called. Their callers have it too, so it's no part of the whole.
    pub nested: RecordedWork,
    /// The part of the nested work that can belong to a listed statement.
    pub unidentified_nested: RecordedWork,
    /// The most of each kind that a single one of them can have done.
    pub highest: RecordedWork,
    /// Of these statements, some with the hash of a listed one. A later hour can have the hash alone.
    pub same_hash: Vec<StatementId>,
}

impl OmittedStatements {
    pub fn nothing() -> Self {
        let nothing = RecordedWork::nothing;
        Self {
            statements: 0,
            work: nothing(),
            unidentified: nothing(),
            nested: nothing(),
            unidentified_nested: nothing(),
            highest: nothing(),
            same_hash: Vec::new(),
        }
    }

    /// One more statement, which nobody called.
    pub fn add(&mut self, work: &RecordedWork, identified: bool) {
        self.statements = self.statements.saturating_add(1);
        self.work.add(work);
        self.highest.raise_to(work);
        if !identified {
            self.unidentified.add(work);
        }
    }

    /// One more statement, which others called.
    pub fn add_nested(&mut self, work: &RecordedWork, identified: bool) {
        self.statements = self.statements.saturating_add(1);
        self.nested.add(work);
        self.highest.raise_to(work);
        if !identified {
            self.unidentified_nested.add(work);
        }
    }

    /// One more statement, which can't be a part of a listed one. The source counted apart what it did for others.
    pub fn add_both(&mut self, own: &RecordedWork, nested: &RecordedWork) {
        self.statements = self.statements.saturating_add(1);
        self.work.add(own);
        self.nested.add(nested);
        let mut both = own.clone();
        both.add(nested);
        self.highest.raise_to(&both);
    }

    /// The same statements in another interval, or others. Their number isn't known then.
    pub fn add_work_of(&mut self, other: &Self) {
        self.work.add(&other.work);
        self.unidentified.add(&other.unidentified);
        self.nested.add(&other.nested);
        self.unidentified_nested.add(&other.unidentified_nested);
        self.highest.add(&other.highest);
    }

    /// Whether a single one of them can have done this work at all. If a source forgets to say it, every statement that isn't
    /// listed would seem to have done nothing.
    fn limits(&self, measure: WorkMeasure) -> bool {
        let is_some = |work: &RecordedWork| work.amount(measure).is_some_and(|amount| amount > 0.0);
        let is_unknown = self.highest.amount(measure).is_none();
        is_unknown || is_some(&self.highest) || !(is_some(&self.work) || is_some(&self.nested))
    }

    /// No part of them did more than all of them together. The sums of a ledger are rounded one by one, so only a source
    /// that adds the same numbers in the same order for both can promise that.
    pub fn is_sum_of_parts(&self) -> bool {
        let fits = |part: &RecordedWork, all: &RecordedWork| {
            let known = |measure| Some((part.amount(measure)?, all.amount(measure)?));
            WorkMeasure::all().filter_map(known).all(|(part, all)| part <= all)
                && part.failed_calls.zip(all.failed_calls).is_none_or(|(part, all)| part <= all)
        };
        fits(&self.unidentified, &self.work) && fits(&self.unidentified_nested, &self.nested) && {
            let mut all = self.work.clone();
            all.add(&self.nested);
            fits(&self.highest, &all)
        }
    }

    pub fn is_valid(&self) -> bool {
        let is_part =
            |part: &RecordedWork, all: &RecordedWork| all.is_valid() && part.is_valid() && part.calls <= all.calls;
        self.statements > 0
            && is_part(&self.unidentified, &self.work)
            && is_part(&self.unidentified_nested, &self.nested)
            && self.highest.is_valid()
            && self.highest.calls <= self.work.calls + self.nested.calls
            && WorkMeasure::all().all(|measure| self.limits(measure))
    }
}

impl RankedStatements {
    /// An interval in which no statement of the application ran.
    pub fn without_work(interval: TelemetryInterval) -> Self {
        Self {
            whole: vec![RecordedPeriod::one(interval, RecordedWork::nothing())],
            statements: Vec::new(),
            omitted: None,
            compared: Vec::new(),
            call_patterns: Vec::new(),
            followed: Vec::new(),
            contended: None,
            growing: None,
        }
    }

    /// `None` when nobody did such work, or when the amount of the statement isn't known. If only some rows of the others
    /// have no number, the whole is what the rest adds up to.
    pub fn share(&self, statement: &StatementFamily, measure: WorkMeasure) -> Option<RecordedShare> {
        let (first, last) = (self.whole.first()?, self.whole.last()?);
        let mut whole = RecordedWork::nothing();
        self.whole.iter().for_each(|period| whole.add(&period.work));
        let own = statement.work();
        let of_all = whole.at_least(measure)?;
        let share = RecordedShare {
            measure,
            own: own.amount(measure)?,
            own_extent: own.extent,
            of: ShareOf::RecordedStatements,
            whole: of_all.known,
            whole_extent: whole.extent,
            whole_unread: Some(of_all.rows).filter(|rows| *rows > 0),
            from: first.interval.from.clone(),
            until: last.interval.until.clone(),
            periods: self.whole.iter().map(|period| period.intervals).sum(),
            expected_periods: self.expected_periods()?,
            calls: Some(own.calls),
            also_in_callers: statement.also_in_callers,
            earlier: self
                .comparison(statement, measure)
                .map(|compared| compared.earlier.clone())
                // If a part of the comparison is missing, the share is still right.
                .filter(EarlierHours::is_valid),
        };
        share.is_valid().then_some(share)
    }

    fn comparison(&self, statement: &StatementFamily, measure: WorkMeasure) -> Option<&ComparedStatement> {
        self.compared.iter().find(|compared| compared.statement == statement.id && compared.measure == measure)
    }

    /// The share of the last day that ends with this hour. No hour of it says that alone.
    pub fn share_over_day(&self, statement: &StatementFamily, measure: WorkMeasure) -> Option<&RecordedShare> {
        self.comparison(statement, measure)?.over_day.as_ref().filter(|share| share.is_valid())
    }

    /// Whether this kind of work was measured for every listed statement and for all of them together.
    pub fn knows(&self, measure: WorkMeasure) -> bool {
        let listed = self.statements.iter().flat_map(StatementFamily::periods);
        self.whole.iter().chain(listed).all(|period| period.work.amount(measure).is_some())
    }

    pub fn followed_as(&self, statement: &StatementId) -> FollowedAs {
        let other = self.followed.iter().find(|one| one.statement == *statement).map(|one| one.followed.clone());
        other.unwrap_or_else(|| FollowedAs::Statement { id: statement.clone() })
    }

    pub fn call_pattern(&self, statement: &StatementFamily) -> Option<&CallPattern> {
        self.call_patterns.iter().find(|pattern| pattern.statement == statement.id)
    }

    fn is_of_listed(&self, pattern: &CallPattern) -> bool {
        let same = self.statements.iter().filter(|statement| statement.id == pattern.statement);
        pattern.hours > 0
            && pattern.calls_per_hour.is_finite()
            && pattern.calls_per_hour > 0.0
            && same.flat_map(|statement| &statement.members).any(|member| member.query == pattern.query)
    }

    /// How many of the source's intervals there are from the first to the last one, with those that are missing between
    /// two periods.
    fn expected_periods(&self) -> Option<u32> {
        let seconds = |from: &str, until: &str| Some(ObservationBounds::new(from, until)?.duration()?.as_secs_f64());
        let mut expected: f64 = self.whole.iter().map(|period| f64::from(period.intervals)).sum();
        for (one, next) in self.whole.iter().zip(self.whole.iter().skip(1)) {
            let length = seconds(&one.interval.from, &one.interval.until)? / f64::from(one.intervals);
            let gap = seconds(&one.interval.until, &next.interval.from)?;
            if gap > 0.0 {
                expected += (gap / length).round();
            }
        }
        expected.is_finite().then_some(expected as u32)
    }

    pub fn is_valid(&self) -> bool {
        let intervals: BTreeSet<_> = self.whole.iter().map(|period| &period.interval.native_id).collect();
        let listed: BTreeSet<_> = self.statements.iter().map(|statement| &statement.id).collect();
        let compared: BTreeSet<_> = self.compared.iter().map(|one| (&one.statement, one.measure)).collect();
        (1..=MAX_FAMILY_PERIODS).contains(&self.whole.len())
            && intervals.len() == self.whole.len()
            && self.whole.iter().all(RecordedPeriod::is_valid)
            && self.statements.len() <= MAX_RANKED_STATEMENTS
            && self.statements.iter().all(|statement| {
                statement.is_valid() && statement.periods().all(|period| intervals.contains(&period.interval.native_id))
            })
            && self.omitted.as_ref().is_none_or(|rest| {
                rest.is_valid() && rest.same_hash.iter().all(|statement| !listed.contains(statement))
            })
            && compared.len() == self.compared.len()
            && self.compared.iter().all(|one| listed.contains(&one.statement) && one.is_valid())
            && self.call_patterns.iter().all(|pattern| self.is_of_listed(pattern))
            && self.followed.iter().all(|one| listed.contains(&one.statement) && !one.followed.is(&one.statement))
            && self.contended.as_ref().is_none_or(ContendedTime::is_valid)
            && self.growing.iter().flatten().all(|work| {
                work.is_valid() && work.statement.as_ref().is_none_or(|statement| listed.contains(statement))
            })
    }
}

#[cfg(test)]
mod tests;

//! Numbers of earlier hours, so that a rule can compare. There are no texts of statements here.
use crate::{
    Digest, Result, UtcInstant,
    cause::CauseSubject,
    error::Error,
    t,
    workload::{
        family::{FollowedAs, StatementId, WorkExtent},
        heavy::ReadPart,
        share::WorkMeasure,
    },
};
use chrono::{DateTime, Datelike, Months, NaiveTime};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
use ts_rs::TS;

/// An hour of UTC, counted from 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UtcHour(pub i64);

impl UtcHour {
    pub fn containing(at: &UtcInstant) -> Self {
        Self(at.datetime().timestamp().div_euclid(3600))
    }

    /// The first one that has no time before this.
    pub fn starting_from(at: &UtcInstant) -> Self {
        let hour = Self::containing(at);
        if hour.start().as_ref() == Some(at) { hour } else { hour.earlier(-1) }
    }

    /// `None` outside the years that can be written as a time.
    pub fn start(self) -> Option<UtcInstant> {
        self.second(0)
    }

    /// In which second of this hour that was. A time outside of it gives the first or the last one.
    pub fn second_of(self, at: &UtcInstant) -> u16 {
        at.datetime().timestamp().saturating_sub(self.0.saturating_mul(3600)).clamp(0, 3_599) as u16
    }

    /// A time in this hour, or its end.
    fn second(self, second: u16) -> Option<UtcInstant> {
        let seconds = self.0.checked_mul(3600)?.checked_add(second.into())?;
        UtcInstant::from_datetime(chrono::DateTime::from_timestamp(seconds, 0)?).ok()
    }

    /// When the next one starts.
    pub fn end(self) -> Option<UtcInstant> {
        Self(self.0.checked_add(1)?).start()
    }

    pub fn earlier(self, hours: i64) -> Self {
        Self(self.0 - hours)
    }

    /// The hours of its month of UTC.
    pub fn month(self) -> Option<Range<Self>> {
        let day = DateTime::from_timestamp(self.0.checked_mul(3600)?, 0)?.date_naive();
        let first = day.with_day(1)?;
        let next = first.checked_add_months(Months::new(1))?;
        let [from, until] =
            [first, next].map(|day| Self(day.and_time(NaiveTime::MIN).and_utc().timestamp().div_euclid(3600)));
        Some(from..until)
    }

    /// The day of UTC and the hour in it.
    pub fn in_day(self) -> (UtcDay, u32) {
        (UtcDay(self.0.div_euclid(24)), self.0.rem_euclid(24) as u32)
    }
}

/// A day of UTC, counted from 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UtcDay(pub i64);

impl UtcDay {
    pub fn earlier(self, days: i64) -> Self {
        Self(self.0 - days)
    }

    pub fn hours(self) -> impl DoubleEndedIterator<Item = UtcHour> {
        (0..24).map(move |hour| UtcHour(self.0 * 24 + hour))
    }
}

/// Hours of one day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoursOfDay(u32);

impl HoursOfDay {
    pub const ALL: Self = Self(0xFF_FFFF);

    /// One bit for each hour, the first hour in the lowest one.
    pub fn from_bits(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    pub fn bits(self) -> u32 {
        self.0
    }

    pub fn insert(&mut self, hour: u32) {
        self.0 |= (1 << hour) & Self::ALL.0;
    }

    pub fn contains(self, hour: u32) -> bool {
        self.0 >> hour & 1 == 1
    }

    pub fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// The hours that are in both.
    pub fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The hours that are in one of them.
    pub fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Which seconds of an hour a source has read. The parts are in order and don't touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Covered(Vec<(u16, u16)>);

impl Covered {
    const HOUR: u16 = 3600;

    pub fn whole() -> Self {
        Self(vec![(0, Self::HOUR)])
    }

    /// From one second of the hour until another one, which isn't part of it.
    pub fn part(from: u16, until: u16) -> Result<Self> {
        if from >= until || until > Self::HOUR {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Ok(Self(vec![(from, until)]))
    }

    pub fn parts(&self) -> &[(u16, u16)] {
        &self.0
    }

    pub fn is_whole(&self) -> bool {
        self.0 == [(0, Self::HOUR)]
    }

    /// `None` if it's the whole hour, or nothing of it.
    pub fn part_of(&self, hour: UtcHour) -> Option<ReadPart> {
        let ((from, _), (_, until)) = self.0.first().zip(self.0.last()).filter(|_| !self.is_whole())?;
        let seconds = self.0.iter().map(|(from, until)| u32::from(until - from)).sum();
        Some(ReadPart { from: hour.second(*from)?, until: hour.second(*until)?, seconds })
    }

    /// The last second was read. A part before that can still be missing.
    pub fn reaches_the_end(&self) -> bool {
        self.0.last().is_some_and(|&(_, until)| until == Self::HOUR)
    }

    pub fn contains(&self, other: &Self) -> bool {
        other.0.iter().all(|&(from, until)| self.0.iter().any(|&(start, end)| start <= from && until <= end))
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.0.iter().any(|&(start, end)| other.0.iter().any(|&(from, until)| from < end && start < until))
    }

    pub fn add(&mut self, other: &Self) {
        let mut all: Vec<_> = self.0.iter().chain(&other.0).copied().collect();
        all.sort_unstable();
        self.0.clear();
        for (from, until) in all {
            match self.0.last_mut() {
                Some((_, end)) if from <= *end => *end = until.max(*end),
                _ => self.0.push((from, until)),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LedgerMeasure {
    Work(WorkMeasure),
    /// Runs or connections that failed.
    Failures,
    /// The longest run that ended normally, in milliseconds.
    LongestRun,
    /// The sessions that waited for it at one moment.
    WaitingAtOnce,
    /// How much of something limited is used.
    Used,
    /// How long somebody measured how much of a limit is used.
    SecondsRead,
    /// Of those, the seconds close to the limit and the seconds that reached it. Without `SecondsRead` for the same
    /// limit, nobody knows.
    SecondsNearLimit,
    SecondsAtLimit,
    /// How long sessions were active, in milliseconds, estimated from samples. It's never added to measured time.
    ActiveEstimate,
    /// The samples behind the estimate.
    ActiveSamples,
    /// For how many minutes the reads of an index were counted and there were none. For the database as a whole, how long
    /// its counters had counted by then.
    UnreadMinutes,
    /// How often an index was read since the counters started. Saved where each member of a cluster counts for itself.
    IndexReads,
    /// How often an index was written since the counters started. Saved for a clustered index, which every write to its table
    /// changes, where nobody says whether an index is a new one.
    IndexWrites,
}

/// How the numbers of two parts of an hour become one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Combined {
    Sum,
    Highest,
    Level,
}

impl From<WorkMeasure> for LedgerMeasure {
    fn from(measure: WorkMeasure) -> Self {
        Self::Work(measure)
    }
}

impl LedgerMeasure {
    pub fn combined(self) -> Combined {
        match self {
            Self::Work(_)
            | Self::Failures
            | Self::SecondsRead
            | Self::SecondsNearLimit
            | Self::SecondsAtLimit
            | Self::ActiveEstimate
            | Self::ActiveSamples => Combined::Sum,
            Self::LongestRun | Self::WaitingAtOnce | Self::UnreadMinutes | Self::IndexReads | Self::IndexWrites => {
                Combined::Highest
            }
            Self::Used => Combined::Level,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerValue {
    Sum {
        amount: f64,
        extent: WorkExtent,
    },
    Highest {
        value: f64,
    },
    /// It goes up and down, or towards its limit.
    Level {
        first: f64,
        last: f64,
        lowest: f64,
        highest: f64,
        limit: Option<f64>,
    },
}

impl LedgerValue {
    pub fn combined(self) -> Combined {
        match self {
            Self::Sum { .. } => Combined::Sum,
            Self::Highest { .. } => Combined::Highest,
            Self::Level { .. } => Combined::Level,
        }
    }

    /// What a rule compares with a limit: the sum, or the highest value.
    pub fn size(self) -> f64 {
        match self {
            Self::Sum { amount, .. } => amount,
            Self::Highest { value } => value,
            Self::Level { highest, .. } => highest,
        }
    }

    /// The source can have had more than it still says.
    pub fn is_at_least(self) -> bool {
        matches!(self, Self::Sum { extent: WorkExtent::AtLeast, .. })
    }

    fn is_valid(self) -> bool {
        match self {
            Self::Sum { amount: value, .. } | Self::Highest { value } => value.is_finite() && value >= 0.0,
            Self::Level { first, last, lowest, highest, limit } => {
                let known = [first, last, lowest, highest].into_iter().chain(limit).all(f64::is_finite);
                known && lowest <= first.min(last) && first.max(last) <= highest
            }
        }
    }
}

/// `by` names one of those who caused the number of the subject. Its number is a part of the subject's own and never
/// comes on top of it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LedgerKey {
    pub subject: CauseSubject,
    pub by: Option<CauseSubject>,
    pub measure: LedgerMeasure,
}

impl LedgerKey {
    /// A day also keeps when it had most of such a number.
    pub fn has_busiest_hours(&self) -> bool {
        self.by.is_none() && self.measure.combined() == Combined::Sum
    }

    /// How often a statement ran.
    pub fn calls_of(id: StatementId) -> Self {
        Self { subject: CauseSubject::Statement { id }, by: None, measure: LedgerMeasure::Work(WorkMeasure::Calls) }
    }
}

/// What one sample of a history says about the limits of a database, a pool or a server.
#[derive(Clone, Debug, PartialEq)]
pub struct LimitsInUse {
    /// How large the limits were. What was measured with other ones says nothing about these.
    pub size: String,
    /// How many seconds the sample is an average of. `None` if the source doesn't say.
    pub seconds: Option<u32>,
    /// The share of each limit that was used, in percent. A finding about a limit has its name as the key.
    pub used: Vec<(CauseSubject, f64)>,
}

/// What there was no room for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LeftOut {
    pub subjects: u32,
    /// `AtLeast` if nobody knows all that they had. It can then be zero.
    pub value: LedgerValue,
    /// The most that a single one of them can have had, as far as that is known.
    pub highest: f64,
    /// The part of the value that can belong to a listed statement, because nobody knows whose it is.
    pub unidentified: LedgerValue,
}

impl LeftOut {
    /// As much as one that isn't listed can have had. It can be the largest one, and those without a name can be parts of
    /// it.
    pub fn most_of_one(&self) -> f64 {
        (self.highest + self.unidentified.size()).min(self.value.size())
    }

    fn is_valid(&self) -> bool {
        let all = 0.0..=self.value.size();
        self.subjects > 0
            && self.value.is_valid()
            && self.unidentified.is_valid()
            && self.unidentified.combined() == self.value.combined()
            && [self.highest, self.unidentified.size()].iter().all(|part| all.contains(part))
    }
}

/// Which rules made the digests of the texts. Other rules can give the same text another digest, and its statement
/// another ID.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct TextRules {
    /// How values are taken out of a text.
    pub redaction: u32,
    /// What else is no difference between two texts, such as a comment.
    pub comparison: u32,
}

/// How one plan of a query ran in an hour.
#[derive(Clone, Debug, PartialEq)]
pub struct PlanInHour {
    /// How the server's own commands name the plan.
    pub native_id: String,
    pub runs: f64,
    pub elapsed_ms: f64,
    pub cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    /// When its first and its last run ended, to the millisecond.
    pub first: UtcInstant,
    pub last: UtcInstant,
    /// `None` if nobody knows it.
    pub is_forced: Option<bool>,
}

impl PlanInHour {
    fn is_valid(&self) -> bool {
        let amounts = [Some(self.elapsed_ms), self.cpu_ms, self.logical_reads];
        !self.native_id.is_empty()
            && self.runs.is_finite()
            && self.runs > 0.0
            && amounts.into_iter().flatten().all(|amount| amount.is_finite() && amount >= 0.0)
            && self.first <= self.last
    }
}

/// Names a query in every hour of its source. The ID that a query has in the analysis of one hour can't do that, because it
/// also names the hour.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LastingQueryId(pub Digest);

/// By the ID that each query has in the analysis of one hour.
pub type LastingQueryIds = BTreeMap<String, LastingQueryId>;

/// The plans of each query. A plan has the ID of its definition, which stays the same from hour to hour.
pub type PlansOfQueries = BTreeMap<LastingQueryId, BTreeMap<Digest, PlanInHour>>;

/// Something that was over as soon as it happened, such as a deadlock.
#[derive(Clone, Debug, PartialEq)]
pub struct SeenEvent {
    pub at: UtcInstant,
    /// The ID of the incident that tells it, if one does.
    pub incident: Option<Digest>,
}

/// By what each event is about, and then by a name that it has in every record of it.
pub type SeenEvents = BTreeMap<CauseSubject, BTreeMap<Digest, SeenEvent>>;

/// What one source read about one hour.
#[derive(Clone, Debug, PartialEq)]
pub struct HourPage {
    /// The telemetry ID of the database or the shared resource.
    pub scope: String,
    pub source: String,
    pub hour: UtcHour,
    /// Numbers of two epochs don't add up, because something started over in between.
    pub epoch: String,
    /// Of the statements that it names. `None` if its parts have different ones.
    pub text_rules: Option<TextRules>,
    pub read_at: UtcInstant,
    /// Of the evidence that the numbers come from. The same evidence never counts twice.
    pub input: Digest,
    pub covered: Covered,
    /// A part of the hour isn't in the numbers, and never will be: it came twice with different borders, or its source
    /// may have begun late.
    pub skipped: bool,
    pub measured: BTreeSet<LedgerMeasure>,
    pub entries: BTreeMap<LedgerKey, LedgerValue>,
    /// Only of subjects as a whole. What's left out of those who caused a number is the rest of that number.
    pub left_out: BTreeMap<LedgerMeasure, LeftOut>,
    /// Sums whose subject isn't in every part of the hour. A part without it can have left it out.
    pub partly_listed: BTreeSet<LedgerKey>,
    /// What had a large part of the hour at some time while it went on, even if it hadn't in the end.
    pub large_so_far: BTreeSet<LedgerKey>,
    /// For a statement with several queries, the ones that ran as often as all the others together, and how often. A
    /// query is named by [`crate::NativeQueryIdentity::digest`].
    pub matching_calls: BTreeMap<StatementId, BTreeMap<Digest, f64>>,
    /// All plans of the queries that took a part of the hour worth keeping. After a day, only those stay that another plan
    /// of their query has replaced.
    pub plans: PlansOfQueries,
    /// The statements that go on under another ID than their own, and those that have no number here.
    pub followed: BTreeMap<StatementId, FollowedAs>,
    /// Each one counts, and none of them twice, however often somebody reads of it. After a day, they go.
    pub events: SeenEvents,
}

impl HourPage {
    /// Every statement that this hour names, and how it goes on.
    pub fn statements(&self) -> BTreeMap<StatementId, FollowedAs> {
        statements(&self.entries, &self.followed)
    }

    /// Keeps of these what the numbers don't say already.
    pub fn follow(&mut self, followed: BTreeMap<StatementId, FollowedAs>) {
        self.followed = unsaid(&self.entries, followed);
    }

    pub fn followed_as(&self, id: &StatementId) -> FollowedAs {
        self.followed.get(id).cloned().unwrap_or_else(|| FollowedAs::Statement { id: id.clone() })
    }

    /// The number with the ID under which its statement goes on. `None` if it can be a number of several statements.
    pub fn followed_key(&self, key: &LedgerKey) -> Option<LedgerKey> {
        let by = match &key.by {
            Some(by) => Some(self.followed_subject(by)?),
            None => None,
        };
        Some(LedgerKey { subject: self.followed_subject(&key.subject)?, by, measure: key.measure })
    }

    fn followed_subject(&self, subject: &CauseSubject) -> Option<CauseSubject> {
        let goes_on = |id: &StatementId| match self.followed_as(id) {
            FollowedAs::Statement { id } => Some(id),
            FollowedAs::OneOfSeveral => None,
        };
        Some(match subject {
            CauseSubject::Statement { id } => CauseSubject::Statement { id: goes_on(id)? },
            CauseSubject::Error { code, statement: Some(id) } => {
                CauseSubject::Error { code: code.clone(), statement: Some(goes_on(id)?) }
            }
            other => other.clone(),
        })
    }

    /// Nothing about this hour is missing.
    pub fn is_whole(&self) -> bool {
        self.rest() == Rest::Nothing
    }

    /// The source has read its last second. A part before that can still be missing.
    pub fn is_over(&self) -> bool {
        self.covered.reaches_the_end()
    }

    /// Once the whole hour is covered, no later read brings what was skipped.
    pub fn rest(&self) -> Rest {
        match (self.covered.is_whole(), self.skipped) {
            (true, false) => Rest::Nothing,
            (true, true) => Rest::Lost,
            (false, _) => Rest::ToCome,
        }
    }

    pub fn is_valid(&self) -> bool {
        let fits = |measure: &LedgerMeasure, value: &LedgerValue| {
            self.measured.contains(measure) && measure.combined() == value.combined() && value.is_valid()
        };
        let is_sum = |key: &LedgerKey| {
            key.by.is_none() && key.measure.combined() == Combined::Sum && self.entries.contains_key(key)
        };
        [&self.scope, &self.source, &self.epoch].into_iter().all(|name| !name.is_empty())
            && !self.covered.parts().is_empty()
            && self.entries.iter().all(|(key, value)| {
                fits(&key.measure, value)
                    && key.subject.is_valid()
                    && key.by.as_ref().is_none_or(|by| {
                        by.is_valid() && self.entries.contains_key(&LedgerKey { by: None, ..key.clone() })
                    })
            })
            && self.left_out.iter().all(|(measure, left)| left.is_valid() && fits(measure, &left.value))
            && self.partly_listed.iter().all(|key| is_sum(key) && self.left_out.contains_key(&key.measure))
            && self.large_so_far.iter().all(is_sum)
            && self.matching_calls.iter().all(|(id, queries)| {
                let calls = self.entries.get(&LedgerKey::calls_of(id.clone())).map(|calls| calls.size());
                !queries.is_empty() && queries.values().all(|&own| calls.is_some_and(|all| (0.0..=all).contains(&own)))
            })
            && self.plans.values().all(|plans| !plans.is_empty() && plans.values().all(PlanInHour::is_valid))
            && unsaid(&self.entries, self.followed.clone()) == self.followed
            // Who reads of an event again would add a sum to itself.
            && (self.events.is_empty() || self.measured.iter().all(|measure| measure.combined() == Combined::Highest))
            && self.events.iter().all(|(subject, events)| {
                !events.is_empty()
                    && self.entries.keys().any(|key| key.subject == *subject)
                    && events.values().all(|event| UtcHour::containing(&event.at) == self.hour)
            })
    }
}

/// What one source read about one day. It's made from the pages of its hours and stays when those are gone.
#[derive(Clone, Debug, PartialEq)]
pub struct DayPage {
    pub scope: String,
    pub source: String,
    pub day: UtcDay,
    /// The last one of the day. Hours from before something started over aren't in the numbers.
    pub epoch: String,
    pub text_rules: Option<TextRules>,
    /// The hours that were read as a whole. A measure without any was read in parts only.
    pub measured: BTreeMap<LedgerMeasure, HoursOfDay>,
    /// A statement has the ID under which it goes on.
    pub entries: BTreeMap<LedgerKey, LedgerValue>,
    /// Of each entry that [has them](LedgerKey::has_busiest_hours).
    pub busiest: BTreeMap<LedgerKey, BusiestHours>,
    pub left_out: BTreeMap<LedgerMeasure, LeftOut>,
    /// How the last hour that named a statement followed it, if the entries don't say that.
    pub followed: BTreeMap<StatementId, FollowedAs>,
}

impl DayPage {
    /// Every statement that this day names, and how it goes on.
    pub fn statements(&self) -> BTreeMap<StatementId, FollowedAs> {
        statements(&self.entries, &self.followed)
    }

    /// Keeps of these what the numbers don't say already.
    pub fn follow(&mut self, followed: BTreeMap<StatementId, FollowedAs>) {
        self.followed = unsaid(&self.entries, followed);
    }
}

/// Without anything else said, a statement with a number goes on under its own ID.
fn statements(
    entries: &BTreeMap<LedgerKey, LedgerValue>,
    followed: &BTreeMap<StatementId, FollowedAs>,
) -> BTreeMap<StatementId, FollowedAs> {
    let named = with_number(entries).into_iter();
    let mut all: BTreeMap<_, _> = named.map(|id| (id.clone(), FollowedAs::Statement { id: id.clone() })).collect();
    all.extend(followed.clone());
    all
}

fn unsaid(
    entries: &BTreeMap<LedgerKey, LedgerValue>,
    mut followed: BTreeMap<StatementId, FollowedAs>,
) -> BTreeMap<StatementId, FollowedAs> {
    let named = with_number(entries);
    followed.retain(|id, followed| !followed.is(id) || !named.contains(id));
    followed
}

fn with_number(entries: &BTreeMap<LedgerKey, LedgerValue>) -> BTreeSet<&StatementId> {
    let subjects = entries.keys().map(|key| &key.subject);
    subjects
        .filter_map(|subject| match subject {
            CauseSubject::Statement { id } => Some(id),
            _ => None,
        })
        .collect()
}

/// When a day had most of something.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BusiestHours {
    /// The highest hour had at least this much.
    pub amount: f64,
    /// The highest hour and every other one with about as much.
    pub hours: HoursOfDay,
}

/// What is saved of the time before an hour, also of other histories of its database.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EarlierPages {
    /// The hours that it's compared with one by one. Its own hour can be one of them, if a part of it was read before.
    pub hours: Vec<HourPage>,
    /// The weeks before them.
    pub older: Vec<OlderHours>,
    /// The days of which the hours are gone, for what one source reads for weeks.
    pub days: Vec<DayPage>,
}

/// What a source read since it last started over: how much each hour had at least.
#[derive(Clone, Debug, PartialEq)]
pub struct OlderHours {
    pub scope: String,
    pub source: String,
    pub epoch: String,
    /// A statement has the ID under which it goes on.
    pub amounts: BTreeMap<LedgerKey, Vec<(UtcHour, f64)>>,
    /// The hours that were read as a whole. In these, everything without an amount had nothing. Of a day whose hours are
    /// gone, only the amounts are known.
    pub read: BTreeMap<LedgerMeasure, BTreeSet<UtcHour>>,
    /// The hours that a number had a large part of at some time while they went on. A day doesn't keep that.
    pub large_so_far: BTreeMap<LedgerKey, BTreeSet<UtcHour>>,
    /// The statements that these hours named, and how the last of them followed each one.
    pub statements: BTreeMap<StatementId, FollowedAs>,
    /// The plans of these hours that another one has replaced.
    pub plans: PlansOfQueries,
    /// Of the days whose hours are gone, those that were read for long enough to compare other days with them.
    pub days: BTreeMap<UtcDay, OlderDay>,
}

/// How much run time a day can have had at most.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OlderDay {
    pub elapsed_ms: BTreeMap<CauseSubject, f64>,
    /// Of anything that isn't listed.
    pub left_out_ms: f64,
}

/// What is known about one number in one hour or day. An unknown number is never zero.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reading {
    Read {
        /// It was at least this much.
        least: LedgerValue,
        /// Of what was read, it wasn't more than this. The two differ when nobody knows whose a part of the number is,
        /// or when there was no room for it.
        most: f64,
        /// With a rest, it can also have been more.
        rest: Rest,
    },
    NotRead(NotRead),
}

/// The part of a number that nobody read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rest {
    Nothing,
    /// The source doesn't have it any more, or never had it, so what was read is all that anybody will ever know.
    Lost,
    /// A later read can still bring it.
    ToCome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// Nobody read the hour.
    NoPage,
    /// The hour was read, but not this measure.
    NotMeasured,
    /// Something started over since then, so the number says nothing about the later ones.
    EarlierEpoch,
}

impl Reading {
    pub fn known(value: LedgerValue) -> Self {
        Self::Read { least: value, most: value.size(), rest: Rest::Nothing }
    }

    pub fn at_least(value: LedgerValue) -> Self {
        Self::Read { least: value, most: value.size(), rest: Rest::ToCome }
    }

    /// Whether the whole hour was read, so that it counts as one of the hours that a rule needs.
    pub fn is_whole(self) -> bool {
        matches!(self, Self::Read { rest: Rest::Nothing, .. })
    }

    /// `None` unless it's certain.
    pub fn exact(self) -> Option<LedgerValue> {
        match self {
            Self::Read { least, most, rest: Rest::Nothing } if most <= least.size() => Some(least),
            _ => None,
        }
    }

    /// The number was at least this high.
    pub fn proven(self) -> Option<f64> {
        match self {
            Self::Read { least, .. } => Some(least.size()),
            Self::NotRead(_) => None,
        }
    }

    /// The highest number that it can have been, as far as anybody read.
    pub fn possible(self) -> Option<f64> {
        match self {
            Self::Read { most, .. } => Some(most),
            Self::NotRead(_) => None,
        }
    }
}

#[cfg(test)]
mod tests;

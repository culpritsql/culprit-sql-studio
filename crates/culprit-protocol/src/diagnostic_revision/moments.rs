//! Troubles that were over before anybody read about them, such as a job that failed. The engine says when each of them
//! happened, and this decides whether a read shows one that is already known, or that it happened again.
use super::{AfterRestart, EpisodeHistory, HOURS_TO_COME_BACK, Often, OldMoment, RevisionSignal};
use crate::{
    DiagnosticEvidenceRef, DiagnosticLifecycle,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
};
use chrono::TimeDelta;
use culprit_model::{
    UtcInstant,
    coverage::UnreadLog,
    ids::valid_evidence_key,
    time::{Clock, parse_clock},
    valid_digest,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Enough for a time with nanoseconds and an offset.
const MAX_CLOCK_BYTES: usize = 40;

/// Something that happened once, as the server recorded it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Moment {
    /// `None` if the server records no time for it.
    pub at: Option<MomentTime>,
    /// The same one has the same mark in every read, and a later one of the same trouble has a larger one.
    pub mark: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "clock", content = "time", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MomentTime {
    Utc(UtcInstant),
    /// The server only counts it. So it happened between two reads, once or more often.
    Between {
        after: UtcInstant,
        until: UtcInstant,
    },
    /// The server doesn't say in which time zone. It can't be compared with any other time.
    OfServer(String),
}

/// When the trouble of an incident happened.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Moments {
    pub times: u32,
    pub first: Moment,
    pub last: Moment,
    /// Between two of these times the work may have gone well, and nobody knows. No read showed a good run, and the last one
    /// didn't reach back far enough.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub has_gap: bool,
    /// Set when a read left out the older entries of the log and showed none that was known by then. So it may have
    /// happened more often before this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub read_back_to: Option<MomentTime>,
    /// It had happened before that, in an incident of its own. It is known when this one opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub before: Option<EarlierMoments>,
}

/// The incident of the times before. So much time lies between them, or a restart of the server, that they aren't one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct EarlierMoments {
    pub id: String,
    pub last: Moment,
}

impl MomentTime {
    /// The time before which a read left out entries of a log. There can be older ones.
    pub(super) fn read_back_to(unread: &UnreadLog) -> culprit_model::Result<Option<Self>> {
        match unread {
            UnreadLog::Before { time } => UtcInstant::parse(time).map(|time| Some(Self::Utc(time))),
            UnreadLog::BeforeOnTheServersClock { time } => Ok(Some(Self::OfServer(time.clone()))),
            UnreadLog::Newest { before, .. } => {
                before.as_deref().map(UtcInstant::parse).transpose().map(|time| time.map(Self::Utc))
            }
        }
    }

    /// The times of one log are all on the same clock.
    fn is_no_later_than(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Utc(one), Self::Utc(other)) => one <= other,
            (Self::OfServer(one), Self::OfServer(other)) => one <= other,
            _ => false,
        }
    }
}

/// So far behind UTC is the last time zone. A local time without its zone can't be later than this many hours after the same
/// time in UTC.
const LAST_ZONE_HOURS: i64 = 12;

/// It sorts before every time and every number, so one whose time the server lost hides no later one.
const NO_TIME: &str = "-";

fn is_clock(time: &str) -> bool {
    time.len() <= MAX_CLOCK_BYTES && parse_clock(time).is_some()
}

/// What a server wrote as a time, without the name of its time zone if it has one. Such a name says too little.
fn read_clock(time: &str) -> Option<&str> {
    let is_kept = time.len() <= MAX_CLOCK_BYTES && valid_evidence_key(time);
    let without_zone =
        || time.split_inclusive(' ').next_back().and_then(|zone| time.strip_suffix(zone)).map(str::trim_end);
    if !is_kept {
        None
    } else if is_clock(time) {
        Some(time)
    } else {
        without_zone().filter(|time| is_clock(time))
    }
}

impl Moment {
    /// The earliest and the latest time at which it can have happened. `None` if the server doesn't say in which time zone
    /// it was, or nothing at all.
    fn in_utc(&self) -> Option<[&UtcInstant; 2]> {
        match &self.at {
            Some(MomentTime::Utc(at)) => Some([at, at]),
            Some(MomentTime::Between { after, until }) => Some([after, until]),
            Some(MomentTime::OfServer(_)) | None => None,
        }
    }

    /// Two of the same trouble at the very same time count as one.
    pub fn at(time: &UtcInstant) -> Self {
        Self { mark: time.canonical(), at: Some(MomentTime::Utc(time.clone())) }
    }

    /// A counter has grown between these two reads. The same two reads always show the same one.
    pub fn between(after: &str, until: &str) -> culprit_model::Result<Self> {
        let (after, until) = (UtcInstant::parse(after)?, UtcInstant::parse(until)?);
        Ok(Self { mark: until.canonical(), at: Some(MomentTime::Between { after, until }) })
    }

    /// `time` is what the server wrote, which has to sort as it goes on. A server that wrote nothing readable leaves it
    /// unknown.
    pub fn on_the_servers_clock(time: Option<&str>) -> Self {
        let read = time.and_then(|time| Some((time, read_clock(time)?)));
        let at = read.map(|(_, at)| MomentTime::OfServer(at.to_owned()));
        Self { mark: read.map_or(NO_TIME, |(whole, _)| whole).to_owned(), at }
    }

    /// The server numbers what happens in one row, which tells two in the same second apart.
    pub fn numbered(number: u64, time: Option<String>) -> Self {
        let at = Self::on_the_servers_clock(time.as_deref()).at;
        Self { mark: format!("{number:020}"), at }
    }

    /// Whether so much time had certainly passed since then that the next one has an incident of its own.
    pub(super) fn is_long_over(&self, at: &UtcInstant) -> bool {
        let latest = match &self.at {
            Some(MomentTime::Utc(time) | MomentTime::Between { until: time, .. }) => time.datetime(),
            Some(MomentTime::OfServer(time)) => match parse_clock(time) {
                Some(Clock::Utc(time)) => time,
                Some(Clock::Local(time)) => time.and_utc() + TimeDelta::hours(LAST_ZONE_HOURS),
                None => return false,
            },
            None => return false,
        };
        at.datetime() - latest > TimeDelta::hours(HOURS_TO_COME_BACK)
    }

    /// Whether at least so many hours certainly lie between the two. Two times on the server's own clock can be compared
    /// with each other.
    pub(super) fn is_apart_from(&self, earlier: &Self, hours: i64) -> bool {
        let apart = match (&earlier.at, &self.at) {
            (Some(MomentTime::OfServer(one)), Some(MomentTime::OfServer(other))) => {
                match (parse_clock(one), parse_clock(other)) {
                    (Some(Clock::Utc(one)), Some(Clock::Utc(other))) => other - one,
                    (Some(Clock::Local(one)), Some(Clock::Local(other))) => other - one,
                    _ => return false,
                }
            }
            _ => match (earlier.in_utc(), self.in_utc()) {
                (Some([_, one]), Some([other, _])) => other.datetime() - one.datetime(),
                _ => return false,
            },
        };
        apart >= TimeDelta::hours(hours)
    }

    /// Whether an incident can begin with it. A person looks at a new incident to find out what is wrong now, so what was
    /// long over when Culprit first read of it opens none, as long as something else shows it.
    pub fn is_news(&self, old: OldMoment, read_at: &UtcInstant) -> bool {
        old == OldMoment::OnlyInAnIncident || !self.is_long_over(read_at)
    }

    pub fn is_valid(&self) -> bool {
        valid_evidence_key(&self.mark)
            && match &self.at {
                Some(MomentTime::OfServer(time)) => is_clock(time),
                Some(MomentTime::Between { after, until }) => after < until,
                Some(MomentTime::Utc(_)) | None => true,
            }
    }
}

/// The moments that one read shows of one trouble, the earliest first and each only once.
pub(super) fn in_order(mut moments: Vec<Moment>) -> Vec<Moment> {
    moments.sort_by(|one, other| one.mark.cmp(&other.mark));
    moments.dedup_by(|one, other| one.mark == other.mark);
    moments
}

/// The same if each row is one of its own. Those of the very same time get a number, and it stays the same as long as a
/// read has all of them. The place of a row in the read doesn't.
fn one_by_one(moments: Vec<Moment>) -> Vec<Moment> {
    let mut moments = moments;
    moments.sort_by(|one, other| one.mark.cmp(&other.mark));
    let mut before: Option<(String, u32)> = None;
    for moment in &mut moments {
        let number = before.take().filter(|(mark, _)| *mark == moment.mark).map_or(0, |(_, number)| number + 1);
        let numbered = format!("{}#{number:06}", moment.mark);
        before = Some((std::mem::replace(&mut moment.mark, numbered), number));
    }
    moments
}

/// The moments of these rows, the earliest first. Rows of the same time are the same moment, unless it takes several.
pub(super) fn of_rows(moments: Vec<Moment>, often: Option<Often>) -> Vec<Moment> {
    if often.is_some() { one_by_one(moments) } else { in_order(moments) }
}

/// The ones that a new incident is about, from the first one that is news.
pub(super) fn news<'a>(found: &'a [Moment], old: Option<OldMoment>, read_at: &UtcInstant) -> &'a [Moment] {
    let first = found.iter().position(|moment| old.is_some_and(|old| moment.is_news(old, read_at)));
    &found[first.unwrap_or(found.len())..]
}

impl Moments {
    /// `None` if there is none.
    fn of(found: &[Moment]) -> Option<Self> {
        Some(Self {
            times: u32::try_from(found.len()).unwrap_or(u32::MAX),
            first: found.first()?.clone(),
            last: found.last()?.clone(),
            has_gap: false,
            read_back_to: None,
            before: None,
        })
    }

    /// The ones that happened after everything that is known so far.
    pub(super) fn later<'a>(&self, found: &'a [Moment]) -> &'a [Moment] {
        &found[found.partition_point(|moment| moment.mark <= self.last.mark)..]
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.first.is_valid()
            && self.last.is_valid()
            && !matches!(&self.read_back_to, Some(MomentTime::OfServer(since)) if !is_clock(since))
            && self.before.as_ref().is_none_or(|before| {
                valid_digest(&before.id) && before.last.is_valid() && before.last.mark < self.first.mark
            })
            && match self.times {
                0 => false,
                1 => self.first == self.last,
                _ => self.first.mark < self.last.mark,
            }
    }

    /// Whether the next revision can say this. Only a new sample shows that it happened again.
    pub(super) fn may_become(&self, next: &Self, seen_again: bool) -> bool {
        let since = |known: &MomentTime| next.read_back_to.as_ref().is_some_and(|next| known.is_no_later_than(next));
        let lacks_no_less = (!self.has_gap || next.has_gap) && self.read_back_to.as_ref().is_none_or(since);
        let same_so_far = self.first == next.first && self.before == next.before && lacks_no_less;
        let happened_again = self.times < next.times && self.last.mark < next.last.mark;
        let is_the_same = self == next;
        same_so_far && (is_the_same && !seen_again || happened_again && seen_again)
    }
}

impl<Source, Signal: RevisionSignal, Report, Stages> EpisodeHistory<Source, Signal, Report, Stages> {
    /// Since when and until when the trouble went on, as far as anybody knows. A moment has the time at which it happened,
    /// or else one that a late read shows would be missing from its own hour. Everything else has the times of the reads
    /// that saw it, and so has a moment without a time in UTC. A server whose clock is ahead can't move it behind its read.
    pub fn seen(&self) -> [UtcInstant; 2] {
        let moments = self.moments.as_ref();
        let first = moments.and_then(|moments| moments.first.in_utc()).map(|[earliest, _]| earliest);
        let last = moments.and_then(|moments| moments.last.in_utc()).map(|[_, latest]| latest);
        let until = last.unwrap_or(&self.last_seen_at).min(&self.last_seen_at).clone();
        let from = first.unwrap_or(&self.first_seen_at).min(&until).clone();
        [from, until]
    }

    /// It is about a moment exactly if it says when that was.
    pub(super) fn moments_are_consistent(&self) -> bool {
        self.moments.is_some() == self.signal.is_moment()
            && self.moments.as_ref().is_none_or(|moments| {
                moments.is_valid() && moments.before.as_ref().is_none_or(|before| before.id != self.id)
            })
    }

    /// The incident of a moment, or of several ones that a first read shows at once. `earlier` is the one that has the
    /// times before.
    pub(super) fn with_moments(mut self, found: &[Moment], earlier: Option<&Self>) -> Self {
        let before = earlier.and_then(Self::as_earlier_moments);
        self.moments = Moments::of(found).map(|moments| Moments { before, ..moments });
        self
    }

    /// The log was read back only to `since`, and nothing in it was known.
    pub(super) fn may_have_happened_before(&mut self, since: &MomentTime) {
        if let Some(moments) = &mut self.moments {
            moments.read_back_to = Some(since.clone());
        }
    }

    fn as_earlier_moments(&self) -> Option<EarlierMoments> {
        Some(EarlierMoments { id: self.id.clone(), last: self.moments.as_ref()?.last.clone() })
    }

    /// The incident that this one names as the one of the times before.
    pub(crate) fn moments_before(&self) -> Option<&EarlierMoments> {
        self.moments.as_ref()?.before.as_ref()
    }

    /// Whether this new incident can speak for its trouble from now on, where `earlier` did it so far. It has to know the
    /// earlier one, unless its read had to go on without the history.
    pub fn takes_over_from(&self, earlier: &Self, history_missing: bool) -> bool {
        let is_new = self.moments.is_some() && self.id != earlier.id;
        is_new && self.moments_before().map_or(history_missing, |before| earlier.is_moments_before(before))
    }

    /// Whether the new incident says the truth about this one.
    pub(crate) fn is_moments_before(&self, before: &EarlierMoments) -> bool {
        self.as_earlier_moments().as_ref() == Some(before)
    }

    /// Whether a read of this scope can show the trouble again. A server that was started again still has its records of a
    /// moment and what is on its disks, and nothing of what lived in its process.
    pub fn is_known_in(&self, scope: &DiagnosticScope<Source>) -> bool
    where
        Source: DiagnosticSource,
    {
        if self.signal.is_moment() || self.signal.after_restart() == Some(AfterRestart::GoesOn) {
            self.scope.same_records(scope)
        } else {
            self.scope.same_scope(scope) || self.follows_without_the_start(scope)
        }
    }

    /// Of two incidents about the same moments: whether this one has the later ones. `None` for one and the same incident,
    /// and for everything that lasts.
    pub fn happened_after(&self, other: &Self) -> Option<bool> {
        let (own, others) = self.moments.as_ref().zip(other.moments.as_ref())?;
        (self.id != other.id).then(|| (&own.last.mark, &self.last_seen_at) > (&others.last.mark, &other.last_seen_at))
    }

    /// Whether the next time still belongs to this incident.
    pub(super) fn can_happen_again(&self, scope: &DiagnosticScope<Source>, at: &UtcInstant) -> bool
    where
        Source: DiagnosticSource,
    {
        self.lifecycle == DiagnosticLifecycle::Happened
            && self.scope.same_scope(scope)
            && at.datetime() - self.last_seen_at.datetime() <= TimeDelta::hours(HOURS_TO_COME_BACK)
    }

    /// `later` are the times that a read shows and that weren't known. The server's clock can have gone back since, but
    /// that it happened is known now. `after_gap` says that nobody knows whether it went well in between.
    pub(super) fn happen_again(
        &mut self,
        (later, after_gap): (&[Moment], bool),
        at: &UtcInstant,
        reference: &DiagnosticEvidenceRef,
    ) -> culprit_model::Result<()> {
        let can = self.lifecycle == DiagnosticLifecycle::Happened && self.latest != *reference;
        let (Some(known), Some(last)) = (self.moments.as_mut().filter(|_| can), later.last()) else {
            return Err(culprit_model::locate_error!(invalid_page()));
        };
        known.times = known.times.saturating_add(u32::try_from(later.len()).unwrap_or(u32::MAX));
        known.last.clone_from(last);
        known.has_gap |= after_gap;
        self.latest.clone_from(reference);
        if self.last_seen_at < *at {
            self.last_seen_at.clone_from(at);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

//! From when on a trouble is worth an incident.
//!
//! Every busy database has short waits all the time. What stays below its limit isn't lost: its rows keep it, and other
//! evidence can refer to it. It only opens no incident and asks no further question. An incident that is already open
//! goes on below the limit.
use crate::shared_incident::{NameInHistory, SharedIncident};
use culprit_model::{
    Counter, Digest,
    resources::{CLEANUP_ATTENTION_AGE_SECONDS, REPLICA_BEHIND_BYTES},
};
use culprit_protocol::{
    activity::{ActivityCounters, ActivityProgress},
    blocking::{Contended, SampledWait},
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{IncidentRecovery, Often, OldMoment, TroubleOf},
    recipes::{SharedTrigger, Trigger},
};
use std::{borrow::Cow, time::Duration};

/// From so many new errors between two reads on, a counter says that something is wrong now.
pub const NEW_ERRORS: u64 = 10;

/// A tenth of an hour. A statement that needs less than that of one session can't be what an application waits for.
pub const HEAVY_HOUR_SECONDS: u32 = 360;

/// So many sessions that wait for the same thing are a crowd.
const AT_ONCE: u32 = 5;

/// What the owner of a trigger declares. There is no default: a trigger that counts even once has to say so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentLimit {
    Wait(WaitLimit),
    /// It counts even once, for this reason.
    Once(&'static str),
    /// So many of the same: in one read of events, or new ones between two reads of a counter.
    Repeats(u64),
    /// So many entries of a log that say the same, all of them within a time. Several reads can bring them.
    Often(Often),
    Failures(FailureLimit),
    /// It has gone on for so long.
    Lasts(Duration),
    /// So many bytes.
    Bytes(u64),
    /// The rule of this name decided it from several conditions before there was a trigger. The numbers stay with it.
    Decided(&'static str),
}

impl IncidentLimit {
    /// So many new ones between two reads of a counter that a busy server moves all the time.
    pub const COUNTER: Self = Self::Repeats(NEW_ERRORS);
    /// So many of the same error of the same statement in one read, if nobody knows how often the statement ran.
    pub const SAME_EVENT: Self = Self::Repeats(5);
    /// The same in a log, which goes back for days. Five in two days are nothing: a connection breaks now and then. Chosen,
    /// not measured.
    pub const SAME_ENTRY: Self = Self::Often(Often::new(5, 1));
    /// So many wait at once where the server itself has already measured that it takes too long.
    pub const CROWD: Self = Self::Repeats(AT_ONCE as u64);
    /// A statement that got slower and so takes so much more time in an hour.
    pub const SLOWER: Self = Self::Lasts(Duration::from_secs(HEAVY_HOUR_SECONDS as u64));
    /// Work in the background that the server tries again by itself, and that still fails after this time.
    pub const STILL_FAILS: Self = Self::Lasts(Duration::from_secs(300));
    /// What one request holds of the space for temporary data. Chosen, not measured.
    pub const TEMPORARY_SPACE: Self = Self::Bytes(1 << 30);
    /// Log that a replica hasn't applied yet, or that is kept for it.
    pub const REPLICA_BEHIND: Self = Self::Bytes(REPLICA_BEHIND_BYTES);
    /// What holds back the cleanup of old rows.
    pub const HOLDS_CLEANUP_BACK: Self = Self::Lasts(Duration::from_secs(CLEANUP_ATTENTION_AGE_SECONDS));

    /// What nobody measured reaches no limit, and neither does what still needs the next read.
    pub fn is_reached_by(self, seen: &Extent) -> bool {
        if seen.is_tried_again {
            return false;
        }
        match self {
            // Whether many still wait takes a second read, so that is decided where both are known. See
            // `opens_if_shown_again`.
            Self::Wait(limit) => limit.is_long(seen.lasts.and_then(milliseconds)),
            Self::Once(_) | Self::Decided(_) => true,
            Self::Repeats(least) => seen.count.is_some_and(|count| count >= least),
            // Whether they lie close enough together takes their times, which the host has.
            Self::Often(often) => seen.count.is_some_and(|count| count >= often.times() as u64),
            Self::Failures(limit) => seen.failures.is_some_and(|counted| {
                // Counts beyond 2^53 lose their last digits here, which changes no share.
                limit.is_reached_by(counted.failed as f64, counted.runs as f64)
            }),
            Self::Lasts(least) => seen.lasts.is_some_and(|lasts| lasts >= least),
            Self::Bytes(least) => seen.bytes.is_some_and(|bytes| bytes >= least),
        }
    }

    /// How many entries of a log it takes, if their times decide it.
    pub fn often(self) -> Option<Often> {
        match self {
            Self::Often(often) => Some(often),
            Self::Wait(_)
            | Self::Once(_)
            | Self::Repeats(_)
            | Self::Failures(_)
            | Self::Lasts(_)
            | Self::Bytes(_)
            | Self::Decided(_) => None,
        }
    }

    /// So many wait at once, or the server itself still tries again. That is worth an incident if the next read shows it
    /// too.
    pub fn opens_if_shown_again(self, seen: &Extent) -> bool {
        let waiting = seen.count.map(|count| u32::try_from(count).unwrap_or(u32::MAX));
        seen.is_tried_again
            || matches!(self, Self::Wait(limit) if waiting.is_some_and(|waiting| limit.is_crowd(waiting)))
    }
}

fn milliseconds(lasts: Duration) -> Option<Counter> {
    u64::try_from(lasts.as_millis()).ok().map(Counter::new)
}

/// The server's own count of a statement's runs, and of those that failed with the same error. Both come from one pass over
/// the same time. The rows of a read are no such count, because a read takes only so many of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CountedFailures {
    pub failed: u64,
    pub runs: u64,
}

/// What a read measured of one trouble. A value that its source doesn't give is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extent {
    /// How often it happened: in this read, or since the last one. For a wait it is how many wait at once.
    pub count: Option<u64>,
    /// Every row of a statement says the same here, so this isn't added up.
    pub failures: Option<CountedFailures>,
    pub lasts: Option<Duration>,
    pub bytes: Option<u64>,
    /// It failed, and the server tries it again by itself. The next try often helps, so one read alone opens nothing.
    pub is_tried_again: bool,
    /// One for each row that is a sample of a wait. A poll can have seen the same wait, and then its case can speak for
    /// this one. It is `None` if the samples show that no poll can explain it.
    pub sampled: Vec<Option<SampledWait>>,
}

impl Extent {
    pub fn times(count: u64) -> Self {
        Self { count: Some(count), ..Self::default() }
    }

    pub fn failed(failed: u64, runs: u64) -> Self {
        Self { failures: Some(CountedFailures { failed, runs }), ..Self::default() }
    }

    pub fn lasting(lasts: Option<Duration>) -> Self {
        Self { lasts, ..Self::default() }
    }

    /// So much more work in a window, counted as if the window were an hour.
    pub fn more_in_an_hour(more: Duration, window: Duration) -> Self {
        let share = more.as_secs_f64() / window.as_secs_f64();
        Self::lasting(Duration::try_from_secs_f64(share * 3_600.0).ok())
    }

    pub fn of_bytes(bytes: Option<u64>) -> Self {
        Self { bytes, ..Self::default() }
    }

    /// Two rows of the same trouble.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        let sum = |one: Option<u64>, two: Option<u64>| match (one, two) {
            (Some(one), Some(two)) => Some(one.saturating_add(two)),
            (known, None) | (None, known) => known,
        };
        Self {
            count: sum(self.count, other.count),
            failures: self.failures.max(other.failures),
            lasts: self.lasts.max(other.lasts),
            bytes: sum(self.bytes, other.bytes),
            is_tried_again: self.is_tried_again || other.is_tried_again,
            sampled: [self.sampled, other.sampled].concat(),
        }
    }
}

/// Whether these rows show an empty queue. Each says how many wait in its part of it. Without any row, or with a part that
/// nobody could count, somebody may still wait.
pub fn is_empty_queue(parts: impl IntoIterator<Item = Extent>) -> bool {
    let mut parts = parts.into_iter().peekable();
    parts.peek().is_some() && parts.all(|part| part.count == Some(0))
}

/// What its owner says about one failure in a server's log. A failure that is no trouble at all, such as an error that
/// the application handled, has no weight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailureWeight {
    /// It counts even once.
    Once(LoggedFailure),
    /// It counts only if the same one happens again and again.
    Repeated(RepeatedFailure),
}

/// An entry of a server's log that is a trouble by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedFailure {
    /// Why one is enough.
    pub why: &'static str,
    /// The server's own code or name for it. The same one again is the same trouble again.
    pub error: String,
    /// The mark of its moment, only if each one is a trouble of its own. In each deadlock others take part.
    pub only_at: Option<String>,
}

/// The log says when it was, and not whether there will be another one. The report lists all of them.
const LOGGED: IncidentRecovery = IncidentRecovery::Moment(OldMoment::ShownElsewhere(()));

impl LoggedFailure {
    /// The log says which statement failed, and why.
    pub const INCIDENT: SharedIncident = SharedIncident {
        of: TroubleOf::Database,
        trigger: SharedTrigger::LoggedFailure,
        limit: IncidentLimit::Once("only failures that count once become this condition"),
        responsible: crate::who::FAILED_STATEMENT,
        over: LOGGED,
        name: NameInHistory::Kind("failure"),
    };
}

/// What the same failures have in common.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeatedFailure {
    /// The server's own code or name for it.
    pub error: String,
    /// The digest of the statement without its values. `None` if the log doesn't name one.
    pub statement: Option<Digest>,
}

impl RepeatedFailure {
    pub const INCIDENT: SharedIncident = SharedIncident {
        of: TroubleOf::Database,
        trigger: SharedTrigger::LoggedFailure,
        limit: IncidentLimit::SAME_ENTRY,
        responsible: crate::who::FAILED_STATEMENT,
        over: LOGGED,
        name: NameInHistory::Kind("failure"),
    };
}

/// Runs of a statement that didn't end normally. It takes both, because one failure in a hundred runs is a lot for a
/// report and nothing for a statement that runs all day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureLimit {
    pub runs: u32,
    /// How many of a thousand runs failed.
    pub per_thousand: u32,
}

impl FailureLimit {
    pub const STATEMENT: Self = Self { runs: 5, per_thousand: 10 };

    pub fn is_reached_by(self, failed: f64, runs: f64) -> bool {
        runs > 0.0 && failed >= f64::from(self.runs) && failed * 1_000.0 >= runs * f64::from(self.per_thousand)
    }
}

/// What the owner of an incident says about it that comes from recorded rows and not from a poll of the sessions.
pub trait LimitedIncident {
    /// From when on it opens an incident.
    fn incident_limit(&self) -> IncidentLimit;
    /// What it measured itself between the reads that it compares. Empty if only its rows say how far it goes.
    fn incident_extent(&self) -> Extent;

    /// Whether what it measured itself is enough.
    fn opens_an_incident(&self) -> bool {
        self.incident_limit().is_reached_by(&self.incident_extent())
    }
}

/// What the kind of a trouble says about it, whichever case it is. All of it at once, so none can be forgotten.
#[derive(Clone, Copy, Debug)]
pub struct DeclaredTrouble {
    pub of: TroubleOf,
    /// From when on it opens an incident.
    pub limit: IncidentLimit,
    /// Who or what can be responsible for it, and what shows that.
    pub responsible: Responsibility,
    /// What opened a case with it, which decides what the collector asks the server.
    pub trigger: Trigger,
    /// Whether it was a single moment, or how a later read shows that it's over.
    pub over: IncidentRecovery,
}

/// What a poll sees of a request in trouble.
pub trait Trouble {
    fn declared(&self) -> DeclaredTrouble;
    /// What this request has in common with others in the same trouble, in the words of its owner. It is only compared.
    /// `None` if it shares nothing.
    fn shared_trouble(&self) -> Option<Cow<'_, str>>;
    /// What many requests wait for at once, each of them only for a moment. One poll without such a wait says little. Then
    /// everybody who waits for it has the same incident.
    fn contended(&self) -> Option<Contended>;
}

/// Either of the two is enough. Many sessions that wait at once count only if they still do in the next poll, because
/// any busy database has such a moment now and then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitLimit {
    /// One session has waited for this long.
    pub lasts_ms: u64,
    /// So many sessions wait for the same thing at once. `None` if that is normal, or if they share nothing.
    pub at_once: Option<u32>,
    /// Where the poll knows what the request has done, this decides and not the time of its wait. `None` if that time
    /// says how long the request has waited.
    pub stands_still: Option<StandsStill>,
}

/// Two polls show the same request in the same wait, and by its own counters it did nothing in between. Where the poll has
/// no such counters, nobody can say that. Then only a request that already takes too long can count.
///
/// A server can start such a wait again and again. Its time then says the same of a client that has stopped and of one
/// that reads slowly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandsStill {
    /// So much time lies between the two polls. A request with a slow client stands still for a while too, because the
    /// server sends much at once and then waits. The longest while measured was 43 seconds, at 40 KB a second.
    pub apart_ms: u64,
    /// A server needs a little CPU to start the wait again: at most one millisecond in so many.
    pub one_cpu_ms_in: u64,
    /// Without counters it takes at least so many polls, and every one since the request has run for a minute.
    pub polls_without_counters: u32,
}

impl StandsStill {
    /// The rows that it has sent say it alone. Otherwise it takes both of the others to show that a request did nothing.
    pub fn can_judge(work: &ActivityCounters) -> bool {
        work.rows_sent.is_some() || work.cpu_ms.is_some() && work.logical_reads.is_some()
    }

    pub fn is_long(self, apart_ms: u64) -> bool {
        apart_ms >= self.apart_ms
    }

    /// Both are of the same request, the second one so much later.
    pub fn did_nothing(self, before: &ActivityCounters, now: &ActivityCounters, apart_ms: u64) -> bool {
        // The server counts whole milliseconds, so one more can be only its rounding.
        let allowed = 1 + apart_ms / self.one_cpu_ms_in;
        let cpu = now.cpu_ms.zip(before.cpu_ms).map(|(now, before)| now.get().checked_sub(before.get()));
        let besides_cpu = |work: &ActivityCounters| ActivityCounters { cpu_ms: None, ..work.clone() };
        let both_say = |work: ActivityCounters| Self::can_judge(&work);
        both_say(ActivityCounters {
            cpu_ms: now.cpu_ms.and(before.cpu_ms),
            logical_reads: now.logical_reads.and(before.logical_reads),
            rows_sent: now.rows_sent.and(before.rows_sent),
            ..ActivityCounters::default()
        }) && cpu.is_none_or(|used| used.is_some_and(|used| used <= allowed))
            && besides_cpu(now).progress(&besides_cpu(before)) == ActivityProgress::NoObservedCounterChange
    }
}

/// What the polls show of everybody who waits for the same thing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitExtent {
    pub sessions: u32,
    /// `None` if the server measures no time, or if that time says nothing.
    pub longest: Option<Counter>,
    /// The time of one of them isn't known or says nothing, and an earlier poll already showed that it waits.
    pub seen_twice: bool,
    /// The complete poll before also showed as many sessions as the limit asks for. They can have been others.
    pub crowded_before: bool,
}

impl WaitLimit {
    /// Somebody waits for what others hold or do, such as a lock, a page or storage.
    pub const WAIT: Self = Self { lasts_ms: 1_000, at_once: Some(AT_ONCE), stands_still: None };
    /// A request waits until its client takes the rows. Any number of sessions of one application do that for a moment, so
    /// many at once say nothing.
    pub const CLIENT: Self = Self {
        at_once: None,
        stands_still: Some(StandsStill { apart_ms: 50_000, one_cpu_ms_in: 10_000, polls_without_counters: 3 }),
        ..Self::WAIT
    };

    pub fn is_reached_by(self, seen: WaitExtent) -> bool {
        seen.seen_twice || self.is_long(seen.longest) || seen.crowded_before && self.is_crowd(seen.sessions)
    }

    pub fn is_long(self, longest: Option<Counter>) -> bool {
        longest.is_some_and(|longest| longest.get() >= self.lasts_ms)
    }

    pub fn is_crowd(self, sessions: u32) -> bool {
        self.at_once.is_some_and(|least| sessions >= least)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActivityCounters, CountedFailures, Counter, Duration, Extent, FailureLimit, IncidentLimit, SampledWait,
        StandsStill, WaitExtent, WaitLimit, is_empty_queue,
    };

    fn seen(sessions: u32, longest: Option<u64>, crowded_before: bool) -> WaitExtent {
        WaitExtent { sessions, longest: longest.map(Counter::new), seen_twice: false, crowded_before }
    }

    #[test]
    fn a_second_or_five_sessions_in_two_polls_are_worth_an_incident() {
        for (sessions, longest, crowded_before, worth) in [
            (1, Some(1_000), false, true),
            (4, Some(999), true, false),
            (5, Some(999), false, false),
            (5, Some(0), true, true),
            (4, None, true, false),
            (5, None, false, false),
            (5, None, true, true),
            (0, None, false, false),
        ] {
            let reached = WaitLimit::WAIT.is_reached_by(seen(sessions, longest, crowded_before));
            assert_eq!(reached, worth, "{sessions} sessions, {longest:?} ms, crowded before: {crowded_before}");
        }
    }

    #[test]
    fn sessions_that_share_nothing_count_only_by_time() {
        let alone = WaitLimit::CLIENT;
        assert!(!alone.is_reached_by(seen(500, Some(999), true)));
        assert!(alone.is_reached_by(seen(1, Some(1_000), false)));
    }

    #[test]
    fn a_time_that_nobody_measures_is_long_enough_when_two_polls_saw_it() {
        let again = WaitExtent { seen_twice: true, ..seen(1, None, false) };
        assert!(WaitLimit::WAIT.is_reached_by(again));
    }

    #[test]
    fn a_request_did_nothing_only_if_every_known_counter_says_so() {
        let limit = WaitLimit::CLIENT.stands_still.unwrap();
        let work = |cpu: Option<u64>, logical: Option<u64>, writes| ActivityCounters {
            cpu_ms: cpu.map(Counter::new),
            logical_reads: logical.map(Counter::new),
            writes: Some(Counter::new(writes)),
            ..ActivityCounters::default()
        };
        let before = work(Some(100), Some(10), 5);
        for (now, apart_ms, nothing) in [
            (before.clone(), 60_000, true),
            (work(Some(107), Some(10), 5), 60_000, true),
            (work(Some(108), Some(10), 5), 60_000, false),
            (work(Some(101), Some(10), 5), 3_000, true),
            (work(Some(102), Some(10), 5), 3_000, false),
            (work(Some(100), Some(11), 5), 60_000, false),
            (work(Some(100), Some(10), 6), 60_000, false),
            (work(Some(99), Some(10), 5), 60_000, false),
            (work(None, Some(10), 5), 60_000, false),
            (work(Some(100), None, 5), 60_000, false),
        ] {
            assert_eq!(limit.did_nothing(&before, &now, apart_ms), nothing, "{now:?} after {apart_ms} ms");
        }
        assert!(!limit.did_nothing(&ActivityCounters::default(), &before, 60_000), "nobody knew it before");
        let sent = |rows| ActivityCounters { rows_sent: Some(Counter::new(rows)), ..ActivityCounters::default() };
        assert!(limit.did_nothing(&sent(800), &sent(800), 60_000), "the rows that it has sent say it alone");
        assert!(!limit.did_nothing(&sent(800), &sent(801), 60_000));
        assert!(!limit.did_nothing(&sent(800), &ActivityCounters::default(), 60_000));
        assert!(StandsStill::can_judge(&sent(800)) && !StandsStill::can_judge(&work(Some(100), None, 5)));
        assert!(limit.is_long(limit.apart_ms) && !limit.is_long(limit.apart_ms - 1));
    }

    #[test]
    fn five_that_a_read_counts_at_once_are_a_crowd() {
        let wait = IncidentLimit::Wait(WaitLimit::WAIT);
        assert!(wait.opens_if_shown_again(&Extent::times(5)) && !wait.opens_if_shown_again(&Extent::times(4)));
        assert!(!wait.is_reached_by(&Extent::times(5)), "one read doesn't show that it goes on");
        assert!(!wait.opens_if_shown_again(&Extent::default()), "nobody counted them");
        assert!(!IncidentLimit::Wait(WaitLimit::CLIENT).opens_if_shown_again(&Extent::times(500)));
        assert!(!IncidentLimit::COUNTER.opens_if_shown_again(&Extent::times(500)), "nobody waits here");
    }

    #[test]
    fn what_the_server_tries_again_by_itself_counts_only_if_the_next_read_shows_it_too() {
        let once = IncidentLimit::Once("one is enough");
        let failed = Extent::default();
        assert!(once.is_reached_by(&failed) && !once.opens_if_shown_again(&failed));
        let again = Extent { is_tried_again: true, ..Extent::default() };
        for seen in [again.clone(), again.clone().and(failed.clone()), failed.and(again)] {
            assert!(!once.is_reached_by(&seen) && once.opens_if_shown_again(&seen), "{seen:?}");
        }
    }

    #[test]
    fn each_limit_is_reached_exactly_from_its_number_on() {
        let seconds = |seconds| Extent::lasting(Some(Duration::from_secs(seconds)));
        for (limit, below, reached) in [
            (IncidentLimit::Wait(WaitLimit::WAIT), Extent::lasting(Some(Duration::from_millis(999))), seconds(1)),
            (IncidentLimit::COUNTER, Extent::times(9), Extent::times(10)),
            (IncidentLimit::SAME_EVENT, Extent::times(4), Extent::times(5)),
            (IncidentLimit::SAME_ENTRY, Extent::times(4), Extent::times(5)),
            (IncidentLimit::HOLDS_CLEANUP_BACK, seconds(1_799), seconds(1_800)),
            (IncidentLimit::Bytes(1 << 30), Extent::of_bytes(Some((1 << 30) - 1)), Extent::of_bytes(Some(1 << 30))),
            (IncidentLimit::Failures(FailureLimit::STATEMENT), Extent::failed(5, 501), Extent::failed(5, 500)),
            (IncidentLimit::Failures(FailureLimit::STATEMENT), Extent::failed(4, 4), Extent::failed(5, 5)),
        ] {
            assert!(!limit.is_reached_by(&below), "{limit:?} by {below:?}");
            assert!(limit.is_reached_by(&reached), "{limit:?} by {reached:?}");
            assert!(!limit.is_reached_by(&Extent::default()), "{limit:?} by a value that nobody measured");
        }
        for nothing_counted in [Extent::times(500), Extent::failed(500, 0)] {
            assert!(!IncidentLimit::Failures(FailureLimit::STATEMENT).is_reached_by(&nothing_counted));
        }
    }

    #[test]
    fn what_counts_once_and_what_a_rule_decided_needs_no_number() {
        for limit in [IncidentLimit::Once("the data may be damaged"), IncidentLimit::Decided("replication pressure")] {
            assert!(limit.is_reached_by(&Extent::default()));
        }
    }

    #[test]
    fn rows_of_one_trouble_add_up_and_a_statement_failed_only_as_often_as_each_of_them_says() {
        let second = Duration::from_secs(1);
        let at = |time| culprit_model::UtcInstant::parse(time).unwrap();
        let (from, until) = (at("2026-12-26T07:00:00Z"), at("2026-12-26T07:00:05Z"));
        let wait = SampledWait { session: Some("60".into()), from, until, can_be_unnamed: false };
        let one = Extent {
            count: Some(3),
            lasts: Some(second),
            bytes: Some(10),
            sampled: vec![Some(wait.clone())],
            ..Extent::failed(40, 100)
        };
        let other = Extent { count: Some(2), lasts: Some(second * 2), bytes: None, ..Extent::failed(40, 100) };
        let failures = Some(CountedFailures { failed: 40, runs: 100 });
        let both = Extent { count: Some(5), failures, lasts: Some(second * 2), bytes: Some(10), ..one.clone() };
        assert_eq!((one.clone().and(other.clone()), other.clone().and(one.clone())), (both.clone(), both));
        assert_eq!(one.clone().and(Extent::default()), one);
        let without = Extent { sampled: vec![None], ..other };
        assert_eq!(one.and(without).sampled, [Some(wait), None], "nobody forgets the row that no poll can explain");
    }

    #[test]
    fn more_work_counts_as_if_the_window_were_an_hour() {
        let more = |seconds, window| {
            let extent = Extent::more_in_an_hour(Duration::from_secs(seconds), Duration::from_secs(window));
            IncidentLimit::SLOWER.is_reached_by(&extent)
        };
        assert!(!more(89, 900));
        assert!(more(90, 900));
        assert!(!more(90, 3_600));
        assert!(!more(90, 0), "a window without a length says nothing");
    }

    #[test]
    fn only_a_queue_whose_parts_all_count_nobody_is_empty() {
        let (nobody, somebody, unknown) = (Extent::times(0), Extent::times(1), Extent::default());
        assert!(is_empty_queue([nobody.clone(), nobody.clone()]));
        assert!(!is_empty_queue([nobody.clone(), somebody]));
        assert!(!is_empty_queue([nobody, unknown]), "nobody counted this part");
        assert!(!is_empty_queue([]), "nothing was read");
    }
}

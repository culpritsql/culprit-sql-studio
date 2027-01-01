//! Keeps each group of waits as one episode. `culprit_checks::blocking` decides which of them goes on.
use crate::telemetry::{
    ActivityFrameEvidence, ActivityObservation, DiagnosticEpisode, DiagnosticSignal, SourceReadFocus, SourceReadStage,
};
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::blocking::{
    Candidate, ListedSessions, OpenCase, OpenRuns, SameWork, SharedWait, TwoPolls, WaitCase, Waiting, Waits,
    asks_about_another_run, asks_again, is_same_trouble, is_time_to_ask_again, may_ask_again, names_the_first,
    nobody_waits_for, same_work, seen_again, shared_waits, too_long_again, worth_opening,
};
use culprit_model::{ActivityKey, MeasurementScope, UtcInstant};
use culprit_protocol::{
    DiagnosticAnalysisStatus, NativeRecordIdentity,
    activity::SessionKind,
    blocking::{CaseLink, KnownBy, LongRequest, PollWatch, SeenQueue},
    diagnostic_revision::Recurrence,
};
use std::collections::BTreeSet;

pub(in crate::telemetry) type LockWaits<'a> = Waits<'a, ActivityObservation>;

pub(in crate::telemetry) fn lock_waits<'a>(frame: &ActivityFrameEvidence<'a>) -> LockWaits<'a> {
    let waits = Waits::for_locks(frame.index(), frame.sees_all(SessionKind::WaitsForLock));
    let every_holder = frame.sees_all(SessionKind::Runs) && frame.sees_all(SessionKind::IdleInTransaction);
    let of_one_node = frame.native().scope == MeasurementScope::Node;
    waits.with_counts(frame.index(), ListedSessions { every_holder, of_one_node })
}

/// What each case is about, and the request that shows it in this poll.
pub(super) type Seen<'a> = SharedWait<'a, DiagnosticSignal, ActivityObservation>;

/// What this poll says about the incidents that began when nobody knew for whom their requests waited.
#[derive(Default)]
pub(super) struct UnnamedQueues<'e> {
    queues: Vec<(DiagnosticSignal, SeenQueue)>,
    /// Those that turned out to be about the same as another one, each with the signal of the one that goes on.
    joined: Vec<(&'e DiagnosticEpisode, DiagnosticSignal)>,
}

impl<'e> UnnamedQueues<'e> {
    pub(super) fn of(&self, signal: &DiagnosticSignal) -> Option<&SeenQueue> {
        self.queues.iter().find(|(known, _)| known == signal).map(|(_, queue)| queue)
    }

    /// Those that end now, with the incident in which each of them goes on.
    pub(super) fn joined(&self, ongoing: &[&'e DiagnosticEpisode]) -> Vec<(&'e DiagnosticEpisode, CaseLink)> {
        let link = |(episode, signal): &(&'e DiagnosticEpisode, DiagnosticSignal)| {
            let other = ongoing.iter().find(|other| other.signal == *signal)?;
            let (id, first_seen_at) = (other.id.clone(), other.first_seen_at.clone());
            Some((*episode, CaseLink { id, first_seen_at, known_by: KnownBy::Name }))
        };
        self.joined.iter().filter_map(link).collect()
    }
}

/// One case for everything that others wait for behind the same session.
pub(super) fn behind_sessions<'a, 'e>(
    frame: &ActivityFrameEvidence<'a>,
    waits: &LockWaits<'a>,
    ongoing: impl Iterator<Item = &'e DiagnosticEpisode>,
) -> (Vec<Seen<'a>>, UnnamedQueues<'e>) {
    let mut unnamed = UnnamedQueues::default();
    let signal = |case: WaitCase<'a, &'e DiagnosticEpisode, ActivityObservation>| {
        let signal = match case.continues {
            Some(episode) => episode.signal.clone(),
            None => DiagnosticSignal::LockWait { key: case.shown_by.key.clone(), head: case.head },
        };
        unnamed.queues.extend(case.queue.map(|queue| (signal.clone(), queue)));
        unnamed.joined.extend(case.joined.into_iter().map(|episode| (episode, signal.clone())));
        Seen { wait: signal, shown_by: case.shown_by, waiting: case.waiting, counted: case.counted }
    };
    let seen = waits.cases(ongoing.filter_map(|episode| open_case(episode, frame))).into_iter().map(signal).collect();
    (seen, unnamed)
}

/// One case for everybody who waits for the same, and one for all runs of the same work that take too long. It goes on
/// with the signal that opened it. Every other signal is about its own request.
pub(super) fn of_requests<'a>(
    signals: Vec<(DiagnosticSignal, &'a ActivityObservation)>,
    polls: TwoPolls<'_>,
    long: &[LongRequest],
    ongoing: &[&DiagnosticEpisode],
) -> Vec<Seen<'a>> {
    // A poll that can't name the client of a request says less about the same one, so its incident goes on.
    let is_known = |(signal, row): (DiagnosticSignal, &'a ActivityObservation)| {
        let mut of_clients = ongoing.iter().filter(|episode| episode.signal.waits_for_client());
        match of_clients.find(|episode| episode.is_shown_by(&row.key)) {
            Some(episode) => (signal.with_client_of(&episode.signal), row),
            None => (signal, row),
        }
    };
    let (contended, others): (Vec<_>, Vec<_>) =
        signals.into_iter().map(is_known).partition(|(signal, _)| signal.contended().is_some());
    let (slow, own): (Vec<_>, Vec<_>) = others.into_iter().partition(|(signal, _)| signal.is_only_slow());
    let shared = shared_waits(contended, polls).into_iter().map(|shared| {
        let contended = shared.wait.contended();
        let goes_on = |episode: &&&DiagnosticEpisode| {
            episode.seen_waits().zip(contended.as_ref()).is_some_and(|(case, same)| is_same_trouble(case, same))
        };
        match ongoing.iter().find(goes_on) {
            Some(episode) => shared.of_case(episode.signal.clone(), episode.signal.activity_key()),
            None => shared,
        }
    });
    let own = own.into_iter().map(|(signal, row)| Seen::of_one(signal, row));
    own.chain(shared).chain(slow_work(slow, long, ongoing)).collect()
}

/// Whether an incident goes on with these, although they may be below its limit.
pub(super) fn is_open(case: &Seen<'_>, ongoing: &[&DiagnosticEpisode]) -> bool {
    let incident = ongoing.iter().find(|episode| episode.signal == case.wait);
    incident.is_some_and(|episode| case.goes_on_below_the_limit(episode.last_shown_by()))
}

fn slow_work<'a>(
    signals: Vec<(DiagnosticSignal, &'a ActivityObservation)>,
    long: &[LongRequest],
    ongoing: &[&DiagnosticEpisode],
) -> Vec<Seen<'a>> {
    let rows: Vec<_> = signals.iter().map(|(_, row)| *row).collect();
    let open = ongoing.iter().filter(|episode| episode.signal.is_only_slow()).filter_map(|episode| {
        Some(OpenRuns { id: *episode, request: episode.signal.activity_key()?, case: episode.long_runs() })
    });
    let seen = |work: SameWork<'a, &DiagnosticEpisode, ActivityObservation>| {
        let own = || signals.iter().find(|(_, row)| row.key == work.longest.key).map(|(signal, _)| signal.clone());
        let wait = work.continues.map(|episode| episode.signal.clone()).or_else(own)?;
        Some(Seen { wait, shown_by: work.longest, waiting: work.runs, counted: None })
    };
    same_work(&rows, long, open).into_iter().filter_map(seen).collect()
}

/// The points of a follow-up read that have an incident or are worth one. The read isn't one of the polls, so it can't
/// show that many still wait.
pub(super) fn points_worth_a_case<T>(
    points: Vec<(DiagnosticEpisode, T)>,
    is_open: impl Fn(&DiagnosticEpisode) -> bool,
) -> impl Iterator<Item = (DiagnosticEpisode, T)> {
    let candidates = points.iter().map(|(point, _)| {
        let seen = point.signal.seen_by_read();
        let waiting = seen.map(|seen| Waiting::one(seen.key, seen.waited)).unwrap_or_default();
        Candidate { wait: &point.signal, waiting, is_open: is_open(point) }
    });
    let worth = worth_opening(&candidates.collect::<Vec<_>>(), &BTreeSet::new());
    points.into_iter().enumerate().filter(move |(at, _)| worth.cases.contains(at)).map(|(_, point)| point)
}

impl DiagnosticEpisode {
    pub(super) fn is_shown_by(&self, request: &ActivityKey) -> bool {
        self.last_shown_by() == Some(request)
    }

    /// The request that the last poll of the incident showed it by.
    fn last_shown_by(&self) -> Option<&ActivityKey> {
        match &self.latest.native_key {
            NativeRecordIdentity::Activity(key) => Some(key),
            _ => None,
        }
    }

    /// Only a poll with everybody who waits can show that nobody waits behind the session any more.
    pub(in crate::telemetry) fn has_ended(&self, frame: &ActivityFrameEvidence<'_>, waits: &LockWaits<'_>) -> bool {
        if let Some(case) = self.repeated_runs() {
            return case.runs.iter().all(|run| frame.proves_absence(&run.request));
        }
        if let Some(contended) = self.signal.contended() {
            let sees_all = frame.sees_all(SessionKind::Waits);
            return nobody_waits_for(frame.index(), sees_all, &contended, self.last_shown_by());
        }
        let Some(case) = open_case(self, frame) else { return self.signal.has_ended(frame) };
        if self.goes_on_in.is_some() {
            return waits.show(&case);
        }
        if case.head.is_some() || case.queue.is_some() {
            return waits.exclude(&case);
        }
        self.signal.has_ended(frame)
    }

    /// One more poll saw somebody wait for the same as this case, or a request that this case is about take too long.
    /// `already` is how many polls before saw it without a case.
    pub(super) fn count_sample(
        &mut self,
        seen: &[&ActivityObservation],
        long: &[LongRequest],
        already: u32,
        watch: &PollWatch,
    ) {
        if self.signal.is_only_slow() {
            let case = too_long_again(self.long_runs(), seen, long, watch);
            if asks_about_another_run(self.long_runs(), &case, self.has_answer(), self.issue.as_ref()) {
                (self.analysis, self.issue) = (DiagnosticAnalysisStatus::Pending, None);
            }
            self.recurrence = Some(Recurrence::Runs(case));
            return;
        }
        if self.signal.asks_about_its_request() && names_the_first(seen, self.issue.as_ref()) {
            (self.analysis, self.issue) = (DiagnosticAnalysisStatus::Pending, None);
        }
        let Some(contended) = self.signal.contended() else { return };
        let waiters = u32::try_from(seen.len()).unwrap_or(u32::MAX);
        let case = seen_again(self.seen_waits(), contended, waiters, already, watch);
        if self.signal.asks_about_its_request() && asks_again(&case, self.has_answer(), self.issue.as_ref()) {
            (self.analysis, self.issue) = (DiagnosticAnalysisStatus::Pending, None);
        }
        self.recurrence = Some(Recurrence::Wait(case));
    }

    /// Whether a later poll can raise its general question once more, although a read for it has ended.
    pub fn may_ask_again(&self) -> bool {
        let comes_back = self.seen_waits().is_some() || self.long_runs().is_some_and(|runs| !runs.keys.is_empty());
        let has_question = self.signal.asks_about_its_request();
        comes_back && has_question && may_ask_again(self.has_answer(), self.analysis.needs_work(), self.issue.as_ref())
    }

    /// The same for one of its further questions: it came too late, and a later poll can see others wait.
    pub fn may_ask_about_the_next(&self, question: &SourceReadFocus) -> bool {
        self.seen_waits().is_some() && self.source_reads.came_too_late(question)
    }
}

impl SourceReadFocus {
    /// Whether it may be asked now. Only some of the polls ask again what came too late about an earlier request.
    pub(in crate::telemetry) fn has_its_turn(&self, episode: &DiagnosticEpisode) -> bool {
        let came_too_late = |stage: &SourceReadStage| stage.focus.question == self.question && stage.came_too_late();
        !episode.source_reads.iter().any(came_too_late) || episode.seen_waits().is_some_and(is_time_to_ask_again)
    }
}

fn open_case<'e>(
    episode: &'e DiagnosticEpisode,
    frame: &ActivityFrameEvidence<'_>,
) -> Option<OpenCase<'e, &'e DiagnosticEpisode>> {
    let DiagnosticSignal::LockWait { key, head } = &episode.signal else { return None };
    // If the server's clock went back, this read says nothing about how long ago it was. Everybody then counts.
    let ago = UtcInstant::parse(&frame.native().at).ok().map(|at| at.datetime() - episode.last_seen_at.datetime());
    let last_shown_ms_ago = ago.and_then(|ago| u64::try_from(ago.num_milliseconds()).ok()).unwrap_or(0);
    let last_shown_by = episode.last_shown_by();
    Some(OpenCase {
        id: episode,
        request: key,
        head: head.as_ref(),
        queue: episode.queue.as_ref(),
        first_seen_at: &episode.first_seen_at,
        last_shown_by,
        last_shown_ms_ago,
    })
}

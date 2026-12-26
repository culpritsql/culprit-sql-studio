//! Keeps each group of waits as one episode. `culprit_checks::blocking` decides which of them goes on.
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, DiagnosticEpisode, DiagnosticSignal};
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::blocking::{
    Candidate, OpenCase, SharedWait, WaitCase, Waiting, Waits, asks_again, is_same_trouble, may_ask_again, seen_again,
    shared_waits, too_long_again, worth_opening,
};
use culprit_protocol::{
    DiagnosticAnalysisStatus, NativeRecordIdentity,
    blocking::{LongRequest, PollWatch},
    diagnostic_revision::Recurrence,
};
use std::collections::BTreeSet;

pub(in crate::telemetry) type LockWaits<'a> = Waits<'a, ActivityObservation>;

pub(in crate::telemetry) fn lock_waits<'a>(frame: &ActivityFrameEvidence<'a>) -> LockWaits<'a> {
    Waits::for_locks(frame.index(), frame.sees_every_session())
}

/// What each case is about, and the request that shows it in this poll.
pub(super) type Seen<'a> = SharedWait<'a, DiagnosticSignal, ActivityObservation>;

/// One case for everything that others wait for behind the same session.
pub(super) fn behind_sessions<'a, 'e>(
    waits: &LockWaits<'a>,
    ongoing: impl Iterator<Item = &'e DiagnosticEpisode>,
) -> Vec<Seen<'a>> {
    let signal = |case: WaitCase<'a, &DiagnosticEpisode, ActivityObservation>| {
        let signal = match case.continues {
            Some(episode) => episode.signal.clone(),
            None => DiagnosticSignal::LockWait { key: case.shown_by.key.clone(), head: case.head },
        };
        Seen { wait: signal, shown_by: case.shown_by, waiting: case.waiting }
    };
    waits.cases(ongoing.filter_map(open_case)).into_iter().map(signal).collect()
}

/// One case for everybody who waits for the same resource. It goes on with the signal that opened it. Every other signal
/// is about its own request.
pub(super) fn of_requests<'a>(
    signals: Vec<(DiagnosticSignal, &'a ActivityObservation)>,
    ongoing: &[&DiagnosticEpisode],
) -> Vec<Seen<'a>> {
    let (contended, own): (Vec<_>, Vec<_>) =
        signals.into_iter().partition(|(signal, _)| signal.contended_resource().is_some());
    let shared = shared_waits(contended, DiagnosticSignal::contended_resource).into_iter().map(|shared| {
        let goes_on = |episode: &&&DiagnosticEpisode| {
            let resource = shared.wait.contended_resource();
            episode.seen_waits().zip(resource).is_some_and(|(case, resource)| is_same_trouble(case, resource))
        };
        let opened = ongoing.iter().find(goes_on).map(|episode| episode.signal.clone());
        Seen { wait: opened.unwrap_or(shared.wait), shown_by: shared.shown_by, waiting: shared.waiting }
    });
    own.into_iter()
        .map(|(signal, row)| Seen { wait: signal, shown_by: row, waiting: vec![row] })
        .chain(shared)
        .collect()
}

/// The points of a follow-up read that have an incident or are worth one. The read isn't one of the polls, so it can't
/// show that many still wait.
pub(super) fn points_worth_a_case<T>(
    points: Vec<(DiagnosticEpisode, T)>,
    is_open: impl Fn(&str) -> bool,
) -> impl Iterator<Item = (DiagnosticEpisode, T)> {
    let candidates = points.iter().map(|(point, _)| {
        let waited = point.signal.task_point().map(|task| task.waited());
        let waiting = waited.map(|(key, waited)| Waiting::one(key, waited)).unwrap_or_default();
        Candidate { wait: &point.signal, waiting, is_open: is_open(&point.id) }
    });
    let worth = worth_opening(&candidates.collect::<Vec<_>>(), &BTreeSet::new());
    points.into_iter().enumerate().filter(move |(at, _)| worth.cases.contains(at)).map(|(_, point)| point)
}

impl DiagnosticEpisode {
    /// One more poll saw somebody wait for the resource of this case, or a request that this case is about take too long.
    pub(super) fn count_sample(&mut self, seen: &[&ActivityObservation], long: &[LongRequest], watch: &PollWatch) {
        if self.signal.is_only_slow() {
            self.recurrence = Some(Recurrence::Runs(too_long_again(self.long_runs(), seen, long, watch)));
            return;
        }
        let Some(resource) = self.signal.contended_resource() else { return };
        let waiters = u32::try_from(seen.len()).unwrap_or(u32::MAX);
        let case = seen_again(self.seen_waits(), resource, waiters, watch);
        if asks_again(&case, self.report.is_some(), self.issue.as_ref()) {
            (self.analysis, self.issue) = (DiagnosticAnalysisStatus::Pending, None);
        }
        self.recurrence = Some(Recurrence::Wait(case));
    }

    /// Whether a later poll can raise its general question once more, although a read for it has ended.
    pub fn may_ask_again(&self) -> bool {
        self.seen_waits().is_some()
            && may_ask_again(self.report.is_some(), self.analysis.needs_work(), self.issue.as_ref())
    }
}

fn open_case(episode: &DiagnosticEpisode) -> Option<OpenCase<'_, &DiagnosticEpisode>> {
    let DiagnosticSignal::LockWait { key, head } = &episode.signal else { return None };
    let last_shown_by = match &episode.latest.native_key {
        NativeRecordIdentity::Activity(key) => Some(key),
        _ => None,
    };
    Some(OpenCase { id: episode, request: key, head: head.as_ref(), last_shown_by })
}

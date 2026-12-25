//! Keeps each group of waits as one episode. `culprit_checks::blocking` decides which of them goes on.
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, DiagnosticEpisode, DiagnosticSignal};
use culprit_checks::blocking::{
    OpenCase, SharedWait, WaitCase, Waits, asks_again, is_same_trouble, seen_again, shared_waits,
};
use culprit_protocol::{DiagnosticAnalysisStatus, NativeRecordIdentity, blocking::PollWatch};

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
        Seen { wait: signal, shown_by: case.shown_by, waiters: 1 }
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
            episode.recurrence.as_ref().zip(resource).is_some_and(|(case, resource)| is_same_trouble(case, resource))
        };
        let opened = ongoing.iter().find(goes_on).map(|episode| episode.signal.clone());
        Seen { wait: opened.unwrap_or(shared.wait), shown_by: shared.shown_by, waiters: shared.waiters }
    });
    let own = own.into_iter().map(|(signal, row)| Seen { wait: signal, shown_by: row, waiters: 1 });
    own.chain(shared).collect()
}

impl DiagnosticEpisode {
    /// One more poll saw somebody wait for the resource of this case.
    pub(super) fn count_sample(&mut self, waiters: u32, watch: &PollWatch) {
        let Some(resource) = self.signal.contended_resource() else { return };
        let case = seen_again(self.recurrence.as_ref(), resource, waiters, watch);
        if asks_again(&case, self.report.is_some(), self.issue.as_ref()) {
            (self.analysis, self.issue) = (DiagnosticAnalysisStatus::Pending, None);
        }
        self.recurrence = Some(case);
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

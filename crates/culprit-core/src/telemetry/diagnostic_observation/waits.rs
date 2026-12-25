//! Keeps each group of lock waits as one episode. `culprit_checks::blocking` decides which of them goes on.
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, DiagnosticEpisode, DiagnosticSignal};
use culprit_checks::blocking::{OpenCase, WaitCase, Waits};
use culprit_protocol::NativeRecordIdentity;

pub(in crate::telemetry) type LockWaits<'a> = Waits<'a, ActivityObservation>;

pub(in crate::telemetry) fn lock_waits<'a>(frame: &ActivityFrameEvidence<'a>) -> LockWaits<'a> {
    Waits::for_locks(frame.index(), frame.sees_every_session())
}

/// What each case is about, and the request that shows it in this poll.
pub(super) fn signals<'a, 'e>(
    waits: &LockWaits<'a>,
    ongoing: impl Iterator<Item = &'e DiagnosticEpisode>,
) -> Vec<(DiagnosticSignal, &'a ActivityObservation)> {
    let signal = |case: WaitCase<'a, &DiagnosticEpisode, ActivityObservation>| {
        let signal = match case.continues {
            Some(episode) => episode.signal.clone(),
            None => DiagnosticSignal::LockWait { key: case.shown_by.key.clone(), head: case.head },
        };
        (signal, case.shown_by)
    };
    waits.cases(ongoing.filter_map(open_case)).into_iter().map(signal).collect()
}

fn open_case(episode: &DiagnosticEpisode) -> Option<OpenCase<'_, &DiagnosticEpisode>> {
    let DiagnosticSignal::LockWait { key, head } = &episode.signal else { return None };
    let last_shown_by = match &episode.latest.native_key {
        NativeRecordIdentity::Activity(key) => Some(key),
        _ => None,
    };
    Some(OpenCase { id: episode, request: key, head: head.as_ref(), last_shown_by })
}

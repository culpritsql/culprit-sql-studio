//! Leaves a case to another target that watches the same server. `culprit_checks::blocking` decides which of them has it.
use super::waits::{self, LockWaits, Seen};
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation, DiagnosticEpisode, DiagnosticSignal};
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::blocking::{OnThisServer, TwoPolls};
use culprit_model::UtcInstant;
use culprit_protocol::{
    blocking::{CaseLink, KnownBy, LongRequest},
    diagnostic_revision::TroubleOf,
};

/// What this poll shows of the incidents that the other targets have open.
pub(super) struct Elsewhere<'a, 'p> {
    others: &'p OnThisServer<DiagnosticEpisode>,
    seen: Vec<Seen<'a>>,
}

impl<'a, 'p> Elsewhere<'a, 'p> {
    /// They go on by the same rules as the incidents of this target.
    pub(super) fn new(
        others: &'p OnThisServer<DiagnosticEpisode>,
        (frame, locks): (&ActivityFrameEvidence<'a>, &LockWaits<'a>),
        of_requests: Vec<(DiagnosticSignal, &'a ActivityObservation)>,
        polls: TwoPolls<'_>,
        long: &[LongRequest],
    ) -> Self {
        let open: Vec<_> = others.open().collect();
        let mut seen = Vec::new();
        if !open.is_empty() {
            seen = waits::behind_sessions(frame, locks, open.iter().copied()).0;
            seen.extend(waits::of_requests(of_requests, polls, long, &open));
        }
        Self { others, seen }
    }

    pub(super) fn has(&self, case: &Seen<'_>, at: &UtcInstant) -> bool {
        let (of, database) = (case.wait.declared().of, case.shown_by.database.as_deref());
        let same = self.same(case);
        self.others.takes(of, database, at, |episode| last_seen(&same, episode))
    }

    /// The server's incident in which this open one goes on.
    pub(super) fn at_the_server(&self, case: &Seen<'_>, at: &UtcInstant) -> Option<CaseLink> {
        let same = self.same(case);
        self.others.at_the_server(case.wait.declared().of, at, |episode| last_seen(&same, episode)).map(link)
    }

    /// What this poll shows of the others' incidents about the same.
    fn same(&self, case: &Seen<'_>) -> Vec<&Seen<'a>> {
        let trigger = case.wait.declared().trigger;
        let is_same = |there: &&Seen<'a>| {
            there.wait.declared().trigger == trigger
                && there.waiting.iter().any(|row| case.waiting.iter().any(|waiting| waiting.key == row.key))
        };
        self.seen.iter().filter(is_same).collect()
    }
}

fn last_seen<'e>(same: &[&Seen<'_>], episode: &'e DiagnosticEpisode) -> Option<&'e UtcInstant> {
    same.iter().any(|there| there.wait == episode.signal).then_some(&episode.last_seen_at)
}

/// The same for what a server counts or records itself. A read of that kind names no database, and only the trouble of the
/// whole server can be the same one in two of them.
pub(super) fn is_elsewhere(
    others: &OnThisServer<DiagnosticEpisode>,
    signal: &DiagnosticSignal,
    at: &UtcInstant,
) -> bool {
    let of = signal.declared().of;
    of == TroubleOf::Server
        && others.takes(of, None, at, |episode| is_same(&episode.signal, signal).then_some(&episode.last_seen_at))
}

/// The server's incident in which one goes on that a database has about what the server counts.
pub(super) fn at_the_server(
    others: &OnThisServer<DiagnosticEpisode>,
    signal: &DiagnosticSignal,
    at: &UtcInstant,
) -> Option<CaseLink> {
    let has_it = |episode: &DiagnosticEpisode| is_same(&episode.signal, signal);
    let of = signal.declared().of;
    others.at_the_server(of, at, |episode| has_it(episode).then_some(&episode.last_seen_at)).map(link)
}

fn is_same(one: &DiagnosticSignal, other: &DiagnosticSignal) -> bool {
    use DiagnosticSignal::OriginalObservation;
    let (OriginalObservation { condition: one, .. }, OriginalObservation { condition: other, .. }) = (one, other)
    else {
        return false;
    };
    one.is_same_trouble(other)
}

fn link(episode: &DiagnosticEpisode) -> CaseLink {
    let (id, first_seen_at) = (episode.id.clone(), episode.first_seen_at.clone());
    CaseLink { id, first_seen_at, known_by: KnownBy::Server }
}

#[cfg(test)]
mod tests {
    use super::{DiagnosticSignal, is_same};
    use crate::telemetry::{DiagnosticOriginalCondition, EngineIncident, ProviderIncident};
    use culprit_model::NativeIdentity;
    use culprit_mysql_knowledge::{diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlChannelFailure};
    use culprit_protocol::NativeRecordIdentity;

    /// Nothing of this incident can change, so it doesn't say to what it happens. It's still about its own channel.
    #[test]
    fn another_stopped_channel_of_the_same_server_is_another_trouble() {
        let stopped = |channel: &str| {
            let failure = MysqlChannelFailure {
                channel: channel.into(),
                receiver: Some(1236),
                applier: None,
                refused_login: None,
                source_purged: false,
            };
            let incident =
                ProviderIncident::Engine(EngineIncident::Mysql(MysqlDiagnosticIncident::ChannelStopped(failure)));
            DiagnosticSignal::OriginalObservation {
                condition: DiagnosticOriginalCondition::Provider { incident },
                native_key: NativeRecordIdentity::Replication {
                    source: culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE.into(),
                    key: NativeIdentity::new(channel).key().unwrap(),
                },
            }
        };
        assert!(is_same(&stopped("eu-west"), &stopped("eu-west")));
        assert!(!is_same(&stopped("eu-west"), &stopped("us-east")));
    }
}

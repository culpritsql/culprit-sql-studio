//! Closed positive source conditions feed the existing journal. They never authorize a new native question.
use super::{
    Baseline, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticObservationUpdate, DiagnosticRecoveryProof, DiagnosticSignal, OriginalEvidence, ReplicationHistoryFrame,
    Result, TelemetryRecord, invalid, one_target,
};
use crate::telemetry::DiagnosticScope;
use crate::telemetry::diagnostics::OriginalCaptureClassifier;
use crate::telemetry::{
    CounterIncidentFrame, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticReport,
    OriginalObservationVerdict, ProviderIncident,
    counter_history::{self, Compared},
};
use culprit_check_kit::incident_limit::LimitedIncident;
use culprit_checks::blocking::{OnThisServer, was_recorded_before};
use culprit_protocol::DiagnosticOriginals;
use culprit_protocol::diagnostic_revision::{GroupExtent, OriginalGroups, OriginalState, RevisionEpisode};
use std::collections::BTreeSet;
use std::sync::Arc;

pub type DiagnosticOriginalRow<'a> = culprit_protocol::DiagnosticOriginalRow<'a, TelemetryRecord>;

/// A complete immutable input roster qualifies request generations once before any point is selected.
/// The caller still authenticates the original manifest; this owner never opens a source or grants an action.
pub struct DiagnosticOriginalEvidence {
    pressure: Option<ReplicationHistoryFrame>,
    counter_history: Option<CounterIncidentFrame>,
    groups: OriginalGroups<DiagnosticSignal, OriginalObservationVerdict>,
    scope: Arc<DiagnosticScope>,
}

impl DiagnosticOriginalEvidence {
    pub fn new(
        source: &CollectionDescription,
        input: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Self> {
        let scope = Arc::new(source.diagnostic_scope()?);
        let DiagnosticPopulation::Source { source: kind, .. } = scope.population else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        let originals = DiagnosticOriginals::new(source, input, rows)?;
        let classifier = OriginalCaptureClassifier::new(kind, &originals)?;
        let groups = OriginalGroups::classify(
            &originals,
            kind.acquisition(&originals)?,
            |row| {
                let state = if let Some(condition) = classifier.condition(row.record) {
                    let moment = condition.moment(source, row.record);
                    let native_key = row.reference.native_key.clone();
                    let signal = DiagnosticSignal::OriginalObservation { condition, native_key };
                    match moment {
                        Some(moment) => OriginalState::Happened(signal, moment),
                        None => OriginalState::Signal(signal),
                    }
                } else if kind.observes_healthy(source, row.record) {
                    OriginalState::Healthy
                } else if let Some((work, says)) = kind.work(source, row.record) {
                    OriginalState::Work(work?, says)
                } else {
                    OriginalState::Unclassified
                };
                Ok(state)
            },
            |signal, record| OriginalObservationVerdict::from_record(signal, source, record),
            |signal, records| {
                let DiagnosticSignal::OriginalObservation { condition, .. } = signal else {
                    return GroupExtent {
                        opens_a_case: false,
                        often: None,
                        is_named_by_its_time: false,
                        opens_if_shown_again: false,
                        sampled: vec![],
                    };
                };
                let (limit, seen) = (condition.incident_limit(), classifier.extent(records));
                // The next read can bring the ones that are still missing, so its times decide it and not this count.
                let often = limit.often();
                let moment = records.first().and_then(|row| condition.moment(source, row));
                GroupExtent {
                    opens_a_case: often.is_some() || limit.is_reached_by(&seen),
                    often,
                    is_named_by_its_time: moment.is_some_and(|moment| condition.is_named_by(&moment)),
                    opens_if_shown_again: limit.opens_if_shown_again(&seen),
                    sampled: seen.sampled,
                }
            },
            |record| classifier.extent(&[record]).count.unwrap_or_default(),
        )?;
        Ok(Self {
            pressure: ReplicationHistoryFrame::from_verified(&originals)?,
            counter_history: counter_history::counter_frame(&originals, &scope)?,
            groups,
            scope,
        })
    }
    /// What the reads before this one say about it. One read alone can't show that something goes on.
    pub fn with_history(
        mut self,
        previous: Option<&DiagnosticCheckpoint>,
        predecessors: &[ReplicationHistoryFrame],
    ) -> Result<Self> {
        if let Some(before) = previous {
            let (scope, at) = (self.scope.key()?, self.groups.observed_at()?.clone());
            self.groups.confirm_crowds(|trouble| was_recorded_before(&before.recorded, &scope, trouble, &at));
        }
        self.with_replication_history(previous, predecessors)
    }

    /// Leaves out what another target of this server has or opens. A history doesn't say when it was read, so nobody can
    /// say what the others knew by then.
    pub fn beside(mut self, others: Option<&OnThisServer<DiagnosticEpisode>>) -> Self {
        if let Some((others, at)) = others.zip(self.groups.observed_at().ok().cloned()) {
            self.groups.leave_to_others(
                |signal| one_target::is_elsewhere(others, signal, &at),
                |signal| one_target::at_the_server(others, signal, &at),
            );
        }
        self
    }

    fn with_replication_history(
        mut self,
        previous: Option<&DiagnosticCheckpoint>,
        predecessors: &[ReplicationHistoryFrame],
    ) -> Result<Self> {
        let Some(frame) = &self.pressure else { return Ok(self) };
        let mut owned = BTreeSet::new();
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes) {
            let Some(trigger) = episode.signal.replication_pressure() else { continue };
            if !episode.history().is_known_in(&self.scope) || episode.lifecycle.has_ended() {
                continue;
            }
            let key = episode.signal.key()?;
            owned.insert(key);
            if let Some(reference) = frame.persisting(trigger) {
                self.groups.record(episode.signal.clone(), reference.clone(), true)?;
            }
        }
        let preceding = frame.preceding(predecessors)?;
        let member_incidents = super::replication_pressure::member_incidents(frame, &preceding);
        for trigger in frame.confirmed_from(&preceding)? {
            let reference = trigger.confirmation.reference.clone();
            let incident = ProviderIncident::ReplicationPressure { trigger: Box::new(trigger) };
            let opens_a_case = incident.opens_an_incident();
            let condition = DiagnosticOriginalCondition::Provider { incident };
            let signal = DiagnosticSignal::OriginalObservation { condition, native_key: reference.native_key.clone() };
            let key = signal.key()?;
            if !owned.contains(&key) {
                self.groups.record(signal, reference, opens_a_case)?;
            }
        }
        self.add_counter_incidents(member_incidents.into_iter().map(ProviderIncident::Engine))?;
        Ok(self)
    }

    /// What the counters of the captures before this one add. An open incident about something that lasts is followed with
    /// what was usual when it opened, so the same trouble opens no second one beside it.
    pub fn with_counter_predecessors(
        mut self,
        previous: Option<&DiagnosticCheckpoint>,
        preceding: &[CounterIncidentFrame],
    ) -> Result<Self> {
        let Some(current) = self.counter_history.as_ref() else { return Ok(self) };
        let mut changes: Vec<_> = current.changes_since(preceding).into_iter().map(ProviderIncident::Engine).collect();
        let before = current.directly_before(preceding);
        if before.is_some() {
            self.groups.compare_with_the_read_before();
        }
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes) {
            let Some(opened) = episode.signal.counter_interval() else { continue };
            if episode.lifecycle.has_ended() || opened.series().is_none() || !episode.history().is_known_in(&self.scope)
            {
                continue;
            }
            changes.retain(|change| !episode.signal.is_about_change(change));
            match before.and_then(|before| episode.signal.compared(before, current.readings())) {
                Some(Compared { rows, is_over: true }) => self.groups.record_improved(&episode.signal, rows)?,
                Some(Compared { rows, is_over: false }) => {
                    self.groups.record_change(episode.signal.clone(), rows, None, true)?;
                }
                None => {}
            }
        }
        self.add_counter_incidents(changes)?;
        Ok(self)
    }

    pub(in crate::telemetry) fn add_counter_incidents(
        &mut self,
        incidents: impl IntoIterator<Item = ProviderIncident>,
    ) -> Result<()> {
        for incident in incidents.into_iter().filter(|change| !counter_history::is_everyday(change)) {
            let opens_a_case = incident.opens_an_incident();
            let condition = DiagnosticOriginalCondition::Provider { incident };
            let change = condition.counter_interval().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            let (evidence, happened) = (change.evidence(), change.happened()?);
            let (rows, native_key) = (counter_history::both_rows(evidence), evidence.subject().native_key.clone());
            let signal = DiagnosticSignal::OriginalObservation { condition, native_key };
            self.groups.record_change(signal, rows, happened, opens_a_case)?;
        }
        Ok(())
    }
    pub fn counter_frame(&self) -> Option<&CounterIncidentFrame> {
        self.counter_history.as_ref()
    }
    /// Transfer the verified history when a journal pin is needed solely as a predecessor.
    pub fn into_counter_frame(self) -> Option<CounterIncidentFrame> {
        self.counter_history
    }

    pub fn replication_frame(&self) -> Option<&ReplicationHistoryFrame> {
        self.pressure.as_ref()
    }

    /// Whether this read opens the incident. So the incident also has everything else that this read found out.
    pub fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        Ok(episode.scope == *self.scope && episode.is_valid() && self.groups.opens(&episode.signal, &episode.first)?)
    }

    /// Whether something of this read may belong to an earlier incident whose history nobody can say.
    pub fn lacks_history(&self, known: impl Fn(&str) -> bool) -> Result<bool> {
        self.groups.lacks_history(&self.scope, known)
    }

    pub fn group_keys(&self) -> Result<Vec<String>> {
        self.groups.historical_keys(&self.scope)
    }

    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(report @ DiagnosticReport::OriginalObservation { observation, peers, .. }) = &episode.report else {
            return false;
        };
        let is_known = episode.history().is_known_in(&self.scope);
        if !is_known || !episode.is_valid() || observation != &episode.latest {
            return false;
        }
        if let Some(trigger) = episode.signal.replication_pressure() {
            return peers.is_empty()
                && self.pressure.as_ref().and_then(|frame| frame.persisting(trigger)) == Some(observation);
        }
        self.groups.matches(&episode.signal, report)
    }

    /// The same for an incident of a counter, if nothing but the read before is at hand. The archive has authenticated the
    /// change that opened it.
    pub fn matches_compared_episode(&self, episode: &DiagnosticEpisode, before: &Self) -> Result<bool> {
        let Some(opened) = episode.signal.counter_interval() else { return Ok(false) };
        if !episode.history().is_known_in(&self.scope) || !episode.is_valid() {
            return Ok(false);
        }
        let rows = if episode.latest == episode.first {
            Some(counter_history::both_rows(opened.evidence()))
        } else {
            let both = opened.neighbours(before, self)?;
            let shown = both.and_then(|[before, now]| episode.signal.compared(before, now));
            shown.filter(|shown| !shown.is_over).map(|shown| shown.rows)
        };
        let Some(DiagnosticReport::OriginalObservation {
            observation,
            peers,
            left_out: 0,
            definitions,
            compared_with: Some(compared_with),
            verdict: None,
        }) = &episode.report
        else {
            return Ok(false);
        };
        Ok(peers.is_empty()
            && definitions.is_empty()
            && observation == &episode.latest
            && rows.is_some_and(|rows| &rows.observation == observation && rows.compared_with == **compared_with))
    }

    /// The proof that something is over which two reads show together.
    pub fn compared_recovery_proof(
        &self,
        episode: &DiagnosticEpisode,
        before: &Self,
    ) -> Result<Option<DiagnosticRecoveryProof>> {
        let Some(opened) = episode.signal.counter_interval() else { return Ok(None) };
        let both = opened.neighbours(before, self)?;
        let shown = both.and_then(|[before, now]| episode.signal.compared(before, now));
        Ok(shown
            .filter(|shown| shown.is_over)
            .and_then(|shown| self.groups.improvement_proof(&self.scope, episode.history(), &shown.rows)))
    }

    pub fn recovery_proof(&self, episode: &DiagnosticEpisode) -> Option<DiagnosticRecoveryProof> {
        self.groups.recovery_proof(&self.scope, episode.history(), |trigger| self.pressure.as_ref()?.recovery(trigger))
    }
}

impl OriginalEvidence for DiagnosticOriginalEvidence {
    fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        Self::starts_episode(self, episode)
    }

    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        Self::matches_episode(self, episode)
    }

    fn confirms_recovery(&self, episode: &DiagnosticEpisode, proof: &DiagnosticRecoveryProof) -> bool {
        self.recovery_proof(episode).as_ref() == Some(proof)
    }

    /// One observation isn't about an hour.
    fn confirms_whole_hour(&self, _: &DiagnosticEpisode) -> bool {
        false
    }
}

/// Reconcile original observation groups inside the existing bounded checkpoint. Repeated slots or native
/// aggregate fragments revise one group; none of these counts is a proven distinct-event or execution count.
pub fn observe_diagnostic_original(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticOriginalRow<'_>],
    previous: Option<&DiagnosticCheckpoint>,
    historical: &[DiagnosticEpisode],
    analyzed_at: &str,
) -> Result<DiagnosticObservationUpdate> {
    DiagnosticOriginalEvidence::new(source, input, rows)?.with_history(previous, &[])?.observe(
        previous,
        historical,
        analyzed_at,
    )
}

impl DiagnosticOriginalEvidence {
    pub fn observe(
        &self,
        previous: Option<&DiagnosticCheckpoint>,
        historical: &[DiagnosticEpisode],
        analyzed_at: &str,
    ) -> Result<DiagnosticObservationUpdate> {
        if previous.is_some_and(|checkpoint| checkpoint.target != self.scope.target) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let (input, at) = (self.groups.input(), self.groups.observed_at()?);
        let batch = Baseline::admit(previous, historical, &self.scope, input, at, analyzed_at)?;
        let commit = batch.originals(
            &self.groups,
            |trigger| self.pressure.as_ref()?.recovery(trigger),
            culprit_checks::blocking::case_of,
            culprit_checks::following::is_unseen_for_long,
        )?;
        Ok(commit.with_focuses(Vec::new()))
    }
}

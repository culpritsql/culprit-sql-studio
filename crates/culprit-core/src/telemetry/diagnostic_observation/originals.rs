//! Closed positive source conditions feed the existing journal. They never authorize a new native question.
use super::{
    Baseline, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticObservationUpdate, DiagnosticRecoveryProof, DiagnosticSignal, OriginalEvidence, ReplicationHistoryFrame,
    Result, TelemetryRecord, invalid,
};
use crate::telemetry::DiagnosticScope;
use crate::telemetry::diagnostics::OriginalCaptureClassifier;
use crate::telemetry::{
    CounterIncidentFrame, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticReport, DiagnosticSourceKind,
    EngineIncident, OriginalObservationVerdict, ProviderIncident, counter_history,
};
use culprit_check_kit::incident_limit::LimitedIncident;
use culprit_checks::blocking::was_recorded_before;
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
                if let Some(condition) = classifier.condition(row.record) {
                    let moment = condition.moment(source, row.record);
                    let native_key = row.reference.native_key.clone();
                    let signal = DiagnosticSignal::OriginalObservation { condition, native_key };
                    match moment {
                        Some(moment) => OriginalState::Happened(signal, moment),
                        None => OriginalState::Signal(signal),
                    }
                } else if kind.observes_healthy(source, row.record) {
                    OriginalState::Healthy
                } else {
                    OriginalState::Unclassified
                }
            },
            |signal, record| OriginalObservationVerdict::from_record(signal, source, record),
            |signal, records| {
                let DiagnosticSignal::OriginalObservation { condition, .. } = signal else {
                    return GroupExtent { opens_a_case: false, least_times: None, is_crowd: false, sampled: None };
                };
                let (limit, seen) = (condition.incident_limit(), classifier.extent(records));
                GroupExtent {
                    opens_a_case: limit.is_reached_by(&seen),
                    least_times: limit.least_times(),
                    is_crowd: limit.is_crowd(&seen),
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
        let member_incidents = super::replication_pressure::member_incidents(frame, preceding.first().copied());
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
        self.add_counter_incidents(member_incidents)?;
        Ok(self)
    }

    pub fn with_counter_history(self, before: Option<&CounterIncidentFrame>) -> Result<Self> {
        self.with_counter_predecessors(before.map(std::slice::from_ref).unwrap_or_default())
    }
    pub fn with_counter_predecessors(mut self, preceding: &[CounterIncidentFrame]) -> Result<Self> {
        if let Some(current) = self.counter_history.as_ref() {
            self.add_counter_incidents(current.changes_since(preceding))?;
        }
        Ok(self)
    }

    pub(in crate::telemetry) fn add_counter_incidents(
        &mut self,
        incidents: impl IntoIterator<Item = EngineIncident>,
    ) -> Result<()> {
        for incident in incidents.into_iter().map(ProviderIncident::Engine) {
            let opens_a_case = incident.opens_an_incident();
            let condition = DiagnosticOriginalCondition::Provider { incident };
            let reference = condition
                .counter_interval()
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?
                .evidence()
                .after
                .clone();
            let signal = DiagnosticSignal::OriginalObservation { native_key: reference.native_key.clone(), condition };
            self.groups.record(signal, reference, opens_a_case)?;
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

    pub fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        Ok(episode.scope == *self.scope && episode.is_valid() && self.groups.opens(&episode.signal, &episode.first)?)
    }

    /// Without its earlier evidence, a known incident would look like a new one.
    pub fn leave_out_unknown(&mut self, known: impl Fn(&str) -> bool) -> Result<bool> {
        self.groups.leave_out_unknown(&self.scope, known)
    }

    pub fn group_keys(&self) -> Result<Vec<String>> {
        self.groups.historical_keys(&self.scope)
    }

    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(DiagnosticReport::OriginalObservation { observation, peers, left_out, definitions, verdict }) =
            &episode.report
        else {
            return false;
        };
        let has_texts = !definitions.is_empty();
        let is_known = episode.history().is_known_in(&self.scope);
        if !is_known || !episode.is_valid() || observation != &episode.latest || has_texts {
            return false;
        }
        if let Some(interval) = episode.signal.counter_interval() {
            return peers.is_empty() && observation == interval.evidence().after && interval.matches_frame(self);
        }
        if let Some(trigger) = episode.signal.replication_pressure() {
            return peers.is_empty()
                && self.pressure.as_ref().and_then(|frame| frame.persisting(trigger)) == Some(observation);
        }
        self.groups.matches(&episode.signal, observation, (peers, *left_out), *verdict)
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
        )?;
        Ok(commit.with_focuses(Vec::new()))
    }
}

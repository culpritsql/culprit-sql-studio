//! Closed positive source conditions feed the existing journal. They never authorize a new native question.
use super::{
    BTreeMap, BTreeSet, Baseline, CollectionDescription, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode,
    DiagnosticLifecycle, DiagnosticObservationUpdate, DiagnosticRecoveryProof, DiagnosticScope, DiagnosticSignal,
    ReplicationPressureFrame, Result, TelemetryRecord, invalid,
};
use crate::telemetry::diagnostics::{OriginalAcquisition, OriginalCaptureClassifier};
use crate::telemetry::{
    CounterIncidentFrame, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticReport, DiagnosticSourceKind,
    MAX_DIAGNOSTIC_INPUTS, OriginalObservationVerdict, ProviderIncident,
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{DiagnosticEvidenceRef, DiagnosticOriginals, NativeRecordIdentity};
use std::collections::btree_map::Entry;
use std::sync::Arc;

pub type DiagnosticOriginalRow<'a> = culprit_protocol::DiagnosticOriginalRow<'a, TelemetryRecord>;

/// A complete immutable input roster qualifies request generations once before any point is selected.
/// The caller still authenticates the original manifest; this owner never opens a source or grants an action.
pub struct DiagnosticOriginalEvidence {
    parent: DiagnosticCaptureRef,
    acquisition: OriginalAcquisition,
    cleared_boundary_source: Option<String>,
    healthy_subjects: std::collections::HashMap<NativeRecordIdentity, DiagnosticEvidenceRef>,
    pressure: Option<ReplicationPressureFrame>,
    counter_history: Option<CounterIncidentFrame>,
    groups: BTreeMap<String, OriginalGroup>,
    scope: Arc<DiagnosticScope>,
}
struct OriginalGroup {
    verdict: Option<OriginalObservationVerdict>,
    signal: DiagnosticSignal,
    observation: DiagnosticEvidenceRef,
    peers: Vec<DiagnosticEvidenceRef>,
}

impl OriginalGroup {
    fn new(
        signal: DiagnosticSignal,
        observation: DiagnosticEvidenceRef,
        verdict: Option<OriginalObservationVerdict>,
    ) -> Self {
        Self { signal, observation, verdict, peers: Vec::new() }
    }

    fn add_peer(&mut self, peer: &DiagnosticEvidenceRef) -> Result<()> {
        if 1 + self.peers.len() >= MAX_DIAGNOSTIC_INPUTS {
            return Err(DeliveryProblem::Capacity.error());
        }
        self.peers.push(peer.clone());
        Ok(())
    }

    fn report(&self) -> DiagnosticReport {
        DiagnosticReport::OriginalObservation {
            verdict: self.verdict,
            observation: self.observation.clone(),
            peers: self.peers.clone(),
        }
    }
}

fn cleared_boundary_source(
    kind: DiagnosticSourceKind,
    source: &CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<String> {
    if kind != DiagnosticSourceKind::Cleanup || !rows.iter().all(|row| row.record.operational().is_some()) {
        return None;
    }
    let snapshot = source.observation.snapshot()?;
    let points = rows.iter().filter_map(|row| row.record.operational()?.cleanup_boundary());
    culprit_mssql::operations::transactions::cleared_boundary(&source.target.engine(), &snapshot.sources, points)
        .map(str::to_owned)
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
        let mut healthy_subjects = std::collections::HashMap::new();
        let mut groups = BTreeMap::<String, OriginalGroup>::new();
        for row in rows {
            if let DiagnosticSourceKind::Provider(family) = kind
                && family.observes_healthy(source, row.record)
            {
                healthy_subjects.insert(row.reference.native_key.clone(), row.reference.clone());
            }
            let Some(condition) = classifier.condition(row.record) else { continue };
            let signal =
                DiagnosticSignal::OriginalObservation { condition, native_key: row.reference.native_key.clone() };
            match groups.entry(signal.key()?) {
                Entry::Vacant(slot) => {
                    let verdict = OriginalObservationVerdict::from_record(&signal, source, row.record);
                    slot.insert(OriginalGroup::new(signal, row.reference.clone(), verdict));
                }
                Entry::Occupied(mut slot) => slot.get_mut().add_peer(row.reference)?,
            }
        }
        Ok(Self {
            parent: input.clone(),
            acquisition: OriginalAcquisition::from_qualified(originals.source())?,
            cleared_boundary_source: cleared_boundary_source(kind, source, rows),
            healthy_subjects,
            pressure: ReplicationPressureFrame::from_verified(&originals)?,
            counter_history: CounterIncidentFrame::from_verified(&originals, &scope)?,
            groups,
            scope,
        })
    }
    pub fn with_replication_history(
        mut self,
        previous: Option<&DiagnosticCheckpoint>,
        predecessors: &[ReplicationPressureFrame],
    ) -> Result<Self> {
        let Some(frame) = &self.pressure else { return Ok(self) };
        let mut owned = BTreeSet::new();
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes) {
            let Some(trigger) = episode.signal.replication_pressure() else { continue };
            if episode.scope != *self.scope || episode.lifecycle == DiagnosticLifecycle::Resolved {
                continue;
            }
            let key = episode.signal.key()?;
            owned.insert(key.clone());
            if let Some(reference) = frame.persisting(trigger) {
                self.groups.insert(key, OriginalGroup::new(episode.signal.clone(), reference.clone(), None));
            }
        }
        let preceding = frame.preceding(predecessors)?;
        let member_incidents = frame.member_incidents(preceding.first().copied());
        for trigger in frame.confirmed_from(&preceding)? {
            let reference = trigger.confirmation.reference.clone();
            let condition = DiagnosticOriginalCondition::Provider {
                incident: ProviderIncident::ReplicationPressure { trigger: Box::new(trigger) },
            };
            let signal = DiagnosticSignal::OriginalObservation { condition, native_key: reference.native_key.clone() };
            let key = signal.key()?;
            if !owned.contains(&key) {
                self.groups.insert(key, OriginalGroup::new(signal, reference, None));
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
            self.add_counter_incidents(current.changes_with_predecessors(preceding))?;
        }
        Ok(self)
    }

    pub(in crate::telemetry) fn add_counter_incidents(
        &mut self,
        incidents: impl IntoIterator<Item = ProviderIncident>,
    ) -> Result<()> {
        for incident in incidents {
            let condition = DiagnosticOriginalCondition::Provider { incident };
            let reference = condition
                .counter_interval()
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?
                .evidence()
                .after
                .clone();
            let signal = DiagnosticSignal::OriginalObservation { native_key: reference.native_key.clone(), condition };
            self.groups.insert(signal.key()?, OriginalGroup::new(signal, reference, None));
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

    pub fn replication_frame(&self) -> Option<&ReplicationPressureFrame> {
        self.pressure.as_ref()
    }

    pub fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        let Some(group) = self.groups.get(&episode.signal.key()?) else {
            return Ok(false);
        };
        Ok(group.signal == episode.signal
            && group.observation == episode.first
            && episode.scope == *self.scope
            && episode
                .signal
                .replication_pressure()
                .is_none_or(|trigger| trigger.confirmation.reference == episode.first)
            && episode.signal.counter_interval().is_none_or(|interval| interval.evidence().after == &episode.first))
    }

    pub fn group_keys(&self) -> Result<Vec<String>> {
        self.groups
            .values()
            .filter(|group| group.signal.is_capture_point() && group.signal.counter_interval().is_none())
            .map(|group| group.signal.original_group_key(&self.scope))
            .collect()
    }
    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(DiagnosticReport::OriginalObservation { observation, peers, verdict }) = &episode.report else {
            return false;
        };
        if episode.scope != *self.scope || !episode.is_valid() || observation != &episode.latest {
            return false;
        }
        if let Some(interval) = episode.signal.counter_interval() {
            return peers.is_empty() && observation == interval.evidence().after && interval.matches_frame(self);
        }
        if let Some(trigger) = episode.signal.replication_pressure() {
            return peers.is_empty()
                && self.pressure.as_ref().and_then(|frame| frame.persisting(trigger)) == Some(observation);
        }
        let Some(group) = episode.signal.key().ok().and_then(|key| self.groups.get(&key)) else { return false };
        verdict.is_none_or(|reason| group.verdict == Some(reason))
            && &group.observation == observation
            && &group.peers == peers
    }
    pub fn recovery_proof(&self, episode: &DiagnosticEpisode) -> Option<DiagnosticRecoveryProof> {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &episode.signal else { return None };
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return None };
        let proof = match (condition, native_key) {
            (
                DiagnosticOriginalCondition::Provider { incident: ProviderIncident::ReplicationPressure { trigger } },
                _,
            ) => DiagnosticRecoveryProof::ReplicationGaugeReturned {
                capture: self.parent.clone(),
                observed_at: inventory.observed_at().clone(),
                point: Box::new(self.pressure.as_ref()?.recovery(trigger)?),
            },
            (DiagnosticOriginalCondition::Mssql(native), NativeRecordIdentity::Operational { source, .. })
                if native.has_current_lifecycle() && self.cleared_boundary_source.as_ref() == Some(source) =>
            {
                DiagnosticRecoveryProof::CompleteScope { capture: self.parent.clone() }
            }
            (DiagnosticOriginalCondition::Provider { incident }, _)
                if incident.native().recovery_policy()
                    == culprit_protocol::diagnostic_revision::IncidentRecovery::HealthySubject =>
            {
                DiagnosticRecoveryProof::ObservedHealthySubject {
                    observation: Box::new(self.healthy_subjects.get(native_key)?.clone()),
                    capture: self.parent.clone(),
                    observed_at: inventory.observed_at().clone(),
                }
            }
            (DiagnosticOriginalCondition::Provider { .. }, _) if self.healthy_subjects.contains_key(native_key) => {
                DiagnosticRecoveryProof::CompleteScope { capture: self.parent.clone() }
            }
            _ => return None,
        };
        episode.accepts_original_recovery(&self.scope, inventory, &proof).then_some(proof)
    }

    pub fn can_resolve(&self, episode: &DiagnosticEpisode) -> bool {
        self.recovery_proof(episode).is_some()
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
    DiagnosticOriginalEvidence::new(source, input, rows)?.with_replication_history(previous, &[])?.observe(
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
        let at = self.acquisition.observed_at().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !historical.is_empty() {
            let keys = self.group_keys()?.into_iter().collect::<BTreeSet<_>>();
            for episode in historical {
                let key = episode.original_group_key()?.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                if episode.retained_in_checkpoint() || !keys.contains(&key) {
                    return Err(culprit_model::locate_error!(invalid()));
                }
            }
        }
        let mut batch = Baseline::admit(previous, historical, &self.scope, &self.parent, analyzed_at)?;
        for (key, group) in &self.groups {
            let mut episode =
                DiagnosticEpisode::observed(batch.active(key), &self.scope, &group.signal, at, &group.observation)?;
            episode.report = Some(group.report());
            // A new episode owes one planning pass. A later observation cannot reopen a settled question.
            batch.record(episode)?;
        }
        for episode in batch.unobserved() {
            if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. })
                && episode.scope.same_scope(&self.scope)
            {
                batch.record(episode.unobserved(self.recovery_proof(episode))?)?;
            }
        }
        DiagnosticObservationUpdate::finish(batch, vec![])
    }
}

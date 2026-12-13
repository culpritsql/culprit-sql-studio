//! Closed positive source conditions feed the existing journal. They never authorize a new native question.
use super::{
    BTreeMap, BTreeSet, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticAnalysisStatus,
    DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticLifecycle, DiagnosticObservationUpdate,
    DiagnosticRecoveryProof, DiagnosticSignal, ObservationBounds, ReplicationPressureFrame, Result, TelemetryRecord,
    invalid, record_transition,
};
use crate::telemetry::diagnostics::OriginalCaptureClassifier;
use crate::telemetry::{
    CounterIncidentFrame, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSourceKind, MAX_DIAGNOSTIC_INPUTS,
    OriginalObservationVerdict, ProviderIncident, diagnostic_original_observed_until, diagnostic_original_source_kind,
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{DiagnosticEvidenceRef, MAX_DIAGNOSTIC_EPISODES, NativeRecordIdentity};

pub struct DiagnosticOriginalRow<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub record: &'a TelemetryRecord,
}
impl DiagnosticOriginalRow<'_> {
    pub(super) fn verify(&self, source: &CollectionDescription, input: &DiagnosticCaptureRef) -> Result<()> {
        if self.reference.capture_ref() != *input {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.reference.validate_canonical_record(source, self.record)
    }
}

/// A complete immutable input roster qualifies request generations once before any point is selected.
/// The caller still authenticates the original manifest; this owner never opens a source or grants an action.
pub struct DiagnosticOriginalEvidence {
    parent: DiagnosticCaptureRef,
    source: CollectionDescription,
    cleared_boundary_source: Option<String>,
    healthy_subjects: std::collections::HashMap<NativeRecordIdentity, DiagnosticEvidenceRef>,
    pressure: Option<ReplicationPressureFrame>,
    counter_history: Option<CounterIncidentFrame>,
    groups: BTreeMap<String, OriginalGroup>,
    conditions: BTreeMap<String, DiagnosticOriginalCondition>,
}
struct OriginalGroup {
    verdict: Option<OriginalObservationVerdict>,
    signal: DiagnosticSignal,
    references: Vec<DiagnosticEvidenceRef>,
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
        let kind = diagnostic_original_source_kind(source).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if source.observation.snapshot().is_some_and(|snapshot| rows.len() != snapshot.records as usize) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let classifier = OriginalCaptureClassifier::new(kind, source, rows)?;
        let mut healthy_subjects = std::collections::HashMap::new();
        let mut references = BTreeSet::new();
        let mut conditions = BTreeMap::new();
        let mut groups = BTreeMap::<String, OriginalGroup>::new();
        for row in rows {
            row.verify(source, input)?;
            if let DiagnosticSourceKind::Provider(family) = kind
                && family.observes_healthy(source, row.record)
            {
                healthy_subjects.insert(row.reference.native_key.clone(), row.reference.clone());
            }
            let key = row.reference.key()?;
            if !references.insert(key.clone()) {
                return Err(culprit_model::locate_error!(invalid()));
            }
            let Some(condition) = classifier.condition(row.record) else { continue };
            let signal = DiagnosticSignal::OriginalObservation {
                condition: condition.clone(),
                native_key: row.record.native_identity(),
            };
            let group = groups.entry(signal.key()?).or_insert_with(|| OriginalGroup {
                verdict: OriginalObservationVerdict::from_record(&signal, source, row.record),
                signal,
                references: vec![],
            });
            if group.references.len() >= MAX_DIAGNOSTIC_INPUTS {
                return Err(DeliveryProblem::Capacity.error());
            }
            group.references.push(row.reference.clone());
            conditions.insert(key, condition);
        }
        Ok(Self {
            parent: input.clone(),
            source: source.clone(),
            cleared_boundary_source: cleared_boundary_source(kind, source, rows),
            healthy_subjects,
            pressure: ReplicationPressureFrame::from_verified(source, rows)?,
            counter_history: CounterIncidentFrame::from_verified(source, rows)?,
            groups,
            conditions,
        })
    }
    pub fn with_replication_history(
        mut self,
        previous: Option<&DiagnosticCheckpoint>,
        predecessors: &[ReplicationPressureFrame],
    ) -> Result<Self> {
        let Some(frame) = &self.pressure else { return Ok(self) };
        let scope = self.source.diagnostic_scope()?;
        let mut owned = BTreeSet::new();
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes) {
            let Some(trigger) = episode.signal.replication_pressure() else { continue };
            if episode.scope != scope || episode.lifecycle == DiagnosticLifecycle::Resolved {
                continue;
            }
            let key = episode.signal.key()?;
            owned.insert(key.clone());
            if let Some(reference) = frame.persisting(trigger) {
                self.groups.insert(
                    key,
                    OriginalGroup {
                        signal: episode.signal.clone(),
                        references: vec![reference.clone()],
                        verdict: None,
                    },
                );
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
                self.groups.insert(key, OriginalGroup { signal, references: vec![reference], verdict: None });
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
            self.add_counter_incidents(current.changes_with_predecessors(preceding)?)?;
        }
        Ok(self)
    }

    pub(in crate::telemetry) fn add_counter_incidents(
        &mut self,
        incidents: impl IntoIterator<Item = ProviderIncident>,
    ) -> Result<()> {
        for incident in incidents {
            let condition = DiagnosticOriginalCondition::Provider { incident };
            let reference =
                condition.counter_interval().ok_or_else(|| culprit_model::locate_error!(invalid()))?.after().clone();
            let signal = DiagnosticSignal::OriginalObservation { native_key: reference.native_key.clone(), condition };
            self.groups.insert(signal.key()?, OriginalGroup { signal, references: vec![reference], verdict: None });
        }
        Ok(())
    }
    pub fn counter_frame(&self) -> Option<&CounterIncidentFrame> {
        self.counter_history.as_ref()
    }
    pub fn replication_frame(&self) -> Option<&ReplicationPressureFrame> {
        self.pressure.as_ref()
    }

    pub fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool> {
        if let Some(interval) = episode.signal.counter_interval() {
            return Ok(interval.after() == &episode.first
                && self.groups.get(&episode.signal.key()?).is_some_and(|group| group.signal == episode.signal));
        }
        if let Some(trigger) = episode.signal.replication_pressure() {
            return Ok(trigger.confirmation.reference == episode.first
                && self.groups.get(&episode.signal.key()?).is_some_and(|group| group.signal == episode.signal));
        }
        Ok(matches!(&episode.signal, DiagnosticSignal::OriginalObservation { condition, .. }
            if self.condition(&episode.first)? == Some(condition)))
    }

    pub fn group_keys(&self) -> Result<Vec<String>> {
        let scope = self.source.diagnostic_scope()?;
        self.groups
            .values()
            .filter(|group| group.signal.is_capture_point() && group.signal.counter_interval().is_none())
            .map(|group| group.signal.original_group_key(&scope))
            .collect()
    }
    pub fn condition(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&DiagnosticOriginalCondition>> {
        Ok(self.conditions.get(&reference.key()?))
    }
    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let Some(DiagnosticReport::OriginalObservation { observation, peers, verdict }) = &episode.report else {
            return false;
        };
        if let Some(interval) = episode.signal.counter_interval() {
            return episode.is_valid()
                && peers.is_empty()
                && observation == interval.after()
                && self.source.diagnostic_scope().is_ok_and(|scope| scope == episode.scope)
                && interval.matches_frame(self);
        }
        if let Some(trigger) = episode.signal.replication_pressure() {
            return episode.is_valid()
                && peers.is_empty()
                && observation == &episode.latest
                && self.source.diagnostic_scope().is_ok_and(|scope| scope == episode.scope)
                && self.pressure.as_ref().and_then(|frame| frame.persisting(trigger)) == Some(observation);
        }
        let Some(group) = episode.signal.key().ok().and_then(|key| self.groups.get(&key)) else { return false };
        episode.is_valid()
            && self.source.diagnostic_scope().is_ok_and(|scope| scope == episode.scope)
            && verdict.is_none_or(|reason| group.verdict == Some(reason))
            && group.references.first() == Some(&episode.latest)
            && observation == &episode.latest
            && group.references.get(1..).is_some_and(|expected| expected == peers)
    }
    pub fn recovery_proof(&self, episode: &DiagnosticEpisode) -> Option<DiagnosticRecoveryProof> {
        let DiagnosticSignal::OriginalObservation { condition, native_key } = &episode.signal else { return None };
        if !episode.original_scope_can_resolve(&self.source) {
            return None;
        }
        let proof = match (condition, native_key) {
            (
                DiagnosticOriginalCondition::Provider { incident: ProviderIncident::ReplicationPressure { trigger } },
                _,
            ) => DiagnosticRecoveryProof::ReplicationGaugeReturned {
                capture: self.parent.clone(),
                observed_at: culprit_model::UtcInstant::parse(&self.source.observation.snapshot()?.observed_until)
                    .ok()?,
                point: Box::new(self.pressure.as_ref()?.recovery(trigger)?),
            },
            (DiagnosticOriginalCondition::Mssql(native), NativeRecordIdentity::Operational { source, .. })
                if native.has_current_lifecycle() && self.cleared_boundary_source.as_ref() == Some(source) =>
            {
                DiagnosticRecoveryProof::CompleteScope { capture: self.parent.clone() }
            }
            (DiagnosticOriginalCondition::Provider { incident }, _) if incident.has_generation_bound_subject() => {
                DiagnosticRecoveryProof::ObservedHealthySubject {
                    observation: Box::new(self.healthy_subjects.get(native_key)?.clone()),
                    capture: self.parent.clone(),
                    observed_at: culprit_model::UtcInstant::parse(&self.source.observation.snapshot()?.observed_until)
                        .ok()?,
                }
            }
            (DiagnosticOriginalCondition::Provider { .. }, _) if self.healthy_subjects.contains_key(native_key) => {
                DiagnosticRecoveryProof::CompleteScope { capture: self.parent.clone() }
            }
            _ => return None,
        };
        episode.accepts_recovery(&proof, &self.source, &self.parent, None).then_some(proof)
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
        let evidence = self;
        let input = &self.parent;
        let source = &self.source;
        let scope = source.diagnostic_scope()?;
        if !input.is_valid()
            || source.captured_range()?.scope_id != input.source_scope_id
            || previous.is_some_and(|checkpoint| {
                !checkpoint.is_valid()
                    || checkpoint.controller_version != DIAGNOSTIC_CONTROLLER_VERSION
                    || checkpoint.target != source.target
            })
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let at = diagnostic_original_observed_until(source).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let mut episodes = previous
            .into_iter()
            .flat_map(|checkpoint| &checkpoint.episodes)
            .map(|episode| (episode.id.clone(), episode.clone()))
            .collect::<BTreeMap<_, _>>();
        let keys = evidence.group_keys()?.into_iter().collect::<BTreeSet<_>>();
        for episode in historical {
            let key = episode.original_group_key()?.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            if !episode.is_valid()
                || episode.retained_in_checkpoint()
                || !keys.contains(&key)
                || episode.scope.target.telemetry_id()? != source.target.telemetry_id()?
                || episodes.insert(episode.id.clone(), episode.clone()).is_some()
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
        }
        let mut by_condition = BTreeMap::new();
        for episode in episodes.values() {
            if episode.lifecycle != DiagnosticLifecycle::Resolved
                && episode.scope.key()? == scope.key()?
                && by_condition.insert(episode.signal.key()?, episode.id.clone()).is_some()
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
        }
        let mut revisions = Vec::new();
        let mut observed = BTreeSet::new();
        for (key, group) in &evidence.groups {
            let reference = group.references.first().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            let before = by_condition.get(key).and_then(|id| episodes.get(id)).cloned();
            let mut episode = match &before {
                Some(before) => {
                    if ObservationBounds::new(&before.last_seen_at, at).is_none() {
                        return Err(culprit_model::locate_error!(invalid()));
                    }
                    let mut next = before.clone();
                    next.lifecycle = if next.signal.is_capture_point() {
                        DiagnosticLifecycle::Uncertain
                    } else {
                        DiagnosticLifecycle::Active
                    };
                    next.latest = reference.clone();
                    next.last_seen_at = at.to_owned();
                    next
                }
                None => {
                    DiagnosticEpisode::start(scope.clone(), group.signal.clone(), at.to_owned(), reference.clone())?
                }
            };
            observed.insert(episode.id.clone());
            episode.report = Some(DiagnosticReport::OriginalObservation {
                verdict: group.verdict,
                observation: reference.clone(),
                peers: group.references[1..].to_vec(),
            });
            // Known original conditions do not establish a cause or authorize a new native question.
            // New observations owe one local policy-planning pass. Existing terminal answers remain unchanged;
            // a later capture or native fragment is not permission to ask the same question again.
            if before.is_none() {
                episode.analysis = DiagnosticAnalysisStatus::Pending;
                episode.issue = None;
            }
            record_transition(&mut revisions, before.as_ref(), &mut episode, analyzed_at)?;
            episodes.insert(episode.id.clone(), episode);
        }
        for episode in episodes.values_mut() {
            if !matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. })
                || episode.lifecycle == DiagnosticLifecycle::Resolved
                || observed.contains(&episode.id)
                || episode.scope.key()? != scope.key()?
            {
                continue;
            }
            let before = episode.clone();
            if let Some(proof) = evidence.recovery_proof(episode) {
                episode.lifecycle = DiagnosticLifecycle::Resolved;
                episode.recovery = Some(proof);
                *episode = episode.recover_source_read_stages()?;
            } else {
                // Empty retained buffers, rollover, partial history and vanished task rows prove no recovery.
                episode.lifecycle = DiagnosticLifecycle::Uncertain;
            }
            record_transition(&mut revisions, Some(&before), episode, analyzed_at)?;
        }
        let checkpoint = DiagnosticCheckpoint {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: source.target.clone(),
            input: input.clone(),
            episodes: episodes.into_values().filter(DiagnosticEpisode::retained_in_checkpoint).collect(),
        };
        if checkpoint.episodes.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(DeliveryProblem::Capacity.error());
        }
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(DiagnosticObservationUpdate { revisions, checkpoint, focuses: vec![] })
    }
}

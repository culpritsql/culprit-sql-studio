//! The original stream fixes the primary row, peer order and lifetime of a grouped observation.
use super::{DiagnosticReport, EpisodeHistory, OriginalAcquisition, RevisionEpisode, RevisionSignal};
use crate::{
    DiagnosticCaptureRef, DiagnosticRecoveryProof,
    blocking::SampledWait,
    replication_pressure::{ReplicationPressurePoint, ReplicationPressureTrigger},
};
use crate::{
    DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticOriginalRow, DiagnosticOriginals, MAX_DIAGNOSTIC_INPUTS,
    NativeRecordIdentity, RetainedRecord, capture_digest,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
};
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::{BTreeMap, btree_map::Entry};

/// Counters end at an exact observation. A confirmed condition can continue after its opening receipt.
#[derive(Clone, Copy)]
pub enum OriginalSpan<'a> {
    Historical,
    Current,
    Interval { after: &'a DiagnosticEvidenceRef },
    Confirmed { confirmation: &'a DiagnosticEvidenceRef },
}

impl OriginalSpan<'_> {
    pub fn is_point(self) -> bool {
        matches!(self, Self::Historical | Self::Interval { .. })
    }

    pub(super) fn accepts<S, Signal, Report, Stages>(
        self,
        history: &EpisodeHistory<S, Signal, Report, Stages>,
    ) -> bool {
        if self.is_point()
            && (history.peak.is_some()
                || history.lifecycle != DiagnosticLifecycle::Uncertain
                || history.recovery.is_some())
        {
            return false;
        }
        match self {
            Self::Historical | Self::Current => true,
            Self::Interval { after } => after == &history.first && history.latest == history.first,
            Self::Confirmed { confirmation } => confirmation == &history.first && history.peak.is_none(),
        }
    }
}

fn group_key(scope: &str, signal: &str) -> Result<String> {
    capture_digest(&("diagnostic-original-group-v1", scope, signal))
}

impl<S: DiagnosticSource, Signal: RevisionSignal, Report, Stages> EpisodeHistory<S, Signal, Report, Stages> {
    pub fn original_group_key(&self) -> Result<Option<String>> {
        if !matches!(self.signal.original_span(), Some(OriginalSpan::Historical)) {
            return Ok(None);
        }
        group_key(&self.scope.key()?, &self.signal.key()?).map(Some)
    }
}

/// One original may confirm a recovery, provide a positive signal or be irrelevant to this analysis.
pub enum OriginalState<Signal> {
    Healthy,
    Signal(Signal),
    Unclassified,
}

/// Transport order, acquisition time and recovery evidence all belong to one authenticated input.
pub struct OriginalGroups<Signal, Verdict> {
    input: DiagnosticCaptureRef,
    acquisition: OriginalAcquisition,
    groups: BTreeMap<String, Group<Signal, Verdict>>,
}

pub struct GroupReport<'a, Signal, Verdict, Native> {
    pub key: &'a str,
    pub signal: &'a Signal,
    pub opens_a_case: bool,
    pub sampled: Option<&'a SampledWait>,
    pub report: DiagnosticReport<Verdict, Native>,
}

/// What all rows of a group say together. One row alone can't say how often something happened.
pub struct GroupExtent {
    /// It reaches the limit of its trigger. Below it a group only goes on with a case that is already open.
    pub opens_a_case: bool,
    /// Many wait for the same thing at once. That opens a case only if the complete read before showed it too.
    pub is_crowd: bool,
    /// Its rows are samples of a wait that the polls can have seen as well.
    pub sampled: Option<SampledWait>,
}

struct Group<Signal, Verdict> {
    signal: Signal,
    observation: DiagnosticEvidenceRef,
    peers: Vec<DiagnosticEvidenceRef>,
    verdict: Option<Verdict>,
    opens_a_case: bool,
    /// The source that shows many who wait at once, if the read has all of it.
    crowd_in: Option<String>,
    sampled: Option<SampledWait>,
}

impl<Signal: RevisionSignal, Verdict: Copy + PartialEq> OriginalGroups<Signal, Verdict> {
    /// Custody has already excluded duplicate stream positions. Reopening the same
    /// fragments in a different arrival order must reproduce the same revision bytes.
    pub fn classify<Row: RetainedRecord>(
        originals: &DiagnosticOriginals<'_, Row>,
        mut acquisition: OriginalAcquisition,
        mut classify: impl FnMut(&DiagnosticOriginalRow<'_, Row>) -> OriginalState<Signal>,
        verdict: impl Fn(&Signal, &Row) -> Option<Verdict>,
        extent: impl Fn(&Signal, &[&Row]) -> GroupExtent,
    ) -> Result<Self> {
        let mut rows: Vec<_> = originals.rows().iter().collect();
        rows.sort_unstable_by_key(|row| (row.reference.batch_id.as_str(), row.reference.row_ordinal));
        let mut groups = BTreeMap::new();
        let mut records: BTreeMap<String, Vec<&Row>> = BTreeMap::new();
        for row in rows {
            let signal = match classify(row) {
                OriginalState::Unclassified => continue,
                OriginalState::Healthy => {
                    acquisition.observe_healthy(row.reference)?;
                    continue;
                }
                OriginalState::Signal(signal) => signal,
            };
            let key = signal.key()?;
            records.entry(key.clone()).or_default().push(row.record);
            match groups.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(Group {
                        verdict: verdict(&signal, row.record),
                        signal,
                        observation: row.reference.clone(),
                        peers: Vec::new(),
                        opens_a_case: false,
                        crowd_in: None,
                        sampled: None,
                    });
                }
                Entry::Occupied(mut slot) => {
                    let group = slot.get_mut();
                    if group.observation.batch_id != row.reference.batch_id {
                        return Err(invalid_page());
                    }
                    if 1 + group.peers.len() >= MAX_DIAGNOSTIC_INPUTS {
                        return Err(DeliveryProblem::Capacity.error());
                    }
                    group.peers.push(row.reference.clone());
                }
            }
        }
        for (key, group) in &mut groups {
            let extent = extent(&group.signal, &records[key]);
            (group.opens_a_case, group.sampled) = (extent.opens_a_case, extent.sampled);
            if let NativeRecordIdentity::Operational { source, .. } = &group.observation.native_key {
                group.crowd_in = (extent.is_crowd && acquisition.has_all_of(source)).then(|| source.clone());
            }
        }
        Ok(Self { input: originals.input().clone(), acquisition, groups })
    }

    pub fn input(&self) -> &DiagnosticCaptureRef {
        &self.input
    }

    pub fn observed_at(&self) -> Result<&culprit_model::UtcInstant> {
        self.acquisition.observed_at()
    }

    pub fn recovery_proof<Source: DiagnosticSource, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        recovered: impl FnOnce(&ReplicationPressureTrigger<Signal::Gauge>) -> Option<ReplicationPressurePoint>,
    ) -> Option<DiagnosticRecoveryProof> {
        let OriginalAcquisition::Snapshot(inventory) = &self.acquisition else { return None };
        inventory.proof(&self.input, scope, history, recovered)
    }

    /// An interval or confirmed signal already names its exact row. It cannot
    /// replace a group that the original population or another interval supplied.
    /// Whoever compared the reads knows whether the change reaches its limit.
    pub fn record(&mut self, signal: Signal, observation: DiagnosticEvidenceRef, opens_a_case: bool) -> Result<()> {
        if !observation.belongs_to(&self.input) {
            return Err(invalid_page());
        }
        let Entry::Vacant(slot) = self.groups.entry(signal.key()?) else {
            return Err(invalid_page());
        };
        slot.insert(Group {
            signal,
            observation,
            peers: Vec::new(),
            verdict: None,
            opens_a_case,
            crowd_in: None,
            sampled: None,
        });
        Ok(())
    }

    /// The groups in which many wait at once: the source of each, and its key.
    pub(super) fn crowds(&self) -> impl Iterator<Item = (&str, &str)> {
        self.groups.iter().filter_map(|(key, group)| Some((group.crowd_in.as_deref()?, key.as_str())))
    }

    pub(super) fn has_all_of(&self, source: &str) -> bool {
        self.acquisition.has_all_of(source)
    }

    /// `seen_before` says whether the last complete read of the same scope showed this crowd too.
    pub fn confirm_crowds(&mut self, seen_before: impl Fn(&str) -> bool) {
        for (key, group) in &mut self.groups {
            group.opens_a_case |= group.crowd_in.is_some() && seen_before(key);
        }
    }

    pub fn opens(&self, signal: &Signal, first: &DiagnosticEvidenceRef) -> Result<bool> {
        Ok(self
            .groups
            .get(&signal.key()?)
            .is_some_and(|group| group.opens_a_case && &group.signal == signal && &group.observation == first))
    }

    pub fn matches(
        &self,
        signal: &Signal,
        observation: &DiagnosticEvidenceRef,
        peers: &[DiagnosticEvidenceRef],
        verdict: Option<Verdict>,
    ) -> bool {
        signal
            .key()
            .ok()
            .and_then(|key| self.groups.get(&key))
            .is_some_and(|group| group.verdict == verdict && &group.observation == observation && group.peers == peers)
    }

    /// Leave out the historical groups that `known` says nothing about. True when there are any.
    pub fn leave_out_unknown(
        &mut self,
        scope: &DiagnosticScope<impl DiagnosticSource>,
        known: impl Fn(&str) -> bool,
    ) -> Result<bool> {
        let scope = scope.key()?;
        let mut unknown = Vec::new();
        for (key, group) in &self.groups {
            if matches!(group.signal.original_span(), Some(OriginalSpan::Historical))
                && !known(&group_key(&scope, key)?)
            {
                unknown.push(key.clone());
            }
        }
        for key in &unknown {
            self.groups.remove(key);
        }
        Ok(!unknown.is_empty())
    }

    pub fn historical_keys(&self, scope: &DiagnosticScope<impl DiagnosticSource>) -> Result<Vec<String>> {
        let scope = scope.key()?;
        self.groups
            .iter()
            .filter(|(_, group)| matches!(group.signal.original_span(), Some(OriginalSpan::Historical)))
            .map(|(key, _)| group_key(&scope, key))
            .collect()
    }

    pub fn check_history<E: RevisionEpisode<Signal = Signal>>(
        &self,
        historical: &[E],
        scope: &DiagnosticScope<E::Source>,
    ) -> Result<()> {
        for episode in historical {
            let history = episode.history();
            if !matches!(history.signal.original_span(), Some(OriginalSpan::Historical))
                || !history.scope.same_scope(scope)
                || !self.groups.contains_key(&history.signal.key()?)
                || episode.checkpoint_identity().is_some()
            {
                return Err(invalid_page());
            }
        }
        Ok(())
    }

    pub fn reports<Native>(&self) -> impl Iterator<Item = GroupReport<'_, Signal, Verdict, Native>> {
        self.groups.iter().map(|(key, group)| GroupReport {
            key,
            signal: &group.signal,
            opens_a_case: group.opens_a_case,
            sampled: group.sampled.as_ref(),
            report: DiagnosticReport::OriginalObservation {
                verdict: group.verdict,
                observation: group.observation.clone(),
                peers: group.peers.clone(),
                definitions: Vec::new(),
            },
        })
    }
}

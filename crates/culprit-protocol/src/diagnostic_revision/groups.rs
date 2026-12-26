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
use culprit_model::Result;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
};

/// A report lists so many rows of one read. The other half of what a revision can refer to is left for the questions and
/// their answers.
const MAX_LISTED: usize = MAX_DIAGNOSTIC_INPUTS / 2;

/// The rows with the largest shares, in the order in which they came. Without that order the same read could give another
/// report the next time.
fn largest<Row>(mut rows: Vec<Row>, share: impl Fn(&Row) -> u64) -> Vec<Row> {
    if rows.len() > MAX_LISTED {
        let mut places: Vec<_> = (0..rows.len()).collect();
        places.sort_by_key(|place| Reverse(share(&rows[*place])));
        let kept: BTreeSet<_> = places.into_iter().take(MAX_LISTED).collect();
        let mut place = 0..;
        rows.retain(|_| place.next().is_some_and(|place| kept.contains(&place)));
    }
    rows
}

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
    left_out: u32,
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
        // How much of the trouble one row shows. It only decides which rows a long group lists.
        share: impl Fn(&Row) -> u64,
    ) -> Result<Self> {
        let mut rows: Vec<_> = originals.rows().iter().collect();
        rows.sort_unstable_by_key(|row| (row.reference.batch_id.as_str(), row.reference.row_ordinal));
        let mut found: BTreeMap<String, Vec<(Signal, &DiagnosticOriginalRow<'_, Row>)>> = BTreeMap::new();
        for row in rows {
            match classify(row) {
                OriginalState::Unclassified => {}
                OriginalState::Healthy => acquisition.observe_healthy(row.reference)?,
                OriginalState::Signal(signal) => found.entry(signal.key()?).or_default().push((signal, row)),
            }
        }
        let mut groups = BTreeMap::new();
        for (key, rows) in found {
            let batches: BTreeSet<_> = rows.iter().map(|(_, row)| row.reference.batch_id.as_str()).collect();
            if batches.len() != 1 {
                return Err(invalid_page());
            }
            let extent = extent(&rows[0].0, &rows.iter().map(|(_, row)| row.record).collect::<Vec<_>>());
            let all = rows.len();
            let mut listed = largest(rows, |(_, row)| share(row.record)).into_iter();
            let left_out = u32::try_from(all - listed.len()).unwrap_or(u32::MAX);
            let Some((signal, first)) = listed.next() else { continue };
            let crowd_in = match &first.reference.native_key {
                NativeRecordIdentity::Operational { source, .. }
                    if extent.is_crowd && acquisition.has_all_of(source) =>
                {
                    Some(source.clone())
                }
                _ => None,
            };
            let group = Group {
                verdict: verdict(&signal, first.record),
                signal,
                observation: first.reference.clone(),
                peers: listed.map(|(_, row)| row.reference.clone()).collect(),
                left_out,
                opens_a_case: extent.opens_a_case,
                crowd_in,
                sampled: extent.sampled,
            };
            groups.insert(key, group);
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
            left_out: 0,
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
        (peers, left_out): (&[DiagnosticEvidenceRef], u32),
        verdict: Option<Verdict>,
    ) -> bool {
        signal.key().ok().and_then(|key| self.groups.get(&key)).is_some_and(|group| {
            group.verdict == verdict
                && &group.observation == observation
                && group.peers == peers
                && group.left_out == left_out
        })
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
                left_out: group.left_out,
                definitions: Vec::new(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_LISTED, largest};

    #[test]
    fn a_long_group_lists_its_largest_rows_in_the_order_of_the_read() {
        let all = u64::try_from(MAX_LISTED).unwrap() + 40;
        // The last rows are the largest ones. Of the others, which are all the same, the first ones stay.
        let rows: Vec<_> = (0..all).map(|place| (place, if place < 50 { 1 } else { place })).collect();
        let listed = largest(rows.clone(), |(_, share)| *share);
        let expected: Vec<_> = rows.iter().copied().filter(|(place, _)| *place < 10 || *place >= 50).collect();
        assert_eq!(listed, expected);
        assert_eq!(largest(rows[..MAX_LISTED].to_vec(), |_| 0), rows[..MAX_LISTED], "a short one stays as it is");
    }
}

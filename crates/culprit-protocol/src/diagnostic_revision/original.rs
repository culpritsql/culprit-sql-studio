//! A qualified native inventory describes recovery for every episode observed by the same collection.
//! Event and history timestamps alone never prove that a current condition cleared.
use super::{Comparison, EpisodeHistory, MomentTime, ReadLacks, RecoveryBasis, RevisionSignal};
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticRecoveryProof, NativeRecordIdentity,
    StateSnapshotDescription,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
    replication_pressure::{ReplicationPressurePoint, ReplicationPressureTrigger},
};
use culprit_model::{Result, StateSourceCoverage, UtcInstant, coverage::SourceState};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Event history may carry an acquisition time but cannot establish a current population.
#[expect(clippy::large_enum_variant, reason = "a read has one")]
pub enum OriginalAcquisition {
    Point(Option<UtcInstant>),
    Snapshot(RecoveryInventory),
}

impl OriginalAcquisition {
    pub(super) fn observed_at(&self) -> Result<&UtcInstant> {
        match self {
            Self::Point(at) => at.as_ref().ok_or_else(invalid_page),
            Self::Snapshot(inventory) => Ok(&inventory.until),
        }
    }

    /// Whether the read shows everything that `source` has.
    pub(super) fn has_all_of(&self, source: &str) -> bool {
        matches!(self, Self::Snapshot(inventory) if inventory.complete.contains_key(source))
    }

    /// Where the server lists this row, if the read shows everything that is there. The next read can then confirm it.
    pub(super) fn whole_source_of<'a>(&self, row: &'a NativeRecordIdentity) -> Option<&'a str> {
        match row {
            NativeRecordIdentity::Operational { source, .. } | NativeRecordIdentity::Replication { source, .. } => {
                self.has_all_of(source).then_some(source)
            }
            _ => None,
        }
    }

    pub(super) fn observe_healthy(&mut self, reference: &DiagnosticEvidenceRef) -> Result<()> {
        let Self::Snapshot(inventory) = self else { return Err(invalid_page()) };
        if inventory.healthy.insert(reference.native_key.clone(), reference.clone()).is_some() {
            return Err(invalid_page());
        }
        Ok(())
    }

    /// The time since when the read has every entry of a log, if it left out the older ones.
    pub(super) fn read_back_to(&self, source: &str) -> Option<&MomentTime> {
        let Self::Snapshot(inventory) = self else { return None };
        inventory.read_back_to.get(source)
    }

    /// The row shows a trouble, which can be another one than before.
    pub(super) fn observe_trouble(&mut self, reference: &DiagnosticEvidenceRef) {
        if let Self::Snapshot(inventory) = self {
            inventory.troubled.insert(reference.native_key.clone());
        }
    }

    /// The row shows neither a trouble nor that one is over.
    pub(super) fn observe_undecided(&mut self, reference: &DiagnosticEvidenceRef) {
        if let Self::Snapshot(inventory) = self {
            inventory.undecided.insert(reference.native_key.clone());
        }
    }
}

/// Only retain the clock and the distinct, uninterrupted sources. The observation roster,
/// event details and acquisition recipe belong to the immutable capture, not each diagnosis.
pub struct RecoveryInventory {
    from: UtcInstant,
    until: UtcInstant,
    complete: BTreeMap<String, SourceState>,
    /// What the others lack that were read at all.
    partial: BTreeMap<String, ReadLacks>,
    /// Since when the logs are complete that are too long for one read.
    read_back_to: BTreeMap<String, MomentTime>,
    declared: usize,
    healthy: HashMap<NativeRecordIdentity, DiagnosticEvidenceRef>,
    troubled: HashSet<NativeRecordIdentity>,
    /// What still has a row, but none that can tell.
    undecided: HashSet<NativeRecordIdentity>,
    cleared_source: Option<String>,
    /// When the server that was read started, if it said it.
    pub(super) server_started_at: Option<UtcInstant>,
}

impl RecoveryInventory {
    pub fn from_snapshot<Dataset>(snapshot: &StateSnapshotDescription<Dataset>) -> Result<Self> {
        if !snapshot.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let complete = snapshot
            .sources
            .iter()
            .filter(|coverage| coverage.fully_observed())
            .map(|coverage| (coverage.source.clone(), coverage.state))
            .collect();
        let lacks = |coverage: &StateSourceCoverage| Some((coverage.source.clone(), ReadLacks::of_source(coverage)?));
        let partial = snapshot.sources.iter().filter_map(lacks).collect();
        let since = |coverage: &StateSourceCoverage| {
            let since = MomentTime::read_back_to(coverage.unread_log.as_deref()?).transpose()?;
            Some(since.map(|since| (coverage.source.clone(), since)))
        };
        let read_back_to = snapshot.sources.iter().filter_map(since).collect::<Result<_>>()?;
        Ok(Self {
            from: UtcInstant::parse(&snapshot.observed_from)?,
            until: UtcInstant::parse(&snapshot.observed_until)?,
            complete,
            partial,
            read_back_to,
            declared: snapshot.sources.len(),
            healthy: HashMap::new(),
            troubled: HashSet::new(),
            undecided: HashSet::new(),
            cleared_source: None,
            server_started_at: snapshot.server_started_at().cloned(),
        })
    }

    /// The owner of this source saw in its rows that nobody holds or waits for anything there any more. That rows are
    /// missing doesn't show it.
    pub fn with_cleared_source(mut self, source: Option<&str>) -> Self {
        self.cleared_source = source.filter(|source| self.complete.contains_key(*source)).map(str::to_owned);
        self
    }

    pub(super) fn proof<Source: DiagnosticSource, Signal: RevisionSignal, Report, Stages>(
        &self,
        input: &DiagnosticCaptureRef,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        recovered: impl FnOnce(&ReplicationPressureTrigger<Signal::Gauge>) -> Option<ReplicationPressurePoint>,
        improved: Option<&Comparison>,
    ) -> Option<DiagnosticRecoveryProof> {
        let key = history.signal.original_identity()?;
        let proof = match history.signal.recovery_basis() {
            RecoveryBasis::Replication(trigger) => DiagnosticRecoveryProof::ReplicationGaugeReturned {
                capture: input.clone(),
                observed_at: self.until.clone(),
                point: Box::new(recovered(trigger)?),
            },
            RecoveryBasis::Compared => {
                let Comparison { observation, compared_with } = improved?.clone();
                DiagnosticRecoveryProof::ObservedHealthySubject {
                    observation: Box::new(observation),
                    compared_with: Some(Box::new(compared_with)),
                    capture: input.clone(),
                    observed_at: self.until.clone(),
                }
            }
            RecoveryBasis::Subject(subject) => self.shown_healthy(input, subject)?,
            RecoveryBasis::Listed(subject) if self.undecided.contains(subject) => return None,
            RecoveryBasis::Listed(subject) => self
                .shown_healthy(input, subject)
                .unwrap_or_else(|| DiagnosticRecoveryProof::CompleteScope { capture: input.clone() }),
            RecoveryBasis::Population { whole_at, .. } if self.population_recovered(key, whole_at) => {
                DiagnosticRecoveryProof::CompleteScope { capture: input.clone() }
            }
            _ => return None,
        };
        self.supports(scope, history, &proof).then_some(proof)
    }

    fn shown_healthy(
        &self,
        input: &DiagnosticCaptureRef,
        subject: &NativeRecordIdentity,
    ) -> Option<DiagnosticRecoveryProof> {
        Some(DiagnosticRecoveryProof::ObservedHealthySubject {
            observation: Box::new(self.healthy.get(subject)?.clone()),
            compared_with: None,
            capture: input.clone(),
            observed_at: self.until.clone(),
        })
    }

    fn population_recovered(&self, key: &NativeRecordIdentity, whole_at: Option<u32>) -> bool {
        if self.healthy.contains_key(key) {
            return true;
        }
        let NativeRecordIdentity::Operational { source, .. } = key else { return false };
        let of_source = |row: &&NativeRecordIdentity| row.is_operational_from(source);
        self.cleared_source.as_ref() == Some(source)
            || whole_at.is_some_and(|whole| self.healthy.keys().filter(of_source).count() >= whole as usize)
    }

    /// Without one and the same run of the server, nothing but the time says which of two reads was the later one.
    fn was_read_after<Source: DiagnosticSource, Signal, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
    ) -> bool {
        let is_same_run = scope.native_epoch.is_some() && history.scope.native_epoch == scope.native_epoch;
        let last_seen = history.last_seen_at.datetime();
        last_seen <= self.until.datetime() && (is_same_run || last_seen <= self.from.datetime())
    }

    /// Why this read can't show whether a trouble is over that it doesn't show. `None` if it didn't look for it, or if
    /// its row is still there and only doesn't say enough. `is_compared` says whether the read before was at hand.
    pub(super) fn lacks<Source: DiagnosticSource, Signal: RevisionSignal, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        is_compared: bool,
    ) -> Option<ReadLacks> {
        let key = history.signal.original_identity()?;
        let (NativeRecordIdentity::Operational { source, .. } | NativeRecordIdentity::Replication { source, .. }) = key
        else {
            return None;
        };
        if !self.was_read_after(scope, history) {
            return None;
        }
        if let Some(lacks) = self.partial.get(source) {
            return Some(lacks.clone());
        }
        self.complete.get(source)?;
        let has_row = [&self.undecided, &self.troubled].iter().any(|rows| rows.contains(key))
            || self.healthy.contains_key(key)
            || self.cleared_source.as_ref() == Some(source);
        match history.signal.recovery_basis() {
            RecoveryBasis::Compared => is_compared.then_some(ReadLacks::Comparison),
            RecoveryBasis::Population { .. } | RecoveryBasis::Subject(_) | RecoveryBasis::Replication(_) => {
                (!has_row).then_some(ReadLacks::Row)
            }
            // The missing row of a list shows that it's over, and the other two end in ways of their own.
            RecoveryBasis::Listed(_) | RecoveryBasis::PointOnly | RecoveryBasis::QuietHours => None,
        }
    }

    /// The episode checks the recovery basis, epoch and evidence receipts. The inventory
    /// independently verifies that the named native source could establish this observation.
    pub fn supports<Source: DiagnosticSource, Signal: RevisionSignal, Report, Stages>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        proof: &DiagnosticRecoveryProof,
    ) -> bool {
        if !history.is_known_in(scope) || !history.accepts_recovery(proof) {
            return false;
        }
        let Some(NativeRecordIdentity::Operational { source, .. } | NativeRecordIdentity::Replication { source, .. }) =
            history.signal.original_identity()
        else {
            return false;
        };
        let last_seen = history.last_seen_at.datetime();
        if last_seen > self.until.datetime() {
            return false;
        }
        let read_afterwards = || self.was_read_after(scope, history);
        // A row is exact about its own subject, whatever the read had no room for or the login may not see beside it.
        if let DiagnosticRecoveryProof::ObservedHealthySubject { compared_with, observed_at, .. } = proof {
            let is_read =
                self.complete.get(source) == Some(&SourceState::Collected) || self.partial.contains_key(source);
            return (compared_with.is_some() || is_read) && observed_at == &self.until && read_afterwards();
        }
        if !self.complete.contains_key(source) {
            return false;
        }
        match (proof, history.signal.recovery_basis()) {
            (DiagnosticRecoveryProof::CompleteScope { .. }, RecoveryBasis::Population { quiet_for, .. }) => {
                read_afterwards() && (self.until.datetime() - last_seen).to_std().unwrap_or_default() >= quiet_for
            }
            (DiagnosticRecoveryProof::CompleteScope { .. }, RecoveryBasis::Listed(_)) => read_afterwards(),
            (DiagnosticRecoveryProof::CompleteScope { .. }, _) => false,
            (DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, .. }, _) => {
                self.complete.len() == self.declared && observed_at == &self.until && last_seen <= self.from.datetime()
            }
            // The rows of a subject are decided above. Hours come from a history, never from what a source has now. A new
            // process and the incident of another target need no inventory.
            (
                DiagnosticRecoveryProof::ObservedHealthySubject { .. }
                | DiagnosticRecoveryProof::QuietHours { .. }
                | DiagnosticRecoveryProof::HistoryReplaced { .. }
                | DiagnosticRecoveryProof::ServerRestarted { .. }
                | DiagnosticRecoveryProof::AnotherCopyTookOver { .. }
                | DiagnosticRecoveryProof::GoesOnAtTheServer { .. },
                _,
            ) => false,
        }
    }
}

#[cfg(test)]
mod tests;

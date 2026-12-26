//! A qualified native inventory describes recovery for every episode observed by the same collection.
//! Event and history timestamps alone never prove that a current condition cleared.
use super::{Comparison, EpisodeHistory, RecoveryBasis, RevisionSignal};
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticRecoveryProof, NativeRecordIdentity,
    StateSnapshotDescription,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
    replication_pressure::{ReplicationPressurePoint, ReplicationPressureTrigger},
};
use culprit_model::{Result, UtcInstant, coverage::SourceState};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Event history may carry an acquisition time but cannot establish a current population.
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

    pub(super) fn observe_healthy(&mut self, reference: &DiagnosticEvidenceRef) -> Result<()> {
        let Self::Snapshot(inventory) = self else { return Err(invalid_page()) };
        if inventory.healthy.insert(reference.native_key.clone(), reference.clone()).is_some() {
            return Err(invalid_page());
        }
        Ok(())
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
    declared: usize,
    healthy: HashMap<NativeRecordIdentity, DiagnosticEvidenceRef>,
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
        Ok(Self {
            from: UtcInstant::parse(&snapshot.observed_from)?,
            until: UtcInstant::parse(&snapshot.observed_until)?,
            complete,
            declared: snapshot.sources.len(),
            healthy: HashMap::new(),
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
            RecoveryBasis::Population { .. } if self.population_recovered(key) => {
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

    fn population_recovered(&self, key: &NativeRecordIdentity) -> bool {
        self.healthy.contains_key(key)
            || matches!(key, NativeRecordIdentity::Operational { source, .. }
                if self.cleared_source.as_ref() == Some(source))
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
        // Without one and the same run of the server, nothing but the time says which of two reads was the later one.
        let is_same_run = scope.native_epoch.is_some() && history.scope.native_epoch == scope.native_epoch;
        let read_afterwards = || is_same_run || last_seen <= self.from.datetime();
        // The counters of one subject are exact, whatever the read had no room for.
        if let DiagnosticRecoveryProof::ObservedHealthySubject { compared_with: Some(_), observed_at, .. } = proof {
            return observed_at == &self.until && read_afterwards();
        }
        let Some(state) = self.complete.get(source) else { return false };
        match (proof, history.signal.recovery_basis()) {
            (DiagnosticRecoveryProof::CompleteScope { .. }, RecoveryBasis::Population { quiet_for }) => {
                read_afterwards() && (self.until.datetime() - last_seen).to_std().unwrap_or_default() >= quiet_for
            }
            (DiagnosticRecoveryProof::CompleteScope { .. }, RecoveryBasis::Listed(_)) => read_afterwards(),
            (DiagnosticRecoveryProof::CompleteScope { .. }, _) => false,
            (DiagnosticRecoveryProof::ObservedHealthySubject { observed_at, .. }, _) => {
                *state == SourceState::Collected && observed_at == &self.until && read_afterwards()
            }
            (DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, .. }, _) => {
                self.complete.len() == self.declared && observed_at == &self.until && last_seen <= self.from.datetime()
            }
            // Hours come from a history, never from what a source has now. A new process needs no inventory.
            (
                DiagnosticRecoveryProof::QuietHours { .. }
                | DiagnosticRecoveryProof::HistoryReplaced { .. }
                | DiagnosticRecoveryProof::ServerRestarted { .. }
                | DiagnosticRecoveryProof::AnotherCopyTookOver { .. },
                _,
            ) => false,
        }
    }
}

#[cfg(test)]
mod tests;

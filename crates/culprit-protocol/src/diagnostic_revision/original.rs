//! A qualified native inventory describes recovery for every episode observed by the same collection.
//! Event and history timestamps alone never prove that a current condition cleared.
use super::{EpisodeHistory, RecoveryBasis};
use crate::{
    DiagnosticRecoveryProof, NativeRecordIdentity, StateSnapshotDescription,
    diagnostic_scope::{DiagnosticScope, DiagnosticSource},
    invalid_page,
    replication_pressure::ReplicationMeasurement,
};
use culprit_model::{Result, UtcInstant, coverage::SourceState};
use std::collections::BTreeMap;

/// Only retain the clock and the distinct, uninterrupted sources. The observation roster,
/// event details and acquisition recipe belong to the immutable capture, not each diagnosis.
pub struct RecoveryInventory {
    from: UtcInstant,
    until: UtcInstant,
    complete: BTreeMap<String, SourceState>,
    declared: usize,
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
        })
    }

    pub fn observed_at(&self) -> &UtcInstant {
        &self.until
    }

    /// The episode checks the recovery basis, epoch and evidence receipts. The inventory
    /// independently verifies that the named native source could establish this observation.
    pub fn supports<Source: DiagnosticSource, Signal, Report, Stages, Gauge: ReplicationMeasurement>(
        &self,
        scope: &DiagnosticScope<Source>,
        history: &EpisodeHistory<Source, Signal, Report, Stages>,
        basis: RecoveryBasis<'_, Gauge>,
        key: &NativeRecordIdentity,
        proof: &DiagnosticRecoveryProof,
    ) -> bool {
        if !history.scope.same_scope(scope) || !history.accepts_recovery(basis, proof) {
            return false;
        }
        let (NativeRecordIdentity::Operational { source, .. } | NativeRecordIdentity::Replication { source, .. }) = key
        else {
            return false;
        };
        let Some(state) = self.complete.get(source) else { return false };
        let last_seen = history.last_seen_at.datetime();
        if last_seen > self.until.datetime() {
            return false;
        }
        match proof {
            DiagnosticRecoveryProof::CompleteScope { .. } => true,
            DiagnosticRecoveryProof::ObservedHealthySubject { observed_at, .. } => {
                *state == SourceState::Collected
                    && observed_at == &self.until
                    && (scope.native_epoch.is_some() || last_seen <= self.from.datetime())
            }
            DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, .. } => {
                self.complete.len() == self.declared && observed_at == &self.until && last_seen <= self.from.datetime()
            }
            DiagnosticRecoveryProof::FocusedParticipantGone { .. } => false,
        }
    }
}

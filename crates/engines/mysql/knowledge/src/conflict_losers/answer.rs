//! What an incident says about the accounts whose changes were given up.
use super::{CONFLICT_LOSERS_SOURCE, ConflictLosers, ConflictTrace};
use crate::invalid;
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::{DerivedClaimKind, DerivedPartKind},
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SharedResourceReadScope,
    declared_reads::ReadRow,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedPartProof, ResponsiblePart},
    },
    source_read::{SeenWork, SnapshotReceipts},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ConflictLosersAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub observation: DiagnosticEvidenceRef,
    pub found: ConflictLosers,
}

impl SeenWork for ConflictLosersAnswer {
    /// It is about changes that are over, and not about what a session does now.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl ConflictLosersAnswer {
    pub fn from_row(
        read: SnapshotReceipts,
        (observation, found): (&DiagnosticEvidenceRef, &ConflictLosers),
    ) -> Result<Self> {
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation: observation.clone(),
            found: found.clone(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && SharedResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|server| server.accepts_answer(&self.basis_context, None))
            && self.result.admits_operational_singleton(
                CONFLICT_LOSERS_SOURCE,
                self.source_state,
                Some(&self.observation),
            )
            && self
                .observation
                .singleton_operational_key(CONFLICT_LOSERS_SOURCE)
                .is_some_and(|key| self.found.key().is_ok_and(|own| own == key))
            && self.found.matches_read(&self.result_context)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.observation].into_iter()
    }

    /// Who lost, and never who won.
    pub fn words(&self) -> Vec<Message> {
        let is_cut = self.source_state == SourceState::Partial;
        std::iter::once(self.who()).chain(is_cut.then(|| message!("incident.mysql.conflict_losers.more"))).collect()
    }

    fn who(&self) -> Message {
        let ConflictLosers { trace, from, started_at, losers, .. } = &self.found;
        // Both servers write an account like this. As a name, because a stored sentence hides the address in a mere text.
        let accounts: Vec<_> = losers.iter().map(|loser| format!("{}@{}", loser.login, loser.host)).collect();
        let (accounts, since) = (MessageValue::names(&accounts), |at: &String| MessageValue::Timestamp(at.clone()));
        match (trace, losers.is_empty()) {
            (ConflictTrace::RefusedByTheGroup, false) => {
                message!("incident.mysql.conflict_losers.refused", account = accounts, since = since(from))
            }
            (ConflictTrace::RefusedByTheGroup, true) => {
                message!("incident.mysql.conflict_losers.nobody_refused", since = since(from))
            }
            (ConflictTrace::FailedCommits, false) => {
                message!("incident.mysql.conflict_losers.failed", account = accounts, since = since(started_at))
            }
            (ConflictTrace::FailedCommits, true) => {
                message!("incident.mysql.conflict_losers.nobody_failed", since = since(started_at))
            }
        }
    }

    pub fn retained_explanation(&self) -> Result<IncidentExplanation> {
        let mut incident = IncidentExplanation::default();
        let mut words = self.words().into_iter();
        let who = words.next().ok_or_else(invalid)?;
        if self.found.losers.is_empty() {
            incident.add_limitation(who);
        } else {
            incident.claim(DerivedClaimKind::Supports, who);
        }
        words.for_each(|more| incident.add_limitation(more));
        // One login can come from many hosts. It lost, and whose change won isn't recorded, so it only had a part.
        let mut seen = BTreeSet::new();
        for login in self.found.losers.iter().map(|loser| &loser.login).filter(|login| seen.insert(*login)) {
            let (likely, row) = (DerivedPartProof::Likely, vec![self.observation.clone()]);
            incident.participants.blame(ResponsiblePart::new(DerivedPartKind::Login, login, likely, row)?)?;
        }
        Ok(incident)
    }
}

#[cfg(test)]
mod tests;

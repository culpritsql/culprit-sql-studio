//! What an incident says about the logins that changed rows on a replica itself.
use super::{REPLICA_WRITERS_SOURCE, ReplicaClientWrites, ReplicaWriters};
use crate::invalid;
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::{DerivedClaimKind, DerivedPartKind},
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    declared_reads::ReadRow,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedPartProof, ResponsiblePart},
    },
    source_read::{ReadAuthority, SeenWork, SnapshotReceipts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicaWritersAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub observation: DiagnosticEvidenceRef,
    pub found: ReplicaWriters,
}

impl SeenWork for ReplicaWritersAnswer {
    /// It is about everything since the server started, and not about what a session does now.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl ReplicaWritersAnswer {
    pub fn from_row(
        read: SnapshotReceipts,
        (observation, found): (&DiagnosticEvidenceRef, &ReplicaWriters),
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
        let authority = ReadAuthority::Local;
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.result.admits_operational_singleton(
                REPLICA_WRITERS_SOURCE,
                self.source_state,
                Some(&self.observation),
            )
            && self
                .observation
                .singleton_operational_key(REPLICA_WRITERS_SOURCE)
                .is_some_and(|key| self.found.key().is_ok_and(|own| own == key))
            && self.found.matches_read(&self.result_context)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.observation].into_iter()
    }

    /// The server says who, and never that these rows stopped the channel.
    pub fn words(&self) -> Vec<Message> {
        vec![self.who(), self.may_write()]
    }

    fn who(&self) -> Message {
        let since = MessageValue::Timestamp(self.found.started_at.clone());
        if self.found.logins.is_empty() {
            return message!("incident.mysql.replica_writers.nobody", since = since);
        }
        let logins = self.found.logins.join(", ");
        if self.source_state == SourceState::Partial {
            return message!("incident.mysql.replica_writers.most", login = logins, since = since);
        }
        message!("incident.mysql.replica_writers.logins", login = logins, since = since)
    }

    fn may_write(&self) -> Message {
        match self.found.may_write {
            ReplicaClientWrites::Everybody => message!("incident.mysql.replica_writers.everybody"),
            ReplicaClientWrites::Administrators => message!("incident.mysql.replica_writers.administrators"),
            ReplicaClientWrites::Nobody => message!("incident.mysql.replica_writers.read_only"),
        }
    }

    pub fn retained_explanation(&self) -> Result<IncidentExplanation> {
        let mut incident = IncidentExplanation::default();
        if self.found.logins.is_empty() {
            incident.add_limitation(self.who());
        } else {
            incident.claim(DerivedClaimKind::Supports, self.who());
        }
        incident.claim(DerivedClaimKind::Observed, self.may_write());
        for login in &self.found.logins {
            let (likely, row) = (DerivedPartProof::Likely, vec![self.observation.clone()]);
            incident.participants.blame(ResponsiblePart::new(DerivedPartKind::Login, login, likely, row)?)?;
        }
        Ok(incident)
    }
}

#[cfg(test)]
mod tests;

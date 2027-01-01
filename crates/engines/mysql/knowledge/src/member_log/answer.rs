//! What the server's log adds to the incident of a member that its group lacks. The log says what happened first, and
//! never why.
use super::{GroupMemberLog, MEMBER_LOG_SOURCE, MemberLogEntry, MemberLogEvent};
use crate::invalid;
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SharedResourceReadScope,
    declared_reads::ReadRow,
    derived_diagnosis::explanation::IncidentExplanation,
    source_read::{SeenWork, SnapshotReceipts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MemberLogAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub observation: DiagnosticEvidenceRef,
    pub log: GroupMemberLog,
}

impl SeenWork for MemberLogAnswer {
    /// It is about a server, and not about what a session does.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl MemberLogAnswer {
    pub fn from_row(
        read: SnapshotReceipts,
        (observation, log): (&DiagnosticEvidenceRef, &GroupMemberLog),
    ) -> Result<Self> {
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation: observation.clone(),
            log: log.clone(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        self.result.follows_native_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && SharedResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|server| server.accepts_answer(&self.basis_context, None))
            && self.result.admits_operational_singleton(MEMBER_LOG_SOURCE, self.source_state, Some(&self.observation))
            && self
                .observation
                .singleton_operational_key(MEMBER_LOG_SOURCE)
                .is_some_and(|key| self.log.key().is_ok_and(|own| own == key))
            && self.log.matches_read(&self.result_context)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.observation].into_iter()
    }

    /// The newest entry says what happened to the member last. Only the one right before a removal belongs to it.
    pub fn words(&self) -> Message {
        use MemberLogEvent::{Reachable, Removed, Unreachable};
        let member = self.log.address.as_str();
        let time = |at: &str| MessageValue::Timestamp(at.into());
        let removed = |at: &str| message!("incident.mysql.group.log.removed", member = member, removed = time(at));
        match self.log.entries.as_slice() {
            [] => message!(
                "incident.mysql.group.log.nothing",
                member = member,
                from = time(&self.log.from),
                until = time(&self.log.until)
            ),
            [MemberLogEntry { event: Unreachable, logged_at }, ..] => {
                message!("incident.mysql.group.log.unreachable", member = member, unreachable = time(logged_at))
            }
            [MemberLogEntry { event: Reachable, logged_at }, ..] => message!(
                "incident.mysql.group.log.reachable",
                member = member,
                reachable = time(logged_at),
                until = time(&self.log.until)
            ),
            [MemberLogEntry { event: Removed, logged_at: gone }, before, ..] => match before.event {
                Unreachable => message!(
                    "incident.mysql.group.log.unreachable_first",
                    member = member,
                    unreachable = time(&before.logged_at),
                    removed = time(gone)
                ),
                Reachable => message!(
                    "incident.mysql.group.log.removed_when_reachable",
                    member = member,
                    reachable = time(&before.logged_at),
                    removed = time(gone)
                ),
                // An earlier removal had its own reason.
                Removed => removed(gone),
            },
            [MemberLogEntry { event: Removed, logged_at }] if self.source_state == SourceState::Collected => message!(
                "incident.mysql.group.log.removed_alone",
                member = member,
                removed = time(logged_at),
                from = time(&self.log.from)
            ),
            // Older entries than those that were read could still say more.
            [MemberLogEntry { event: Removed, logged_at }] => removed(logged_at),
        }
    }

    pub fn retained_explanation(&self) -> IncidentExplanation {
        let mut incident = IncidentExplanation::default();
        if self.log.entries.is_empty() {
            incident.add_limitation(self.words());
        } else {
            incident.claim(DerivedClaimKind::Observed, self.words());
        }
        incident
    }
}

#[cfg(test)]
mod tests;

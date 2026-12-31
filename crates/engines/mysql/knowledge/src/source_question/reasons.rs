//! What an incident has to say so that one of MySQL's own questions is asked about it, and which answer belongs to that.
//! These incidents say everything that their question needs, so none of this depends on where they are kept.
use super::{MysqlAnswer, MysqlPrerequisite, MysqlQuestion};
use crate::{
    conflict_losers::ConflictRequest, diagnostic_incident::MysqlDiagnosticIncident, instance::is_instance,
    member_log::MemberLogRequest, replica_writers::differs_from_its_source,
};
use culprit_check_kit::declared_incident::IncidentCase;
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef};

impl<Focus> MysqlPrerequisite<Focus> {
    pub(super) fn in_incident(question: MysqlQuestion, incident: &MysqlDiagnosticIncident) -> Option<Self> {
        let reason = match (question, incident) {
            (MysqlQuestion::GroupMemberLog, MysqlDiagnosticIncident::GroupMemberGone { loss }) => {
                Self::MemberGone { loss: loss.clone() }
            }
            (MysqlQuestion::ReplicaWriters, MysqlDiagnosticIncident::ChannelStopped(failure)) => {
                Self::ReplicaDiffers { failure: Box::new(failure.clone()) }
            }
            (MysqlQuestion::ConflictLosers, MysqlDiagnosticIncident::ReplicationMemberChange { interval }) => {
                Self::WritesGivenUp { interval: interval.clone() }
            }
            _ => return None,
        };
        reason.says_enough().then_some(reason)
    }

    /// Whether the incident itself is a reason. Who waits for a metadata lock is in the row of a request.
    fn says_enough(&self) -> bool {
        match self {
            Self::ObservedMetadataLockWait { .. } => false,
            Self::MemberGone { loss } => MemberLogRequest::about(loss).is_some(),
            Self::ReplicaDiffers { failure } => differs_from_its_source(failure),
            Self::WritesGivenUp { interval } => ConflictRequest::about(interval).is_some(),
        }
    }

    /// Whether `basis` is the row of this server that showed the trouble.
    pub(super) fn is_shown_by(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        let is_its_row = match (self, target) {
            (Self::MemberGone { loss }, CollectionTarget::Shared(server)) => {
                is_instance(server) && loss.still_missing.reference == *basis
            }
            (Self::ReplicaDiffers { failure }, CollectionTarget::Database(replica)) => {
                replica.engine == crate::ID && failure.can_open_from(&basis.native_key)
            }
            (Self::WritesGivenUp { interval }, CollectionTarget::Shared(server)) => {
                is_instance(server) && interval.after.reference == *basis
            }
            _ => false,
        };
        is_its_row && self.says_enough()
    }

    pub(crate) fn is_answered_by(&self, answer: &MysqlAnswer) -> bool {
        match (self, answer) {
            // This answer names nobody itself. Its capture recorded whose wait it was asked about.
            (Self::ObservedMetadataLockWait { .. }, MysqlAnswer::MetadataLockContext(_)) => true,
            (Self::MemberGone { loss }, MysqlAnswer::GroupMemberLog(answer)) => {
                MemberLogRequest::about(loss) == Some(answer.log.request())
            }
            // The answer is about every login of the server, whatever the channel is called.
            (Self::ReplicaDiffers { .. }, MysqlAnswer::ReplicaWriters(_)) => self.says_enough(),
            (Self::WritesGivenUp { interval }, MysqlAnswer::ConflictLosers(answer)) => {
                ConflictRequest::about(interval) == Some(answer.found.request())
            }
            _ => false,
        }
    }
}

impl<Focus: PartialEq> MysqlPrerequisite<Focus> {
    pub(super) fn is_from(&self, incident: &MysqlDiagnosticIncident) -> bool {
        Self::in_incident(self.question(), incident).as_ref() == Some(self)
    }
}

impl MysqlAnswer {
    /// Its only row can be out of the archive by now. The answer has kept what it said, and only that row can disprove it.
    pub(crate) fn still_holds(&self, read_again: Option<&Self>) -> bool {
        read_again.is_none_or(|again| again == self)
    }
}

#[cfg(test)]
mod tests;

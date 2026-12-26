//! Presentation of native incident evidence.
use crate::metadata_locks::queue::MetadataQueueCandidate;
use crate::source_question::MetadataLockContextAnswer;
use culprit_model::i18n::ReportText;
use culprit_model::reports::blocking_explanations::BlockingExplanation;
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    error_detail::DeliveryProblem,
    format, t,
};
use culprit_model::{i18n::Message, message};
use culprit_protocol::{
    NativeRecordIdentity,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
    blocking::queue::MetadataQueueEvidence,
    derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant},
    reports::blocking::MetadataQueueReport,
};

pub fn metadata_lock_context() -> Message {
    message!("view.metadata_queue.candidate.recorded")
}

pub fn missing_metadata_lock_context() -> Message {
    message!("view.metadata_queue.candidate.missing")
}

impl culprit_check_kit::lock_advice::MetadataTicket for MetadataQueueCandidate {
    fn summary(count: u32) -> String {
        t!("view.metadata_queue.candidate.summary", count = count)
    }

    fn explanation(&self) -> BlockingExplanation {
        BlockingExplanation {
            key: self.key.clone(),
            victim_summary: ReportText::from(message!(
                "view.metadata_queue.candidate.victim",
                session = &self.affected.session.id
            )),
            mechanism: ReportText::from(message!(
                "view.metadata_queue.candidate.mechanism",
                resource =
                    format::escaped_preview(&format!("{}.{}", self.resource.schema, self.resource.name), 256).text,
                pending = self.pending_exclusive.len() as u32,
                holders = self.granted_holders.len() as u32
            )),
            investigation: ReportText::from(message!("view.metadata_queue.candidate.action")),
            verify: ReportText::from(message!("view.metadata_queue.candidate.verify")),
        }
    }
}

/// What a session of the answer has to do with the wait. Nothing, if the queue doesn't name it.
fn role_of(case: &MetadataQueueCandidate, actor: &ActivityKey) -> Option<Role> {
    if actor == &case.affected {
        return Some(Role::Affected);
    }
    case.participants().any(|entry| &entry.actor == actor).then_some(Role::Context)
}

impl<Resource: PartialEq> MetadataLockContextAnswer<MetadataQueueEvidence<Resource, MetadataQueueCandidate>> {
    /// A pending ticket or a granted holder adds context, never a proved blocker.
    /// Walk the authenticated source order, independent of how the graph grouped the actors.
    pub fn retained_explanation<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source>(
        &self,
        report: MetadataQueueReport<Resource, MetadataQueueCandidate>,
        frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
    ) -> Result<IncidentExplanation> {
        if !self.is_valid()
            || !frame.read_complete()
            || self.evidence != report.evidence
            || self.observations.len() != frame.references().len()
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        let Some(case) = report.evidence.candidates.first() else {
            let mut incident = IncidentExplanation::default();
            incident.add_limits(report.limitations);
            return Ok(incident);
        };
        let words = report
            .explanations
            .iter()
            .find(|words| words.key == case.key)
            .ok_or_else(|| DeliveryProblem::Integrity.error())?;
        // Who asked first isn't known, and the server doesn't say that one of them waits for another.
        let mut incident = IncidentExplanation::words(
            DerivedClaimKind::Supports,
            &words.mechanism,
            &words.investigation,
            &words.verify,
        )
        .with_victim(&words.victim_summary);
        incident.add_limits(report.limitations);
        for receipt in &self.observations {
            let NativeRecordIdentity::Activity(actor) = &receipt.native_key else {
                return Err(DeliveryProblem::Integrity.error());
            };
            let row = frame
                .row(actor)
                .filter(|row| row.reference == Some(receipt))
                .ok_or_else(|| DeliveryProblem::Integrity.error())?;
            if !frame.has_session_generation_authority(&actor.session) {
                continue;
            }
            let Some(role) = role_of(case, actor) else { continue };
            let at = &frame.native().at;
            let seen = DerivedParticipant::from_activity(row.observation, [role], at, None, receipt.clone());
            incident.participants.add(seen)?;
        }
        Ok(incident)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata_locks::MysqlMetadataLockResource;
    use culprit_model::{NativeActivityIdentity, blocking::MetadataQueueCandidateActor};

    fn session(id: &str) -> ActivityKey {
        let session = NativeActivityIdentity { id: id.into(), generation: "1".into() };
        ActivityKey { session, request: None, transaction: None }
    }

    #[test]
    fn only_the_session_that_waits_is_affected_and_the_queue_is_context() {
        let queued = |id| MetadataQueueCandidateActor {
            actor: session(id),
            modes: vec!["EXCLUSIVE".into()],
            durations: vec!["TRANSACTION".into()],
            requesting_events: vec!["1".into()],
        };
        let case = MetadataQueueCandidate {
            key: "queue".into(),
            observed_at: "2020-01-01T00:00:00Z".into(),
            resource: MysqlMetadataLockResource {
                object_type: "TABLE".into(),
                schema: "shop".into(),
                name: "items".into(),
            },
            affected: session("1"),
            requested_mode: "SHARED_READ".into(),
            pending_exclusive: vec![queued("2")],
            granted_holders: vec![queued("3")],
        };
        let roles = ["1", "2", "3", "4"].map(|id| role_of(&case, &session(id)));
        assert_eq!(roles, [Some(Role::Affected), Some(Role::Context), Some(Role::Context), None]);
    }
}

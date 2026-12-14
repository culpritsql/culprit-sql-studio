//! Presentation of native incident evidence.
use crate::metadata_locks::queue::MetadataQueueCandidate;
use crate::source_question::MetadataLockContextAnswer;
use culprit_model::i18n::ReportText;
use culprit_model::reports::blocking_explanations::BlockingExplanation;
use culprit_model::{Result, error_detail::DeliveryProblem, format, t};
use culprit_model::{i18n::Message, message};
use culprit_protocol::{
    NativeRecordIdentity,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
    blocking::queue::MetadataQueueEvidence,
    derived_diagnosis::{DerivedIncidentQuery, explanation::IncidentExplanation},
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

impl<Resource: PartialEq> MetadataLockContextAnswer<MetadataQueueEvidence<Resource, MetadataQueueCandidate>> {
    /// A pending ticket or a granted holder adds context, never a proved blocker.
    /// Walk the authenticated source order, independent of how the graph grouped the actors.
    pub fn retained_explanation<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source, Cached>(
        &self,
        report: MetadataQueueReport<Resource, MetadataQueueCandidate>,
        frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, Cached>>> {
        if !self.is_valid()
            || !frame.read_complete()
            || self.evidence != report.evidence
            || self.observations.len() != frame.references().len()
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        let mut incident = IncidentExplanation::default();
        incident.add_limits(report.limitations);
        let Some(case) = report.evidence.candidates.first() else { return Ok(incident) };
        let words = report
            .explanations
            .iter()
            .find(|words| words.key == case.key)
            .ok_or_else(|| DeliveryProblem::Integrity.error())?;
        incident.merge_followup(IncidentExplanation::with_victim(
            &words.victim_summary,
            &words.mechanism,
            &words.investigation,
            &words.verify,
        ));
        let participants = case.participants().map(|entry| &entry.actor).collect::<std::collections::BTreeSet<_>>();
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
            let destination = if actor == &case.affected {
                &mut incident.affected
            } else if participants.contains(actor) {
                &mut incident.candidates
            } else {
                continue;
            };
            destination.push(DerivedIncidentQuery::from_qualified_request(row.observation, receipt.clone()));
        }
        Ok(incident)
    }
}

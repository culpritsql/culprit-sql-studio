//! Project only the wait and candidates proven by this frame. A session's
//! previous batch cannot establish the statement that produced transaction log.
use super::{CommitPipelineReport, Primary, invalid, words::stage_words};
use culprit_model::{
    Result,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    locate_error, message,
};
use culprit_protocol::{
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant},
    reports::commit_pipeline::{CommitPipelineIncrease, CommitPipelineProducerActor},
};

pub fn incident<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source>(
    report: CommitPipelineReport<impl Sized>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
) -> Result<IncidentExplanation> {
    let primary = Primary::from_frame(frame, &report.original)?;
    if primary.actor.key != report.actor {
        return Err(locate_error!(invalid()));
    }
    let (Some(stage), Some(mechanism)) = (report.stage, &report.mechanism) else {
        let mut explanation = IncidentExplanation::default();
        explanation.limitations.push(report.summary.into_message());
        explanation.add_limits(report.limitations);
        return Ok(explanation);
    };
    let waited_for = stage_words(stage);
    // What the server counted in the time around the wait is about everybody, and not about this request alone.
    let counted = mechanism.message() != waited_for;
    let (action, verify) = (report.investigation.message(), report.verify.message());
    let mut explanation = IncidentExplanation::from_messages(DerivedClaimKind::Observed, waited_for, action, verify)
        .with_victim(&report.summary);
    if counted {
        explanation.claim(DerivedClaimKind::Supports, message!("view.commit_pipeline.interval.mechanism"));
    }
    if frame.has_session_generation_authority(&report.actor.session) {
        let at = &frame.native().at;
        let affected = [Role::Affected];
        let waited = DerivedParticipant::from_activity(primary.actor, affected, at, None, primary.primary.clone());
        explanation.participants.add(waited)?;
    }
    for increase in report.increases {
        if let CommitPipelineIncrease::TransactionLogBytes { before, after, actor: Some(producer), .. } = increase {
            explanation.participants.add(wrote_log(frame, *producer, [*before, *after])?)?;
        }
    }
    explanation.add_limits(report.context_summaries);
    explanation.add_limits(report.limitations);
    Ok(explanation)
}

/// The log grew while its transaction was open. Whether its last batch or an earlier one wrote it isn't known, so nothing it
/// ran is blamed.
fn wrote_log<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
    producer: CommitPipelineProducerActor,
    readings: [culprit_protocol::DiagnosticEvidenceRef; 2],
) -> Result<DerivedParticipant> {
    let actor = frame
        .row(&producer.actor)
        .filter(|row| {
            row.reference == Some(&producer.reference)
                && row.observation.idle
                && row.observation.key.request.is_none()
                && frame.has_session_generation_authority(&row.observation.key.session)
        })
        .ok_or_else(|| locate_error!(invalid()))?
        .observation;
    let at = &frame.native().at;
    let mut participant = DerivedParticipant::from_activity(actor, [Role::Contributor], at, None, producer.reference);
    participant.evidence.extend(readings);
    Ok(participant)
}

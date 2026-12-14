//! Project only the wait and candidates proven by this frame. A session's
//! previous batch cannot establish the statement that produced transaction log.
use super::{CommitPipelineReport, Primary, invalid};
use culprit_model::{
    Result, locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity, explanation::IncidentExplanation},
    reports::commit_pipeline::{CommitPipelineIncrease, CommitPipelineProducerActor},
};

pub fn incident<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source, Cached>(
    report: CommitPipelineReport<impl Sized>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, Cached>>> {
    let primary = Primary::from_frame(frame, &report.original)?;
    if primary.actor.key != report.actor {
        return Err(locate_error!(invalid()));
    }
    let Some(mechanism) = &report.mechanism else {
        let mut explanation = IncidentExplanation::default();
        explanation.limitations.push(report.summary.into_message());
        explanation.add_limits(report.limitations);
        return Ok(explanation);
    };
    let mut explanation =
        IncidentExplanation::with_victim(&report.summary, mechanism, &report.investigation, &report.verify);
    if let Some(query) = frame.incident_query(&report.actor)? {
        explanation.affected.push(query);
    }
    for increase in report.increases {
        if let CommitPipelineIncrease::TransactionLogBytes { before, after, actor: Some(producer), .. } = increase {
            let query = candidate(frame, *producer, *before, *after)?;
            explanation.candidates.push(query);
        }
    }
    explanation.add_limits(report.context_summaries);
    explanation.add_limits(report.limitations);
    Ok(explanation)
}

fn candidate<Session: NativeSessionDetails + Clone, Lock: ActivityLock, Source, Cached>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
    producer: CommitPipelineProducerActor,
    before: culprit_protocol::DiagnosticEvidenceRef,
    after: culprit_protocol::DiagnosticEvidenceRef,
) -> Result<DerivedIncidentQuery<Session, Cached>> {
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
    Ok(DerivedIncidentQuery {
        causal_role: None,
        identity: Some(DerivedQueryIdentity::Activity { actor: producer.actor, statement: None }),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: DerivedCaller::from_activity(actor, &producer.reference)?,
        evidence: vec![before, after, producer.reference],
    })
}

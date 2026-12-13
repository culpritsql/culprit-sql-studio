//! Bind the selected PostgreSQL answer and authenticated continuation to their native owner.
use super::{AnswerCapture, DiagnosticEpisode, Explanation, PostgresAnswer, Result};
use crate::analysis::transaction_metadata::comparison::endpoints;
use crate::retained_synthesis::checks_synthesis::{IncidentReferences, invalid};
use crate::telemetry::{
    PostgresPrerequisite, SourceReadAnswer, SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
};
use crate::{DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::{
    locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_postgres_knowledge::transaction_metadata::{
    TransactionMetadataAnswer,
    incident::{CounterFollowup, TransactionCandidate},
};
use culprit_postgres_portable::capture::PostgresQuestion;
mod postgres;
use postgres::{resolved_point, slru_inputs};

pub fn append(
    result: &AnswerCapture<'_>,
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
    answer: &TransactionMetadataAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let point = resolved_point(result, answer)?;
    let followup = continuation(originals, episode)?;
    let inputs = slru_inputs(originals)?;
    let endpoints = endpoints(&inputs)?;
    let incident = answer.retained_explanation(point, followup, endpoints)?;
    let bound = incident.try_map_queries(|candidate| {
        let reference = answer.observation.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let query = match candidate {
            TransactionCandidate::Overflow(request) => {
                DerivedIncidentQuery::from_qualified_request(request, reference.clone())
            }
            TransactionCandidate::Xmin { actor, client } => DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::Activity { actor, statement: None }),
                sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                caller: client.map(|client| DerivedCaller {
                    client: Some(client.clone()),
                    session_context: None,
                    evidence: reference.clone(),
                }),
                evidence: vec![reference.clone()],
            },
        };
        query.is_valid().then_some(query).ok_or_else(|| locate_error!(invalid()))
    })?;
    explanation.merge_followup(bound);
    Ok(())
}

fn continuation<'a>(originals: &IncidentReferences<'_>, episode: &'a DiagnosticEpisode) -> Result<CounterFollowup<'a>> {
    let question = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
    let Some(stage) = episode.source_reads.latest(question).filter(|stage| {
        matches!(
            stage.focus.prerequisite,
            SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation { .. })
        )
    }) else {
        return Ok(CounterFollowup::Unplanned);
    };
    let SourceReadStageState::Answered { answer } = &stage.state else { return Ok(CounterFollowup::Pending) };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(later)) = answer.as_ref() else {
        return Err(locate_error!(invalid()));
    };
    if super::super::select_originals(originals, &stage.focus, answer)?.is_none() {
        return Ok(CounterFollowup::Pending);
    }
    Ok(CounterFollowup::Recorded(later))
}

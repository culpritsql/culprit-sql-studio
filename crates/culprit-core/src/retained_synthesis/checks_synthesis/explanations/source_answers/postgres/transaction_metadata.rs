//! A native overflow state is a transaction candidate, never proof that its current SQL caused the wait.
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::{invalid, queries};
use culprit_model::message;

use crate::telemetry::{
    PostgresPrerequisite, SourceReadAnswer, SourceReadPrerequisite, SourceReadQuestion, SourceReadStage,
    SourceReadStageState,
};
use crate::{DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::ActivityKey;
use culprit_model::locate_error;
use culprit_model::{
    identity::BlockingRequestState,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_postgres_knowledge::transaction_metadata::{PostgresSlruChange, TransactionMetadataAnswer};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::reports::incident_history_report::IncidentHistoryEvidence;
mod postgres;
use super::{DiagnosticEpisode, Explanation, OriginalProjection, PostgresAnswer, Result};
use postgres::{resolved_point, slru_inputs};
pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    answer: &TransactionMetadataAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let point = resolved_point(originals, answer)?;
    retain_recorded_points(originals, episode, explanation)?;
    let inputs = comparison_inputs(originals, episode, answer)?;
    append_continuation_context(originals, episode, explanation)?;
    if continuation_answer(originals, episode)?.is_some()
        && let Some(point) = point
    {
        explanation.add_limitation(culprit_model::message!(
            "view.transaction_metadata.continuation.original",
            at = culprit_model::i18n::MessageValue::Timestamp(point.observed_at.as_str().to_string())
        ));
    }
    let report = culprit_core::analysis::transaction_metadata::explain(answer, point, &inputs)?;
    for change in &report.slru_changes {
        let PostgresSlruChange::Observed { before, after, .. } = change else { continue };
        for reference in [before.as_ref(), after.as_ref()] {
            if !explanation.context_evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(reference)) {
                explanation.context_evidence.push(IncidentHistoryEvidence {
                    label: message!("view.transaction_metadata.slru.evidence").into(),
                    capture: reference.capture_ref(),
                    reference: Some(reference.clone()),
                    availability: message!("view.transaction_metadata.slru.authenticated").into(),
                });
            }
        }
    }
    explanation.mechanism = Some(report.summary.into_message());
    explanation.action = Some(report.investigation.into_message());
    explanation.verify = Some(report.verify.into_message());
    for message in report.limitation_messages {
        explanation.add_limitation(message);
    }
    if let (Some(point), Some(reference)) = (point, &answer.observation) {
        for cache in &point.caches {
            if cache.overflowed != Some(true)
                || !report.observed_overflows.contains(&cache.actor.key.session)
                || cache.actor.key.request.is_none()
            {
                continue;
            }
            explanation.candidates.push(queries::from_qualified_request(&cache.actor, reference.clone()));
        }
        for observed in &report.observed_xmin_sources {
            let Some(holder) = point.xmin_retaining_session(observed) else { continue };
            let session = holder.session.as_ref().ok_or_else(|| locate_error!(invalid()))?;
            let caller = holder
                .client
                .as_ref()
                .filter(|client| client.application.is_some() || client.user.is_some() || client.host.is_some())
                .map(|client| DerivedCaller {
                    client: Some(client.clone()),
                    session_context: None,
                    evidence: reference.clone(),
                });
            let candidate = DerivedIncidentQuery {
                causal_role: None,
                identity: Some(DerivedQueryIdentity::Activity {
                    actor: ActivityKey { session: session.clone(), request: None, transaction: None },
                    statement: None,
                }),
                sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                caller,
                evidence: vec![reference.clone()],
            };
            if !candidate.is_valid() {
                return Err(locate_error!(invalid()));
            }
            explanation.candidates.push(candidate);
        }
    }
    // No native dependency/row-lock edge in this question identifies an exclusive or contributing culprit.
    Ok(())
}

fn retain_recorded_points(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    explanation: &mut Explanation,
) -> Result<()> {
    for stage in episode.source_reads.iter() {
        let SourceReadStageState::Answered { answer } = &stage.state else {
            continue;
        };
        let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(answer)) = answer.as_ref() else {
            continue;
        };
        if resolved_point(originals, answer)?.is_none() {
            continue;
        }
        let Some(reference) = &answer.observation else {
            continue;
        };
        if !explanation.context_evidence.iter().any(|row| row.reference.as_ref() == Some(reference)) {
            explanation.context_evidence.push(IncidentHistoryEvidence {
                label: message!("view.transaction_metadata.slru.evidence").into(),
                capture: reference.capture_ref(),
                reference: Some(reference.clone()),
                availability: message!("view.transaction_metadata.slru.authenticated").into(),
            });
        }
    }
    Ok(())
}

fn comparison_inputs<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    initial: &TransactionMetadataAnswer,
) -> Result<Vec<culprit_core::analysis::transaction_metadata::SlruOriginal<'a>>> {
    let inputs = slru_inputs(originals)?;
    let Some(later) = continuation_answer(originals, episode)? else {
        return Ok(if continuation_stage(episode).is_some() { Vec::new() } else { inputs });
    };
    let Some(second) = &later.observation else {
        return Ok(Vec::new());
    };
    // The explicit bounded continuation pairs only these exact originals, never a more convenient ambient point.
    Ok(inputs
        .into_iter()
        .filter(|input| initial.observation.as_ref() == Some(&input.reference) || second == &input.reference)
        .collect())
}

fn continuation_stage(episode: &DiagnosticEpisode) -> Option<&SourceReadStage> {
    let stage = episode.source_reads.latest(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))?;
    matches!(
        stage.focus.prerequisite,
        SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation { .. })
    )
    .then_some(stage)
}
fn continuation_answer<'a>(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &'a DiagnosticEpisode,
) -> Result<Option<&'a TransactionMetadataAnswer>> {
    let Some(stage) = continuation_stage(episode) else { return Ok(None) };
    let SourceReadStageState::Answered { answer } = &stage.state else {
        return Ok(None);
    };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(value)) = answer.as_ref() else {
        return Ok(None);
    };
    Ok(super::super::has_original(originals, &stage.focus, answer)?.then_some(value))
}
fn append_continuation_context(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some(later) = continuation_answer(originals, episode)? else {
        return Ok(());
    };
    explanation.add_limitation(culprit_model::message!(
        "view.transaction_metadata.continuation.recorded",
        from = culprit_model::i18n::MessageValue::Timestamp(later.result_context.observed_from.as_str().to_string()),
        until = culprit_model::i18n::MessageValue::Timestamp(later.result_context.observed_until.as_str().to_string()),
        state = culprit_model::i18n::MessageValue::keyword(match later.source_state {
            culprit_model::coverage::SourceState::Collected => "collected",
            culprit_model::coverage::SourceState::Partial => "partial",
            culprit_model::coverage::SourceState::Empty => "empty",
            culprit_model::coverage::SourceState::Unavailable => "unavailable",
            culprit_model::coverage::SourceState::NotApplicable => "not-applicable",
        })
    ));
    explanation.add_limitation(culprit_model::message!(
        "view.transaction_metadata.continuation.request",
        end = culprit_model::i18n::MessageValue::keyword(match later.request_end {
            Some(BlockingRequestState::SameStatement) => "same",
            Some(BlockingRequestState::Changed) => "changed",
            Some(BlockingRequestState::Missing) => "missing",
            _ => "other",
        })
    ));
    if resolved_point(originals, later)?.is_none() {
        explanation.add_limitation(culprit_model::message!("view.transaction_metadata.continuation.unavailable"));
    }
    Ok(())
}

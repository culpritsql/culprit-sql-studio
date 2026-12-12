//! A native overflow state is a transaction candidate, never proof that its current SQL caused the wait.
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::{invalid, queries};
use crate::t;
use crate::telemetry::PostgresQuestion;
use crate::telemetry::{
    BlockingRequestState, DefinitionPayload, PayloadUnavailable, PostgresPrerequisite, PostgresSlruChange,
    SourceReadAnswer, SourceReadPrerequisite, SourceReadQuestion, SourceReadStage, SourceReadStageState,
    TransactionMetadataAnswer,
};
use crate::{DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity, IncidentHistoryEvidence};
use culprit_model::ActivityKey;
use culprit_model::locate_error;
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
        record_limitation(
            explanation,
            crate::message!(
                "view.transaction_metadata.continuation.original",
                at = culprit_model::i18n::MessageValue::Timestamp(point.observed_at.as_str().to_string())
            ),
        );
    }
    let report = culprit_core::analysis::transaction_metadata::explain(answer, point, &inputs)?;
    for change in &report.slru_changes {
        let PostgresSlruChange::Observed { before, after, .. } = change else { continue };
        for reference in [before.as_ref(), after.as_ref()] {
            if !explanation.context_evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(reference)) {
                explanation.context_evidence.push(IncidentHistoryEvidence {
                    label: t!("view.transaction_metadata.slru.evidence"),
                    capture: reference.capture_ref(),
                    reference: Some(reference.clone()),
                    availability: t!("view.transaction_metadata.slru.authenticated"),
                });
            }
        }
    }
    explanation.mechanism = Some(report.summary);
    explanation.action = Some(report.investigation);
    explanation.verify = Some(report.verify);
    for message in report.limitation_messages {
        record_limitation(explanation, message);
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
                label: t!("view.transaction_metadata.slru.evidence"),
                capture: reference.capture_ref(),
                reference: Some(reference.clone()),
                availability: t!("view.transaction_metadata.slru.authenticated"),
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
fn record_limitation(explanation: &mut Explanation, message: culprit_model::i18n::Message) {
    let text = message.render();
    if !explanation.limitations.contains(&text) {
        explanation.limitations.push(text);
        explanation.limitation_messages.push(message);
    }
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
    record_limitation(
        explanation,
        crate::message!(
            "view.transaction_metadata.continuation.recorded",
            from =
                culprit_model::i18n::MessageValue::Timestamp(later.result_context.observed_from.as_str().to_string()),
            until =
                culprit_model::i18n::MessageValue::Timestamp(later.result_context.observed_until.as_str().to_string()),
            state = match later.source_state {
                crate::SourceState::Collected => "collected",
                crate::SourceState::Partial => "partial",
                crate::SourceState::Empty => "empty",
                crate::SourceState::Unavailable => "unavailable",
                crate::SourceState::NotApplicable => "not-applicable",
            }
        ),
    );
    record_limitation(
        explanation,
        crate::message!(
            "view.transaction_metadata.continuation.request",
            end = match later.request_end {
                Some(BlockingRequestState::SameStatement) => "same",
                Some(BlockingRequestState::Changed) => "changed",
                Some(BlockingRequestState::Missing) => "missing",
                _ => "unavailable",
            }
        ),
    );
    if resolved_point(originals, later)?.is_none() {
        record_limitation(explanation, crate::message!("view.transaction_metadata.continuation.unavailable"));
    }
    Ok(())
}

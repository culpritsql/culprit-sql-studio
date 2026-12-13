//! Exact native recovery blocking identifies a session role; the observed SQL remains a separate candidate.
use super::AnswerCapture;
use super::{Explanation, Result, TelemetryRecord, invalid};
use crate::telemetry::ReadableSecondaryRecoveryAnswer;
use crate::{DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::derived_diagnosis::DerivedCausalRole;
use culprit_model::derived_diagnosis::DerivedCausalRoleKind;
use culprit_model::locate_error;
use culprit_model::{
    identity::FocusedRequestMembership,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::secondary_recovery::RecoveryReaderRole;
pub fn append(
    result: &AnswerCapture<'_>,
    answer: &ReadableSecondaryRecoveryAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let selected = answer.observation.as_ref().map(|reference| result.record(reference)).transpose()?.flatten();
    let point = selected
        .map(|record| {
            let TelemetryRecord::Operational(observation) = record else {
                return Err(locate_error!(invalid()));
            };
            let (membership, focus_original) = observation
                .body
                .engine_fact()
                .and_then(|fact| fact.recovery_reader(result.projection().source()))
                .ok_or_else(|| locate_error!(invalid()))?;
            Ok((observation, membership, focus_original))
        })
        .transpose()?;
    let report = culprit_core::analysis::readable_secondary_recovery::explain(answer, point.map(|(obs, _, _)| obs))?;
    explanation.mechanism = Some(report.summary.into_message());
    explanation.action = Some(report.investigation.into_message());
    explanation.verify = Some(report.verify.into_message());
    for limitation in report.limitations {
        explanation.add_limitation(limitation.into_message());
    }
    if let (Some((_, membership, focus_original)), Some(reference)) = (point, &answer.observation) {
        for reader in report.readers {
            let role = match reader.role {
                RecoveryReaderRole::GrantedRelationHolder => DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
                RecoveryReaderRole::NativeRedoBlocker => DerivedCausalRoleKind::NativeBlockingOwner,
            };
            explanation.culprits.push(DerivedIncidentQuery {
                causal_role: Some(DerivedCausalRole::new(role)),
                identity: Some(DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session {
                    id: reader.session.id,
                    generation: Some(reader.session.generation),
                })),
                sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                caller: None,
                evidence: vec![reference.clone(), answer.basis.clone()],
            });
        }
        // It is the current request context, never the SQL that acquired a blocking lock or caused cancellation.
        if membership == FocusedRequestMembership::Observed {
            explanation
                .candidates
                .push(DerivedIncidentQuery::from_qualified_request(focus_original, answer.basis.clone()));
        }
    }
    Ok(())
}

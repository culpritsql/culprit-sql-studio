//! Exact native recovery blocking identifies a session role; the observed SQL remains a separate candidate.
use super::{Explanation, OriginalProjection, Result, TelemetryRecord, invalid, resolve};
use crate::DerivedCausalRoleKind;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::queries;
use crate::telemetry::{
    ActivityWaitOwner, DefinitionPayload, FocusedRequestMembership, PayloadUnavailable,
    ReadableSecondaryRecoveryAnswer, RecoveryReaderRole,
};
use crate::{DerivedCausalRole, DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::locate_error;
pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &ReadableSecondaryRecoveryAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let selected = answer.observation.as_ref().map(|reference| resolve(originals, reference)).transpose()?.flatten();
    let point = selected
        .map(|(original, position)| {
            if original.original() != &answer.result
                || original.source().observation.execution_context() != Some(&answer.result_context)
            {
                return Err(locate_error!(invalid()));
            }
            let TelemetryRecord::Operational(observation) = &original.records()[position].row().record else {
                return Err(locate_error!(invalid()));
            };
            let (membership, focus_original) = observation
                .body
                .engine_fact()
                .and_then(|fact| fact.recovery_reader(original.source()))
                .ok_or_else(|| locate_error!(invalid()))?;
            Ok((observation, membership, focus_original))
        })
        .transpose()?;
    let report = culprit_core::analysis::readable_secondary_recovery::explain(answer, point.map(|(obs, _, _)| obs))?;
    explanation.mechanism = Some(report.summary);
    explanation.action = Some(report.investigation);
    explanation.verify = Some(report.verify);
    for limitation in report.limitations {
        if !explanation.limitations.contains(&limitation) {
            explanation.limitations.push(limitation);
        }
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
            explanation.candidates.push(queries::from_qualified_request(focus_original, answer.basis.clone()));
        }
    }
    Ok(())
}

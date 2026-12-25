//! Optional native questions wait for sealed evidence that is absent or that the archive lost. They never repair it or
//! acknowledge it, and a damaged local file still stops the run.

use crate::collector::delivery::recovery::{RecoveryStore, is_unusable, unreachable};
use crate::collector::diagnostics::{ArchiveWait, resolve_evidence};
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::error_detail::OutboxProblem;
use culprit_model::{Error, ErrorDetail, Result};
use culprit_protocol::{DiagnosticEvidenceRef, collector_fleet::DiagnosticAnalysisIssue};

pub(super) async fn resolve_optional_evidence(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticEvidenceRef,
    recovery: Option<&dyn RecoveryStore<NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    match resolve_evidence(outbox, connection, reference, recovery, wait).await {
        Err(error) if evidence_unavailable(&error) => Ok(None),
        evidence => evidence,
    }
}

/// Everything that this question refers to, so that its outcome can be recorded: its record reads all of it again.
/// Returns the row it asks about.
pub(super) async fn resolve_question(
    outbox: &mut Outbox,
    connection: &str,
    question: &DiagnosticFocus,
    recovery: Option<&dyn RecoveryStore<NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    let mut asked_about = None;
    for reference in question.references() {
        let evidence = resolve_optional_evidence(outbox, connection, reference, recovery, wait).await?;
        if evidence.is_none() {
            return Ok(None);
        }
        if reference == question.parent() {
            asked_about = evidence;
        }
    }
    Ok(asked_about)
}

pub(super) fn evidence_unavailable(error: &Error) -> bool {
    error.detail == Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)) || unreachable(error) || is_unusable(error)
}

/// What a question may run on: the provider's own rule, or a cost that a read has shown.
#[derive(Debug, PartialEq)]
#[expect(clippy::large_enum_variant, reason = "it is only kept in a box")]
pub(super) enum Authority<'a> {
    Builtin(&'a BuiltinRecipeSafety),
    Measured { receipt: &'a RecipeCostReceipt, source: CollectionDescription, row: ExportedRecord },
}
impl Authority<'_> {
    /// Asks the provider whether it still holds. The evidence isn't read again.
    pub(super) fn refusal(
        &self,
        backend: &dyn crate::collector::fleet::FleetBackend<BuiltinCaptureFiles>,
        connection: &str,
    ) -> Result<Option<DiagnosticAnalysisIssue>> {
        let (holds, refusal) = match self {
            Self::Builtin(policy) => {
                (backend.verify_builtin_safety(connection, policy)?, DiagnosticAnalysisIssue::PolicyChanged)
            }
            Self::Measured { receipt, source, row } => {
                (backend.verify_cost(connection, receipt, source, row)?, DiagnosticAnalysisIssue::CostUnqualified)
            }
        };
        Ok((!holds).then_some(refusal))
    }
}

/// One outcome owner keeps unconfirmed/missing evidence distinct from an actual verifier refusal.
#[derive(Debug, PartialEq)]
pub(super) enum ExecutionAdmissionStatus<'a> {
    Verified(Box<Authority<'a>>),
    EvidenceUnavailable,
    Refused(DiagnosticAnalysisIssue),
}

/// Resolve native-cost evidence only for measured authority. Built-in safety is revalidated by the selected
/// trusted source registration, with the same authenticated parent/focus and native capture guards.
pub(super) async fn verify_execution_admission<'a>(
    backend: &dyn crate::collector::fleet::FleetBackend<BuiltinCaptureFiles>,
    outbox: &mut Outbox,
    connection: &str,
    admission: &'a RecipeExecutionAdmission,
    recovery: Option<&dyn RecoveryStore<NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Result<ExecutionAdmissionStatus<'a>> {
    if wait.cancellation().is_cancelled() || !admission.is_valid() {
        return Ok(ExecutionAdmissionStatus::EvidenceUnavailable);
    }
    let authority = match admission {
        RecipeExecutionAdmission::BuiltinSafety { policy, .. } => Authority::Builtin(policy),
        RecipeExecutionAdmission::Measured { receipt } => {
            let evidence = resolve_optional_evidence(outbox, connection, &receipt.evidence, recovery, wait);
            match evidence.await? {
                Some((source, row)) if !wait.cancellation().is_cancelled() => {
                    Authority::Measured { receipt, source, row }
                }
                _ => return Ok(ExecutionAdmissionStatus::EvidenceUnavailable),
            }
        }
    };
    Ok(match authority.refusal(backend, connection)? {
        Some(issue) => ExecutionAdmissionStatus::Refused(issue),
        None => ExecutionAdmissionStatus::Verified(Box::new(authority)),
    })
}

#[cfg(test)]
mod tests {
    use culprit_model::plan::digest;
    use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

    use super::*;
    use crate::collector::fleet::investigations::tests::support::Harness;
    use std::sync::atomic::Ordering;
    use tokio_util::sync::CancellationToken;
    #[tokio::test]
    async fn a_false_builtin_verifier_is_a_policy_refusal_while_measured_cost_refusal_keeps_its_real_meaning() {
        for builtin in [false, true] {
            let mut harness = Harness::new(1).await;
            if builtin {
                let recipe = &harness.backend.recipe;
                harness.backend.recipe.admission = RecipeAdmission::BuiltinSafety(Box::new(BuiltinRecipeSafety {
                    id: "fixture.source-safety".into(),
                    version: 1,
                    recipe_id: recipe.id.clone(),
                    recipe_version: recipe.version,
                    purpose: recipe.purpose,
                    selector: recipe.selector.clone(),
                    component: harness.backend.component.clone(),
                    templates_sha256: digest(b"actual-controlled-reader"),
                    budget: recipe.budget.clone(),
                }));
            }
            let candidate = harness.prepare(&CancellationToken::new()).await.unwrap().pop().unwrap();
            harness.backend.accept = false;
            let result = verify_execution_admission(
                &harness.backend,
                &mut harness.outbox,
                "saved-source",
                &candidate.intent.qualification,
                None,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_eq!(
                result,
                ExecutionAdmissionStatus::Refused(if builtin {
                    DiagnosticAnalysisIssue::PolicyChanged
                } else {
                    DiagnosticAnalysisIssue::CostUnqualified
                })
            );
            assert_eq!(candidate.intent.qualification.cost_evidence().is_none(), builtin);
            let before = (
                harness.backend.verified.load(Ordering::SeqCst),
                harness.backend.builtin_verified.load(Ordering::SeqCst),
            );
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            assert_eq!(
                verify_execution_admission(
                    &harness.backend,
                    &mut harness.outbox,
                    "saved-source",
                    &candidate.intent.qualification,
                    None,
                    &cancellation
                )
                .await
                .unwrap(),
                ExecutionAdmissionStatus::EvidenceUnavailable
            );
            assert_eq!(
                before,
                (
                    harness.backend.verified.load(Ordering::SeqCst),
                    harness.backend.builtin_verified.load(Ordering::SeqCst)
                )
            );
            assert_eq!(harness.backend.calls.captured.load(Ordering::SeqCst), 0);
            assert_eq!(harness.backend.calls.opened.load(Ordering::SeqCst), 0);
        }
    }
}

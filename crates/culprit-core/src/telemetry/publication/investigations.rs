//! Public control provenance retains recovery pointers without duplicating private questions or source authority.

use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{CollectionBudget, DiagnosticCaptureRef, DiagnosticEvidenceRef};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
struct PublicLineage<'a> {
    intent_key: &'a str,
    episode_id: &'a str,
    episode_revision: culprit_protocol::EpisodeRevision,
    recipe_id: &'a str,
    recipe_version: u32,
    budget: &'a CollectionBudget,
    component: &'a culprit_model::ComponentVersion,
    admission: PublicAdmission<'a>,
    execution: PublicExecution<'a>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum PublicAdmission<'a> {
    Measured { qualification_key: String, cost_evidence: &'a DiagnosticEvidenceRef },
    BuiltinSafety { policy: &'a BuiltinRecipeSafety, original_scope_key: String },
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum PublicExecution<'a> {
    Database,
    Shared { owner: &'a DiagnosticEvidenceRef },
    NativeRead { execution_key: String },
}

pub fn lineage(value: &DiagnosticInvestigationLineage) -> Result<Value> {
    let intent = value.checked_intent().map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.lineage_identity")
    })?;
    public_lineage(intent, value.intent_key.as_str())
}

fn public_lineage(intent: &DiagnosticInvestigationIntent, intent_key: &str) -> Result<Value> {
    serde_json::to_value(PublicLineage {
        intent_key,
        episode_id: &intent.episode_id,
        episode_revision: intent.episode_revision,
        recipe_id: intent.qualification.recipe_id(),
        recipe_version: intent.qualification.recipe_version(),
        budget: intent.qualification.budget(),
        component: intent.qualification.component(),
        admission: match &intent.qualification {
            RecipeExecutionAdmission::Measured { receipt } => {
                PublicAdmission::Measured { qualification_key: receipt.key()?, cost_evidence: &receipt.evidence }
            }
            RecipeExecutionAdmission::BuiltinSafety { policy, scope, .. } => {
                PublicAdmission::BuiltinSafety { policy, original_scope_key: scope.key()? }
            }
        },
        execution: if let Some(owner) = intent.shared_owner.as_deref() {
            PublicExecution::Shared { owner }
        } else if let Some(execution) = intent.native_execution() {
            PublicExecution::NativeRead { execution_key: execution.key()? }
        } else {
            PublicExecution::Database
        },
    })
    .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.lineage_serialize"))
}

pub fn event(value: &DiagnosticInvestigationEvent) -> Result<Value> {
    Ok(json!({
        "key": value.key()?,
        "lineage": public_lineage(&value.intent, &value.intent.key()?)?,
        "attempt": value.attempt,
        "source_work": value.source_work,
        "outcome": value.outcome,
    }))
}

#[derive(Serialize)]
struct PublicSourceReadStage<'a> {
    question: SourceReadQuestion,
    focus_key: String,
    state: &'static str,
    result: Option<&'a DiagnosticCaptureRef>,
    /// The question of another incident that this answer belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    shared_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_reuse: Option<SourceReadContextReuse<'a>>,
    /// Consistency only. Public keys cannot recreate original scope, cost authority or an answer.
    content_sha256: String,
}

pub fn source_stage(episode: &DiagnosticEpisode, stage: &SourceReadStage) -> Result<Value> {
    if !episode.is_valid() || episode.source_reads.get_focus(&stage.focus) != Some(stage) {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.source_stage"));
    }
    let body = serde_json::to_vec(stage).map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.source_stage_digest")
    })?;
    serde_json::to_value(PublicSourceReadStage {
        question: stage.focus.question,
        focus_key: stage.focus.key()?,
        state: match &stage.state {
            SourceReadStageState::Pending => "pending",
            SourceReadStageState::Deferred { .. } => "deferred",
            SourceReadStageState::Collecting => "collecting",
            SourceReadStageState::Answered { .. } => "answered",
            SourceReadStageState::Recovered => "recovered",
            SourceReadStageState::Stopped { .. } | SourceReadStageState::Refused { .. } => "stopped",
        },
        result: stage.result(),
        shared_from: stage.asked_as.as_ref().map(|asked| asked.key()).transpose()?,
        context_reuse: episode.source_read_context_reuse(&stage.focus),
        content_sha256: digest(&body),
    })
    .map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.diagnostic_projection.source_stage_serialize")
    })
}

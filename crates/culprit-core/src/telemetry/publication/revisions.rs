//! What the archive shows everybody of an incident's revision. Whoever writes the archive and whoever reads it goes through
//! here, whatever the store. The private original stays in the recovery store.
use super::named_rows;
use crate::telemetry::*;
use culprit_evidence::analytical::{
    evidence::ArchivedCopy,
    payloads::{PayloadInventory, PayloadRetention},
    schema::cell,
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, plan::digest};
use culprit_protocol::{
    DecodedProjection as Decoded, DiagnosticEvidenceRef, TelemetryStream,
    diagnostic_revision::{
        self as shared, DiagnosticReferences, InputPositions, PublishedQuestionState, ReusedContext, WithheldPart,
    },
    diagnostic_scope::SeenAtOpening,
    source_observation::DIAGNOSTICS_SOURCE,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub type PublishedRevision = shared::PublishedRevision<
    DiagnosticSourceKind,
    DiagnosticSignal,
    DiagnosticReport,
    SourceReadQuestion,
    RecipeSelector,
>;
pub type PublishedQuestion = shared::PublishedQuestion<SourceReadQuestion>;
pub type PublishedInvestigation = shared::PublishedInvestigation<RecipeSelector>;
pub type PublishedLineage = shared::PublishedLineage<RecipeSelector>;

const KIND: &str = "diagnostic-revision";
const SCOPE: &str = "/episode/scope";

/// Everything below names each part of the original. A new part doesn't compile until somebody decides who may read it.
pub fn published(revision: &DiagnosticRevision) -> Result<PublishedRevision> {
    let DiagnosticRevision { id, controller_version, episode, previous_revision, inputs, analyzed_at, investigation } =
        revision;
    let questions = episode.source_reads.iter().map(|stage| question(episode, stage, inputs));
    let questions = questions.collect::<Result<_>>()?;
    Ok(PublishedRevision {
        id: id.clone(),
        controller_version: *controller_version,
        episode: episode.with_questions(questions),
        previous_revision: *previous_revision,
        inputs: inputs.clone(),
        analyzed_at: analyzed_at.clone(),
        investigation: match investigation.as_deref() {
            Some(event) => Some(Box::new(published_investigation(event, inputs)?)),
            None => None,
        },
    })
}

pub fn question(
    episode: &DiagnosticEpisode,
    stage: &SourceReadStage,
    inputs: &[DiagnosticEvidenceRef],
) -> Result<PublishedQuestion> {
    if !episode.is_valid() || episode.source_reads.get_focus(&stage.focus) != Some(stage) {
        return Err(locate_error!(invalid(), "evidence.diagnostic_projection.source_stage"));
    }
    let SourceReadStage { focus, asked_as, state, last_try } = stage;
    let SourceReadFocus { basis: _, target: _, question, prerequisite: _ } = focus;
    let mut withheld = vec![WithheldPart::Target, WithheldPart::Proof];
    withheld.extend(asked_as.is_some().then_some(WithheldPart::SharedQuestion));
    withheld.extend(last_try.is_some().then_some(WithheldPart::Reason));
    let mut answered_from = InputPositions::default();
    let state = match state {
        SourceReadStageState::Pending => PublishedQuestionState::Pending,
        SourceReadStageState::Collecting => PublishedQuestionState::Collecting,
        SourceReadStageState::Recovered => PublishedQuestionState::Recovered,
        SourceReadStageState::Deferred { issue: _ } => {
            withheld.push(WithheldPart::Reason);
            PublishedQuestionState::Deferred
        }
        SourceReadStageState::Stopped { issue: _ } | SourceReadStageState::Refused { issue: _ } => {
            withheld.push(WithheldPart::Reason);
            PublishedQuestionState::Stopped
        }
        SourceReadStageState::Answered { answer } => {
            withheld.push(WithheldPart::Answer);
            answered_from = InputPositions::among(inputs, answer.references())?;
            PublishedQuestionState::Answered
        }
    };
    let original = serde_json::to_vec(stage)
        .map_err(|_| locate_error!(invalid(), "evidence.diagnostic_projection.source_stage_digest"))?;
    let reuse = episode.source_read_context_reuse(focus);
    Ok(PublishedQuestion {
        question: *question,
        focus_key: focus.key()?,
        state,
        result: stage.result().cloned(),
        shared_from: asked_as.as_ref().map(|asked| asked.key()).transpose()?,
        context_reuse: reuse
            .map(|reuse| ReusedContext { question: reuse.question, reference: reuse.reference.clone() }),
        asked_from: InputPositions::among(inputs, focus.references())?,
        answered_from,
        content_sha256: digest(&original).into(),
        withheld,
    })
}

fn published_investigation(
    event: &DiagnosticInvestigationEvent,
    inputs: &[DiagnosticEvidenceRef],
) -> Result<PublishedInvestigation> {
    let DiagnosticInvestigationEvent { intent, attempt, source_work, outcome } = event;
    let mut withheld = vec![WithheldPart::Focus, WithheldPart::Scope];
    withheld.extend(match &intent.qualification {
        RecipeExecutionAdmission::Measured { .. } => Some(WithheldPart::Trial),
        RecipeExecutionAdmission::BuiltinSafety { .. } => None,
    });
    Ok(PublishedInvestigation {
        key: event.key()?,
        lineage: published_lineage(intent, intent.key()?)?,
        attempt: attempt.clone(),
        source_work: *source_work,
        outcome: outcome.clone(),
        asked_from: InputPositions::among(inputs, intent.references())?,
        withheld,
    })
}

pub fn lineage(value: &DiagnosticInvestigationLineage) -> Result<PublishedLineage> {
    let intent = value
        .checked_intent()
        .map_err(|_| locate_error!(invalid(), "evidence.diagnostic_projection.lineage_identity"))?;
    published_lineage(intent, value.intent_key.as_str().into())
}

fn published_lineage(intent: &DiagnosticInvestigationIntent, intent_key: String) -> Result<PublishedLineage> {
    let DiagnosticInvestigationIntent { episode_id, episode_revision, focus: _, shared_owner, qualification } = intent;
    let admission = match qualification {
        RecipeExecutionAdmission::Measured { receipt } => {
            let RecipeCostReceipt {
                recipe_id: _,
                recipe_version: _,
                purpose: _,
                selector: _,
                scope: _,
                component: _,
                tested_budget: _,
                evidence,
                read_metrics: _,
            } = receipt.as_ref();
            shared::PublishedAdmission::Measured {
                qualification_key: receipt.key()?,
                cost_evidence: Box::new(evidence.clone()),
            }
        }
        RecipeExecutionAdmission::BuiltinSafety { policy, scope, budget: _ } => {
            shared::PublishedAdmission::BuiltinSafety { policy: policy.clone(), original_scope_key: scope.key()? }
        }
    };
    let execution = if let Some(owner) = shared_owner {
        shared::PublishedExecution::Shared { owner: owner.clone() }
    } else if let Some(execution) = intent.native_execution() {
        shared::PublishedExecution::NativeRead { execution_key: execution.key()? }
    } else {
        shared::PublishedExecution::Database
    };
    Ok(PublishedLineage {
        intent_key,
        episode_id: episode_id.clone(),
        episode_revision: *episode_revision,
        recipe_id: qualification.recipe_id().into(),
        recipe_version: qualification.recipe_version(),
        budget: qualification.budget().clone(),
        component: qualification.component().clone(),
        admission,
        execution,
    })
}

/// What a row of the archive has in place of the scope of its incident.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedScope {
    /// The capture has the scope.
    key: String,
    /// The capture can have several incidents with this scope, and each has its own.
    #[serde(default, skip_serializing_if = "SeenAtOpening::is_nothing")]
    seen: SeenAtOpening,
}

/// The row that the archive gets. The capture has the scope of the incident, so the row only names it. It also names each
/// row that the incident rests on once.
pub(super) fn archive(revision: &DiagnosticRevision) -> Result<Value> {
    let copy = published(revision)?;
    let mut row = cell(&copy)?;
    *row.pointer_mut(SCOPE)
        .ok_or_else(|| locate_error!(invalid(), "evidence.operational_projection.diagnostic_scope"))? =
        cell(&NamedScope { key: copy.episode.scope.key()?, seen: copy.episode.scope.apart().1 })?;
    named_rows::name_once(&mut row)?;
    Ok(row)
}

/// Puts everything back that [`archive`] only names.
pub(super) fn restore(source: &CollectionDescription, kind: &str, details: &mut Value) -> Result<()> {
    if kind != KIND {
        return Ok(());
    }
    let scope = details.pointer_mut(SCOPE).ok_or_else(|| locate_error!(invalid()))?;
    let NamedScope { key, seen } = serde_json::from_value(scope.take()).map_err(|_| locate_error!(invalid()))?;
    let SourceObservation::Diagnostics(description) = &source.observation else {
        return Err(locate_error!(invalid()));
    };
    let original = description.scope_bindings.get(&key).ok_or_else(|| locate_error!(invalid()))?;
    if original.key().map_err(|_| locate_error!(invalid()))? != key {
        return Err(locate_error!(invalid()));
    }
    *scope = cell(&original.with_seen(seen))?;
    named_rows::restore(details)
}

/// The copy that a row of the archive has.
pub fn archived_revision(
    source: &CollectionDescription,
    stream: TelemetryStream,
    values: &Map<String, Value>,
) -> Result<ArchivedCopy<PublishedRevision>> {
    let SourceObservation::Diagnostics(description) = &source.observation else { return Ok(ArchivedCopy::None) };
    if stream != TelemetryStream::OperationalSamples {
        return Ok(ArchivedCopy::None);
    }
    let payloads = PayloadInventory::from_row(values, PayloadRetention::for_stream(stream, source.query_history()))?;
    let restored = payloads.fact_data(stream, |kind, details| restore(source, kind, details))?;
    let Decoded::Record(mut row) = restored else { return Ok(ArchivedCopy::TooLarge) };
    if row["body"]["kind"] != KIND || row["source"] != DIAGNOSTICS_SOURCE {
        return Err(locate_error!(invalid(), "evidence.published_revision.kind"));
    }
    let copy: PublishedRevision = serde_json::from_value(row["body"]["data"].take())
        .map_err(|_| locate_error!(invalid(), "evidence.published_revision.form"))?;
    if !description.is_valid() || row["key"] != copy.id {
        return Err(locate_error!(invalid(), "evidence.published_revision.identity"));
    }
    copy.referenced_evidence()?;
    description.validate_published(&source.target, &copy).map_err(|_| locate_error!(invalid()))?;
    Ok(ArchivedCopy::Whole(copy))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

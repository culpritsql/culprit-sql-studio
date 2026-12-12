//! A later retained plan supplies context and candidates, never the affected request's executing plan.
use super::super::{Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid, resolve};
use crate::evidence::NativeProjection;
use crate::telemetry::{ObjectDefinitionFact, RelationalInputAnswer, RelationalInputSelection, SnapshotDataset};
use crate::{DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::locate_error;
use culprit_mssql::synthesis::relational_inputs::{MssqlParameterMechanism, explain_relational_and_parameter_insights};
use culprit_plans::insights::{RetainedParameterMechanism, retained_parameter_mechanism_in};

pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &RelationalInputAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let RelationalInputSelection::Observed { observation, input_proof, .. } = &answer.selection else { return Ok(()) };
    let Some((original, position)) = resolve(originals, observation)? else { return Ok(()) };
    if original.original() != &answer.result
        || original.source().observation.execution_context() != Some(&answer.result_context)
    {
        return Err(locate_error!(invalid()));
    }
    let TelemetryRecord::ObjectDefinition(definition) = &original.records()[position].row().record else {
        return Err(locate_error!(invalid()));
    };
    let ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(
        native,
    ))) = &definition.fact
    else {
        return Err(locate_error!(invalid()));
    };
    if native.relational_input_proof.as_ref() != input_proof.as_deref() {
        return Err(locate_error!(invalid()));
    }
    let entry = crate::retained_synthesis::collected_resources::explain_cached_plan_original_in(
        original.source(),
        SnapshotDataset::RetainedPlans,
        definition,
        roster,
    )?;
    for limitation in entry.limitations {
        push_once(&mut explanation.limitations, limitation.explanation);
    }
    if let Some(proof) = input_proof
        && !crate::telemetry::retained_relational_inputs_match(proof, original.source(), native)
    {
        return Err(locate_error!(invalid()));
    }
    if let Some(proof) = &native.parameter_context_proof
        && !crate::telemetry::parameter_context_matches_source(proof, original.source(), native)
    {
        return Err(locate_error!(invalid()));
    }
    let Some(plan) = entry.plan else { return Ok(()) };

    let qualified_relational = input_proof
        .as_ref()
        .map(|proof| {
            plan.nodes()
                .into_iter()
                .filter(|node| {
                    proof.bindings.iter().any(|binding| {
                        binding.node_id == node.id
                            && node.facts().relational_input == Some(binding.input)
                            && binding.input.qualified_kind() != crate::plan_facts::RelationalInputKind::Unknown
                    })
                })
                .map(|node| node.id)
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();

    let parameter_mechanism = if native.parameter_context_proof.is_some() {
        retained_parameter_mechanism_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(crate::engines::PlanView::resolve(
                &plan, roster,
            )?)
            .portable(),
        )
        .map(|mechanism| match mechanism {
            RetainedParameterMechanism::CachedLookup { lookup_nodes } => {
                MssqlParameterMechanism::CachedLookup { lookup_nodes }
            }
            RetainedParameterMechanism::UnderestimatedSeek { .. } => MssqlParameterMechanism::UnderestimatedSeek,
            RetainedParameterMechanism::CachedSelectiveScan { scan_nodes } => {
                MssqlParameterMechanism::CachedSelectiveScan { scan_nodes }
            }
        })
    } else {
        None
    };
    if qualified_relational.is_empty() && parameter_mechanism.is_none() {
        return Ok(());
    }

    explanation.candidates.push(DerivedIncidentQuery {
        causal_role: None,
        identity: Some(DerivedQueryIdentity::CachedStatement(native.context.clone())),
        sql: native.statement.payload.clone(),
        caller: None,
        evidence: vec![observation.as_ref().clone(), answer.work.clone()],
    });

    let all_items = plan.insights.as_ref().map(|insights| insights.items.as_slice()).unwrap_or(&[]);
    let rendered =
        explain_relational_and_parameter_insights(all_items, &qualified_relational, parameter_mechanism.as_ref());
    if let Some(mechanism) = rendered.mechanism {
        explanation.mechanism = Some(mechanism);
    }
    if let Some(action) = rendered.action {
        explanation.action = Some(action);
    }
    explanation.action_message = rendered.action_message;
    if let Some(verify) = rendered.verify {
        explanation.verify = Some(verify);
    }
    push_once(&mut explanation.limitations, rendered.execution_limit);
    Ok(())
}

fn push_once(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

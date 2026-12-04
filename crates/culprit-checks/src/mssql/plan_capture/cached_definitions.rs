//! Pure native-definition adapters share statement selection and kind qualification with interactive reads.
use culprit_core::engines::ids;

use culprit_core::telemetry::MssqlDataset;
use culprit_core::telemetry::MssqlQuestion;
use culprit_core::{BuiltinPlanExt, Plan, telemetry::*};
use culprit_model::Result;

pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
    if !definition.native_plan_proofs_match(source) {
        return Err(DeliveryProblem::Integrity.error());
    }
    require_source(source, SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions))?;
    if !definition.is_valid() {
        return Err(super::invalid_data());
    }
    let mut plan = parse_bound_plan(
        &definition.context,
        definition.module_parameters.as_ref(),
        &definition.statement,
        &definition.estimated_plan,
        definition.relational_input_proof.as_ref(),
    )?;
    plan.set_current_type_schema(definition.current_type_schema.clone().map(Box::new))?;
    Ok(plan)
}

pub fn parse_retained_definition(
    definition: &MssqlRetainedPlanDefinition,
    source: &CollectionDescription,
) -> Result<Plan> {
    if !definition.native_plan_proofs_match(source) {
        return Err(DeliveryProblem::Integrity.error());
    }
    require_source(source, SnapshotDataset::RetainedPlans)?;
    if !definition.is_valid() {
        return Err(super::invalid_data());
    }
    let mut plan = parse_bound_plan(
        &definition.context,
        definition.module_parameters.as_ref(),
        &definition.statement,
        &definition.batch_plan,
        definition.relational_input_proof.as_ref(),
    )?;
    if let Some(proof) = &definition.parameter_context_proof {
        plan.edit_portable(|plan| culprit_mssql_portable::plan::restore_parameter_context(plan, &proof.context))?;
    }
    plan.set_current_type_schema(definition.current_type_schema.clone().map(Box::new))?;
    super::clear_unrecorded_times(&mut plan)?;
    Ok(plan)
}

fn parse_bound_plan(
    statement: &CachedStatementContext,
    module_parameters: Option<&MssqlModuleParameters>,
    statement_payload: &MssqlCachedPayload,
    plan_payload: &MssqlCachedPayload,
    proof: Option<&MssqlRelationalInputProof>,
) -> Result<Plan> {
    let DefinitionPayload::Available { text: xml, .. } = &plan_payload.payload else {
        return Err(super::invalid_data());
    };
    let text = match &statement_payload.payload {
        DefinitionPayload::Available { text, .. } => Some(text.as_str()),
        DefinitionPayload::Unavailable { .. } => None,
    };
    super::parse_cached_statement(
        xml,
        super::CachedInputContext {
            statement,
            module_parameters,
            text,
            origin: super::PlanInputOrigin::StoredRedacted { proof },
        },
    )
}

fn require_source(source: &CollectionDescription, dataset: SnapshotDataset) -> Result<()> {
    let matching = match &source.observation {
        SourceObservation::Snapshot { snapshot, header: None, scope: None } => snapshot.dataset == dataset,
        SourceObservation::PagedSnapshot { snapshot, header: None, scope: None } => snapshot.dataset == dataset,
        SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } if dataset == SnapshotDataset::RetainedPlans => {
            snapshot.dataset == dataset
                && source.observation.source_read_question()
                    == Some(SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext))
                && source.partition_is_consistent()
                && SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
                    &header.execution,
                )
                .is_ok()
        }
        SourceObservation::PagedSnapshot {
            snapshot,
            header: Some(PagedCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } if dataset == SnapshotDataset::RetainedPlans => {
            snapshot.dataset == dataset
                && source.observation.source_read_question()
                    == Some(SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext))
                && source.partition_is_consistent()
                && SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
                    &header.execution,
                )
                .is_ok()
        }
        _ => false,
    };
    if !matching
        || source.target.engine() != ids::MSSQL
        || source.target.database().is_none()
        || !source.partition.is_valid_for(&source.target)
    {
        return Err(super::invalid_data());
    }
    Ok(())
}

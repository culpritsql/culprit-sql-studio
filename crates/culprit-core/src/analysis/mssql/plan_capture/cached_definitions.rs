//! Authenticate cached/retained capture sources before invoking SQL Server's pure Showplan decoder.

use crate::telemetry::NativeDataset;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};

use culprit_model::error_detail::DeliveryProblem;
use culprit_portable_roster::engine_ids as ids;

use crate::telemetry::*;
use culprit_model::Result;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_portable_roster::BuiltinPlan as Plan;

pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
    if !cached_plan_proofs_match(definition, source) {
        return Err(DeliveryProblem::Integrity.error());
    }
    require_source(source, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))?;
    crate::facts::mssql::bind_plan(culprit_mssql::plan_capture::parse_cached_definition_plan(definition)?)
}

pub fn parse_retained_definition(
    definition: &MssqlRetainedPlanDefinition,
    source: &CollectionDescription,
) -> Result<Plan> {
    if !retained_plan_proofs_match(definition, source) {
        return Err(DeliveryProblem::Integrity.error());
    }
    require_source(source, SnapshotDataset::RetainedPlans)?;
    crate::facts::mssql::bind_plan(culprit_mssql::plan_capture::parse_retained_definition_plan(definition)?)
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

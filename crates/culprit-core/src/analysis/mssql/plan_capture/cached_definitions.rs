//! Bind the admitted SQL Server parse to the installed native plan roster.
use crate::telemetry::CollectionDescription;
use culprit_model::Result;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
use culprit_portable_roster::BuiltinPlan as Plan;

pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
    crate::facts::mssql::bind_plan(culprit_mssql::plan_capture::parse_cached_definition_plan(definition, source)?)
}

pub fn parse_retained_definition(
    definition: &MssqlRetainedPlanDefinition,
    source: &CollectionDescription,
) -> Result<Plan> {
    crate::facts::mssql::bind_plan(culprit_mssql::plan_capture::parse_retained_definition_plan(definition, source)?)
}

//! Use the installed plan scope when inspecting stored driver results in tests.
use crate::mssql::{bind_plan, telemetry::CollectionDescription};
use culprit_model::error::Result;
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
use culprit_portable_roster::BuiltinPlan as Plan;

pub fn parse_cached_definition(definition: &MssqlCachedDefinition, source: &CollectionDescription) -> Result<Plan> {
    bind_plan(culprit_mssql::plan_capture::parse_cached_definition(definition, source)?)
}

pub fn parse_retained_definition(
    definition: &MssqlRetainedPlanDefinition,
    source: &CollectionDescription,
) -> Result<Plan> {
    bind_plan(culprit_mssql::plan_capture::parse_retained_definition(definition, source)?)
}

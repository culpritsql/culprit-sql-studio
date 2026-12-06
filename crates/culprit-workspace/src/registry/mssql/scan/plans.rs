//! Host-bound cached/retained plan proof, export and replay tests for SQL Server.
use culprit_core::{
    Plan, Result,
    analysis::plan_presentation::{PlanInput, insights_in},
    engine_ids,
    engines::PlanView,
    facts::mssql::{bind_cached_definition, bind_retained_definition, cache_input_origin},
    telemetry::*,
};
use culprit_mssql_provider::native_test_support::plan_inspection;
use culprit_plans::insights::PlanInsight;

mod cached_definitions;
mod hints;
mod relational_inputs;
mod retained_definitions;
mod retained_parameters;

pub(super) fn roster() -> culprit_core::engines::Roster {
    culprit_portable_roster::builtin_roster()
}

pub(super) fn test_source(dataset: SnapshotDataset) -> CollectionDescription {
    let read = plan_inspection::test_read_context("app");
    CollectionDescription {
        target: read.target,
        partition: read.partition,
        source: "controlled-cache-source".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed("controlled-native".into(), 1, true)],
        }),
    }
}

pub(super) fn insights_for(plan: &Plan) -> Vec<PlanInsight> {
    let roster = roster();
    insights_in(PlanInput::from_view(PlanView::resolve(plan, &roster).unwrap())).unwrap().items
}

pub(super) fn decode_cached_module(
    sql: &str,
    xml: &str,
    missing_module: bool,
    source: Option<&CollectionDescription>,
) -> Result<MssqlCachedDefinition> {
    let read = plan_inspection::cached_original_from_module_row(
        sql,
        xml,
        missing_module,
        source.and_then(cache_input_origin),
    )?;
    bind_cached_definition(read, source)
}

pub(super) fn decode_retained_module(
    sql: &str,
    xml: &str,
    source: Option<&CollectionDescription>,
) -> Result<MssqlRetainedPlanDefinition> {
    let read = plan_inspection::retained_original_from_module_row(sql, xml, source.and_then(cache_input_origin))?;
    bind_retained_definition(read, source)
}

pub(super) fn mssql_owner() -> culprit_core::engines::ResolvedEngine {
    roster().require(&engine_ids::MSSQL).unwrap()
}

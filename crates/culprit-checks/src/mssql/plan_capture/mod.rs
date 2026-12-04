//! Bind capture receipts before using SQL Server's pure Showplan decoder.

mod cached_definitions;
mod capture_input;
mod statement;

use culprit_core::Plan;
use culprit_model::plan::ParsedPlan;
use culprit_model::{Result, t};
use culprit_mssql_portable::plan::{self, MssqlPlanFacts, XmlFailure};
use culprit_portable_roster::{AnyNativePlan, PLAN_REGISTRATIONS};

pub use cached_definitions::{parse_cached_definition, parse_retained_definition};
pub use capture_input::{
    CachedInputContext, OriginalStatementEvidence, PlanInputOrigin, original_statement_evidence, parse_cached_statement,
};
pub use statement::{native_statement_from_prefix, statement_from_prefix};

pub use plan::{deadlocks, events};
pub use plan::{is_empty, operator_element, query_plan_of, select_native_statement, statement_types};

pub fn parse(xml: &str) -> Result<Plan> {
    lift(plan::parse(xml)?)
}

pub fn parse_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
    lift(plan::parse_statement(xml, query_hash)?)
}

pub fn parse_native_statement(xml: &str, query_hash: Option<&str>) -> Result<Plan> {
    lift(plan::parse_native_statement(xml, query_hash)?)
}

pub fn parse_statement_observed(
    xml: &str,
    query_hash: Option<&str>,
    positioned: bool,
    observe: impl FnOnce(XmlFailure) + Send,
) -> Result<Plan> {
    lift(plan::parse_statement_observed(xml, query_hash, positioned, observe)?)
}

pub fn clear_unrecorded_times(plan: &mut Plan) -> Result<()> {
    plan.edit_portable(|portable| {
        plan::clear_unrecorded_times(portable);
        Ok(())
    })
}

fn lift(parsed: ParsedPlan<MssqlPlanFacts>) -> Result<Plan> {
    let wire = Plan::from_parts(parsed.plan, parsed.native.map(|facts| AnyNativePlan::Mssql(Box::new(facts))))?;
    let scope = culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: None };
    culprit_plans::finish_in(wire, scope)
}

fn invalid_data() -> culprit_core::Error {
    culprit_core::Error::invalid(t!("collection.invalid_source"))
}

/// Rebind raw runtime inputs through the owner's parser before comparison.
pub fn runtime_input_pair<'a>(a: &'a Plan, b: &'a Plan) -> culprit_plans::plan_compare::NativeRuntimeInputPair<'a> {
    use culprit_core::BuiltinPlanExt;
    use culprit_plans::plan_compare::{NativeRuntimeInputPair, NativeRuntimeInputRelation};
    let relation = plan::runtime_input_relation((a.portable(), a.mssql_facts()), (b.portable(), b.mssql_facts()));
    let relation = match relation {
        plan::NativeRuntimeInputRelation::Same => NativeRuntimeInputRelation::Same,
        plan::NativeRuntimeInputRelation::Different => NativeRuntimeInputRelation::Different,
        plan::NativeRuntimeInputRelation::Unavailable => NativeRuntimeInputRelation::Unavailable,
    };
    NativeRuntimeInputPair::from_native(a.portable(), b.portable(), relation)
}

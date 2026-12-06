//! Bind capture receipts before using SQL Server's pure Showplan decoder.

mod cached_definitions;
mod capture_input;

use crate::Plan;
use culprit_model::plan::ParsedPlan;
use culprit_model::{Result, t};
use culprit_mssql_portable::plan::{self, MssqlPlanFacts, XmlFailure};

pub use cached_definitions::{parse_cached_definition, parse_retained_definition};
pub use capture_input::{
    CachedInputContext, OriginalStatementEvidence, PlanInputOrigin, original_statement_evidence, parse_cached_statement,
};
pub use culprit_mssql::plan_capture::{native_statement_from_prefix, statement_from_prefix};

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

pub use culprit_mssql::plan_capture::clear_unrecorded_times;

fn lift(parsed: ParsedPlan<MssqlPlanFacts>) -> Result<Plan> {
    crate::facts::mssql::bind_plan(culprit_mssql::plan_capture::finish(parsed)?)
}

fn invalid_data() -> crate::Error {
    crate::Error::invalid(t!("collection.invalid_source"))
}

/// Rebind raw runtime inputs through the owner's parser before comparison.
pub fn runtime_input_pair<'a>(a: &'a Plan, b: &'a Plan) -> culprit_plans::plan_compare::NativeRuntimeInputPair<'a> {
    use crate::BuiltinPlanExt;
    use culprit_plans::plan_compare::{NativeRuntimeInputPair, NativeRuntimeInputRelation};
    let relation = plan::runtime_input_relation((a.portable(), a.mssql_facts()), (b.portable(), b.mssql_facts()));
    let relation = match relation {
        plan::NativeRuntimeInputRelation::Same => NativeRuntimeInputRelation::Same,
        plan::NativeRuntimeInputRelation::Different => NativeRuntimeInputRelation::Different,
        plan::NativeRuntimeInputRelation::Unavailable => NativeRuntimeInputRelation::Unavailable,
    };
    NativeRuntimeInputPair::from_native(a.portable(), b.portable(), relation)
}

#[cfg(test)]
mod cached_definitions_tests;
#[cfg(test)]
mod hints_tests;

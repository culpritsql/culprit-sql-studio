use culprit_model::{
    PlanPolicy, Result,
    plan::{ParsedPlan, PlanKind},
};

use super::{OwnerFacts, OwnerPlan, parser};

pub(super) mod deadlocks;
pub(super) mod one_report;
pub(super) const SAMPLE_EVENTS_XEL: &[u8] = include_bytes!("test_support/mssql-events.sample.xel");

pub(super) const REUSED_LOOKUP: &str = include_str!("../../tests/data/scalar-reuse/lookup.sqlplan");
pub(super) const SINGLE_SCAN: &str = include_str!("../../tests/data/scalar-reuse/scan.sqlplan");

pub(super) fn finish(mut parsed: ParsedPlan<OwnerFacts>) -> Result<OwnerPlan> {
    if parsed.plan.kind == PlanKind::Actual {
        parsed.plan.root.flag_misestimates();
    }
    parsed.plan.compute_self_costs();
    OwnerPlan::from_parts(parsed.plan, parsed.native)
}

pub(super) fn parse(text: &str) -> Result<OwnerPlan> {
    finish(parser::parse(text)?)
}

pub(super) fn parse_statement(text: &str, hash: Option<&str>) -> Result<OwnerPlan> {
    finish(parser::parse_statement(text, hash)?)
}

pub(super) fn parse_native_statement(text: &str, hash: Option<&str>) -> Result<OwnerPlan> {
    finish(parser::parse_native_statement(text, hash)?)
}

pub(super) fn redact_native(text: &str, policy: PlanPolicy) -> String {
    super::showplan::redact_showplan(text, policy.grammar())
}

//! Register the owner's actual-plan configuration diagnosis in the saved-report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_model::{finding::CheckInfo, t};
use culprit_mssql::last_actual_plans::LastActualPlans;

pub(crate) const CHECKS: &[crate::analysis::checks::BuiltinCheck] = &[&LastActualPlansCheck];

pub fn last_actual_plans_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::last_actual_plans::DECLARATION.info(
        engines.roster().engines(),
        t!("check.last_actual_plans.info.title"),
        t!("check.last_actual_plans.info.description"),
    )
}

check!(LastActualPlansCheck: last_actual_plans_info, kit = run, evidence = &[Evidence::Settings, Evidence::Query(QueryMeasure::Work)]);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&LastActualPlans)
}

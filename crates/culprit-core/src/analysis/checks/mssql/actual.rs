//! Register the owner's actual-plan configuration diagnosis in the saved-report pipeline.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, ResolvedSnapshot};
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Check as _, Scan};
use culprit_model::{
    CheckId,
    finding::{Category, CheckInfo},
    t,
};

pub(crate) use culprit_mssql::last_actual_plans::LastActualPlans as PortableLastActualPlans;

pub(crate) const CHECKS: &[crate::analysis::checks::BuiltinCheck] = &[&LastActualPlansCheck];

pub fn last_actual_plans_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let declaration = PortableLastActualPlans.declaration();
    CheckInfo {
        id: CheckId::parse("last-actual-plans").expect("declared check ID"),
        category: Category::Configuration,
        engines: engines
            .roster()
            .engines()
            .filter(|owner| declaration.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![],
        title: t!("check.last_actual_plans.info.title"),
        description: t!("check.last_actual_plans.info.description"),
    }
}

check!(LastActualPlansCheck: last_actual_plans_info, kit = run, evidence = &[Evidence::Settings, Evidence::Query(QueryMeasure::Work)]);

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&PortableLastActualPlans])?
        .into_iter()
        .map(Finding::from)
        .collect())
}

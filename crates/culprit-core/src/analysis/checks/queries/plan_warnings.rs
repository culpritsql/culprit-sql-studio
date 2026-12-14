//! Bind admitted plans and their native warning evidence to the portable warning diagnosis.

use super::{Capability, Category, CheckInfo, Finding, query_handle_of, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::plan_warnings::{PlanWarningsDiagnosis, WarningRead};

const ID: &str = "plan-warnings";

pub fn plan_warnings_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.plan_warnings.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![Capability::QueryPlans],
        description: t!("check.plan_warnings.info.description"),
    }
}

check!(
    PlanWarningsCheck: plan_warnings_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::CapturedPlans)],
);

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    scan: &Scan<'_>,
) -> culprit_model::Result<PlanWarningsDiagnosis> {
    let base = scan.base();
    let mut readings = Vec::new();
    let plans = source.plans();
    let snapshot = source.wire();
    culprit_check_kit::statement_handle::verify_plan_rows(base, source.wire().queries())?;
    let native = crate::native_spec(source.engine());
    for (position, _) in scan.application_queries() {
        let query = &snapshot.queries()[position];
        readings.extend(WarningRead::from_query(
            source.engine(),
            position,
            query,
            plans,
            culprit_portable_roster::PLAN_REGISTRATIONS,
            |plan, insights| {
                native.check_plan_warnings(plan, query, insights, &base.fields().statistics, &base.fields().tables)
            },
        ));
    }
    Ok(PlanWarningsDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), readings),
        query_handle_of,
    ))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan)?)
}

#[cfg(test)]
mod spill_tests;

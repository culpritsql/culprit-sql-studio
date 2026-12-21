//! Bind admitted plans and their native warning evidence to the portable warning diagnosis.

use super::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_check_kit::{Contributed, Scan};
use culprit_checks::plan_warnings::{PlanWarningsDiagnosis, WarningRead};

check!(PlanWarningsCheck: culprit_checks::plan_warnings::DECLARATION, kit = run);

pub(crate) fn bind(
    source: crate::ResolvedSnapshot<'_>,
    scan: &Scan<'_>,
) -> culprit_model::Result<PlanWarningsDiagnosis> {
    let base = scan.base();
    let mut readings = Vec::new();
    let plans = source.plans();
    let snapshot = source.wire();
    culprit_check_kit::statement_handle::verify_plan_rows(base, source.wire().queries())?;
    let checks = crate::native_spec(source.engine()).checks();
    for (position, _) in scan.application_queries() {
        let query = &snapshot.queries()[position];
        readings.extend(WarningRead::from_query(
            source.engine(),
            position,
            query,
            plans,
            culprit_portable_roster::PLAN_REGISTRATIONS,
            |plan, insights| {
                checks.plan_warnings(plan, query, insights, &base.fields().statistics, &base.fields().tables)
            },
        ));
    }
    Ok(PlanWarningsDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), readings)))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan())?)
}

#[cfg(test)]
mod spill_tests;

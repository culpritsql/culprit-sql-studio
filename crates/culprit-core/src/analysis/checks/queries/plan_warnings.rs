//! Bind admitted plans and their native warning evidence to the portable warning diagnosis.

use super::Finding;
use crate::{analysis::checks::context::CheckContext, engines::place::engine_of};

use culprit_check_kit::{
    Contributed, Scan,
    plan_warnings::{NativeWarnings, WarnedPlan},
};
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
    let own = engine_of(&source.engine().id());
    for (position, _) in scan.application_queries() {
        let query = &snapshot.queries()[position];
        readings.extend(WarningRead::from_query(
            source.engine(),
            position,
            query,
            plans,
            culprit_portable_roster::PLAN_REGISTRATIONS,
            |plan, insights| {
                let warned = WarnedPlan {
                    plan: plan.wire(),
                    statement: &query.id,
                    parameters: query.parameters.as_deref(),
                    insights,
                    statistics: &base.fields().statistics,
                    tables: &base.fields().tables,
                };
                own.map_or_else(NativeWarnings::default, |own| own.plan_warnings(&warned))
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

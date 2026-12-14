//! Qualify client result rows and their optional plan width for the portable result-volume diagnosis.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::big_result::BigResultDiagnosis;

check!(BigResultCheck: culprit_checks::big_result::DECLARATION, kit = run, evidence = &[Evidence::Query(QueryMeasure::Rows)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> BigResultDiagnosis {
    let plans = source.plans();
    let snapshot = source.wire();
    let widths = scan
        .application_queries()
        .filter_map(|(position, query)| {
            if query.costs.as_ref().and_then(|costs| costs.row_bytes).is_some() {
                return None;
            }
            let plan = snapshot.queries().get(position)?.plan.as_ref()?;
            let view = plans.plan_view(plan).ok()??;
            Some((position, view.wire().output_row_bytes()?))
        })
        .collect();
    BigResultDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), widths))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan()))
}

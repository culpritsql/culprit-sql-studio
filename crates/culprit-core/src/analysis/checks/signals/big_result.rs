//! Qualify client result rows and their optional plan width for the portable result-volume diagnosis.

use super::{Category, CheckInfo, Finding, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::big_result::BigResultDiagnosis;

const ID: &str = "big-result";

pub fn big_result_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.big_result.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![],
        description: t!("check.big_result.info.description"),
    }
}

check!(BigResultCheck: big_result_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::Rows)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> BigResultDiagnosis {
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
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
    BigResultDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), widths),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan))
}

//! Qualify client result rows and their optional plan width for the portable result-volume diagnosis.

use super::{Category, CheckInfo, Finding, returns_rows, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::big_result::BigResultDiagnosis;
use culprit_model::SnapshotBase;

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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> BigResultDiagnosis {
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let snapshot = source.wire();
    let queries = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .filter_map(|position| {
            let query = &snapshot.queries()[position];
            if !returns_rows(query) {
                return None;
            }
            let width = query.costs.as_ref().and_then(|costs| costs.row_bytes).or_else(|| {
                let view = plans.plan_view(query.plan.as_ref()?).ok()??;
                crate::signals::plan_row_bytes(view.wire())
            });
            Some((position, width))
        })
        .collect();
    BigResultDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), queries),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

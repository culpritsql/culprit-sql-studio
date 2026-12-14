//! Bind the portable timeline-regression diagnosis to Core's registered check slot.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::regression::RegressionDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Result, t};

#[cfg(test)]
pub(crate) use culprit_checks::regression::{short_when, when_phrase};

pub fn regression_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse("regression").expect("declared check ID"),
        title: t!("check.regression.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![],
        description: t!("check.regression.info.description"),
    }
}

check!(
    RegressionCheck: regression_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Timeline)],
);

pub(crate) fn bind() -> RegressionDiagnosis {
    RegressionDiagnosis::bind(culprit_model::CheckId::parse("regression").expect("declared check ID"))
}

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&bind())
}

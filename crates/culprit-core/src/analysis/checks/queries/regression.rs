//! Bind the portable timeline-regression diagnosis to Core's registered check slot.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::regression::RegressionDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::{Result, t};

#[cfg(test)]
pub(crate) use culprit_checks::regression::{short_when, when_phrase};

pub fn regression_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    RegressionDiagnosis::declaration().info(
        engines.roster().engines(),
        t!("check.regression.info.title"),
        t!("check.regression.info.description"),
    )
}

check!(
    RegressionCheck: regression_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Timeline)],
);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&RegressionDiagnosis::bind())
}

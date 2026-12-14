//! Bind the portable timeline-regression diagnosis to Core's registered check slot.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_checks::regression::RegressionDiagnosis;
use culprit_model::Result;

#[cfg(test)]
pub(crate) use culprit_checks::regression::{short_when, when_phrase};

check!(RegressionCheck: culprit_checks::regression::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&RegressionDiagnosis)
}

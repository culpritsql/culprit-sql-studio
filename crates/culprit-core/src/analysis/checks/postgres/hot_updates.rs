//! Register the PostgreSQL analysis of heap updates on the admitted scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_postgres_knowledge::hot_updates::HotUpdatesDiagnosis;

check!(HotUpdatesCheck: culprit_postgres_knowledge::hot_updates::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&HotUpdatesDiagnosis)
}

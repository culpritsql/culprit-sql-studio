//! Attach the SQL Server owner's tuning diagnosis to the paired scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_model::Result;

use culprit_mssql::workload_advice::tuning::TuningCheck;

check!(TuningAdviceCheck: culprit_mssql::workload_advice::tuning::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&TuningCheck::bind(context.optimizer()?))
}

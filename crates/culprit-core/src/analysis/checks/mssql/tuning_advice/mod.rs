//! Attach the SQL Server owner's tuning diagnosis to the paired scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::CheckInfo;
use culprit_model::{Result, t};
use culprit_mssql::workload_advice::tuning::TuningCheck;

pub fn tuning_advice_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::workload_advice::tuning::DECLARATION.info(
        engines.roster().engines(),
        t!("check.tuning_advice.info.title"),
        t!("check.tuning_advice.info.description"),
    )
}

check!(
    TuningAdviceCheck: tuning_advice_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::TUNING)],
);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&TuningCheck::bind(context.optimizer()?))
}

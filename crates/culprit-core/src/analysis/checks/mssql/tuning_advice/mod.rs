//! Attach the SQL Server owner's tuning diagnosis to the paired scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, Result, t};
use culprit_mssql::workload_advice::tuning::{ID, TuningCheck};

pub fn tuning_advice_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let _ = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.tuning_advice.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![Capability::IntervalHistory],
        description: t!("check.tuning_advice.info.description"),
    }
}

check!(
    TuningAdviceCheck: tuning_advice_info,
    kit = run,
    evidence = &[Evidence::Source(crate::source_id::TUNING)],
);

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&TuningCheck::bind(context.optimizer()?))
}

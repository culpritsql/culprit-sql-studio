//! Attach the SQL Server owner's tuning diagnosis to the paired scan.
use crate::analysis::checks::{findings_from_diagnosis, indexes::diagnosis::admitted_catalog};
use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, ResolvedSnapshot};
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

fn run(source: ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> Result<Vec<Finding>> {
    let inputs = super::optimizer_inputs(source, admitted_catalog(source, scan)?)?;
    findings_from_diagnosis(source, scan, &TuningCheck::bind(inputs))
}

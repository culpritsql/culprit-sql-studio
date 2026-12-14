//! Register the live compiler queue diagnosis separately from historical policy.
use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, ResolvedSnapshot};
use culprit_check_kit::Scan;
use culprit_model::{
    finding::{Category, CheckInfo},
    resources::signal_id,
    t,
};
use culprit_mssql::pressure_checks::compilation_queue::ID;

pub fn compile_queue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compile_queue.info.title"),
        category: Category::Queries,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compile_queue.info.description"),
    })
}

check!(
    CompileQueueCheck: compile_queue_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::COMPILATION_WAITING), timed_files: false, complete: true
    }],
);

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let (queue, _) = super::compilation_policy::bind(source, scan);
    crate::analysis::checks::findings_from_diagnosis(source, scan, &queue)
}

#[cfg(test)]
mod tests;

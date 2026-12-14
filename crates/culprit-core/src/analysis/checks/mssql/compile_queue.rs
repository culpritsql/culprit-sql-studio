//! Register the live compiler queue diagnosis separately from historical policy.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::{finding::CheckInfo, resources::signal_id, t};

pub fn compile_queue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_mssql::pressure_checks::compilation_queue::DECLARATION.info(
        engines.roster().engines(),
        t!("check.compile_queue.info.title"),
        t!("check.compile_queue.info.description"),
    )
}

check!(
    CompileQueueCheck: compile_queue_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::COMPILATION_WAITING), timed_files: false, complete: true
    }],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&context.compilation().0)
}

#[cfg(test)]
mod tests;

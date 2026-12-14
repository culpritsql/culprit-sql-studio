//! Register the live compiler queue diagnosis separately from historical policy.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::resources::signal_id;
#[cfg(test)]
use culprit_model::t;

check!(
    CompileQueueCheck: culprit_mssql::pressure_checks::compilation_queue::DECLARATION,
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

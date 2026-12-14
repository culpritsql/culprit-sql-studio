//! Register the live compiler queue diagnosis separately from historical policy.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

#[cfg(test)]
use culprit_model::t;

check!(CompileQueueCheck: culprit_mssql::pressure_checks::compilation_queue::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&context.compilation().0)
}

#[cfg(test)]
mod tests;

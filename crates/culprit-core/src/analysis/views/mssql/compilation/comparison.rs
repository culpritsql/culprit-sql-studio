//! Bind compilation comparison inputs to the owner's pure comparison interpreter.
use super::{CompilationEvidence, Result, bind_cases, definitions, invalid, owner};
use crate::{CompilationComparisonReport, telemetry::CompilationBaseline};
use culprit_model::locate_error;

pub fn compare(input: CompilationEvidence<'_>, previous: &CompilationBaseline) -> Result<CompilationComparisonReport> {
    owner::validate_context(input.context)?;
    if let Some(context) = input.context {
        input.engine.require_owner(context.target.engine())?;
    }
    if !previous.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let definitions =
        input.definitions.map(|definitions| definitions::Definitions::new(input.context, definitions)).transpose()?;
    let cases = bind_cases(input.observations, input.source, definitions.as_ref())?;
    owner::compare_cases(input.context, cases, input.source, previous, input.engine.grammar())
}

#[cfg(test)]
mod tests;

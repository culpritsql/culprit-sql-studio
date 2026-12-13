//! Bind the diagnostic source union to the captured engine's own native log buffer.
use crate::{RetainedFailureReport, facts::EngineFact};
use culprit_model::{Error, Result, SourceOutcome, locate_error, t};

pub(crate) fn primary_source(fact: &EngineFact) -> Option<&str> {
    Some(fact.native_failure_buffer()?.source().name)
}

pub fn explain(evidence: &EngineFact, source: Option<&SourceOutcome>) -> Result<RetainedFailureReport> {
    explain_qualified(evidence, source, crate::telemetry::diagnostic_original_input_qualification(None))
}

pub(crate) fn explain_qualified(
    evidence: &EngineFact,
    source: Option<&SourceOutcome>,
    input: crate::telemetry::DiagnosticInputQualification,
) -> Result<RetainedFailureReport> {
    let buffer = evidence
        .native_failure_buffer()
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))))?;
    culprit_checks::views::retained_failures::explain(buffer, source, input)
}

#[cfg(test)]
mod tests;

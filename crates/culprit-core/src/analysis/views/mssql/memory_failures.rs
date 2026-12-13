//! Assemble common retained failure output after the owner's native interpretation.
use crate::RetainedFailureReport;
use culprit_model::coverage::SourceOutcome;
use culprit_mssql::memory_failures::MemoryFailureSnapshot;

pub fn explain(
    evidence: &MemoryFailureSnapshot,
    source: Option<&SourceOutcome>,
) -> culprit_model::error::Result<RetainedFailureReport> {
    let meaning = culprit_mssql::memory_failures::explain(evidence, source)?;
    let incident_input = crate::telemetry::diagnostic_original_input_qualification(None);
    Ok(RetainedFailureReport {
        incident_input,
        incident_input_explanation: incident_input.explanation(),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: meaning.title,
        summary: meaning.summary,
        limitations: meaning.limitations,
        entries: meaning.entries,
    })
}

#[cfg(test)]
mod tests;

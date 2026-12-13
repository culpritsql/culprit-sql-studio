//! Source-owned error identifiers explain retained diagnostics without assigning a current query or resource owner.
use crate::{RetainedFailureReport, facts::EngineFact};
use culprit_model::i18n::ReportText;
use culprit_model::message;
use culprit_model::{Error, Result, format, locate_error, t};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    sections::RetainedFailureExplanation,
};

pub(crate) const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.native_failures.title"));

pub(crate) struct NativeFailureDescriptor<'a> {
    pub source: &'a str,
    pub has_resource: bool,
    pub is_valid: bool,
    pub engine_limitations: Vec<ReportText>,
    pub entries: Vec<RetainedFailureExplanation>,
}

pub(crate) fn descriptor(fact: &EngineFact) -> Option<NativeFailureDescriptor<'_>> {
    fact.native_failure_descriptor()
}

pub(crate) fn primary_source(fact: &EngineFact) -> Option<&str> {
    descriptor(fact).map(|desc| desc.source)
}

pub fn explain(evidence: &EngineFact, source: Option<&SourceOutcome>) -> Result<RetainedFailureReport> {
    let desc = descriptor(evidence)
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))))?;
    let inconsistent_source = source.is_some_and(|source| {
        source.source != desc.source
            || (!desc.entries.is_empty()
                && matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable))
    });
    if !desc.is_valid || inconsistent_source {
        return Err(locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))));
    }
    let mut limitations = vec![
        ReportText::from(message!("view.native_failures.limit.coverage")),
        ReportText::from(message!("view.native_failures.limit.attribution")),
        ReportText::from(message!("view.native_failures.limit.messages")),
    ];
    if !desc.has_resource {
        limitations.push(ReportText::from(message!("view.memory_failures.limit.unowned")));
    }
    limitations.extend(desc.engine_limitations);
    match source.map(|source| source.state) {
        None => limitations.push(ReportText::from(message!("view.memory_failures.limit.source_unknown"))),
        Some(SourceState::Partial) => {
            limitations.push(ReportText::from(message!("view.memory_failures.limit.source_partial")))
        }
        Some(SourceState::Unavailable | SourceState::NotApplicable) => {
            limitations.push(ReportText::from(message!("view.memory_failures.limit.source_unavailable")));
        }
        Some(SourceState::Collected | SourceState::Empty) => {}
    }
    let count = desc.entries.len();
    let incident_input = crate::telemetry::diagnostic_original_input_qualification(None);
    Ok(RetainedFailureReport {
        incident_input,
        incident_input_explanation: incident_input.explanation(),
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: if count == 0 {
            t!("view.native_failures.summary.empty")
        } else {
            t!("view.native_failures.summary.retained", n = count, count = format::count(count as f64))
        },
        limitations,
        entries: desc.entries,
    })
}

pub(crate) fn explanation_entry(
    position: u32,
    title: ReportText,
    explanation: ReportText,
    investigation: ReportText,
) -> RetainedFailureExplanation {
    RetainedFailureExplanation {
        position,
        title,
        explanation,
        investigation,
        verify: ReportText::from(message!("view.native_failures.verify")),
        title_message: None,
    }
}

#[cfg(test)]
mod tests;

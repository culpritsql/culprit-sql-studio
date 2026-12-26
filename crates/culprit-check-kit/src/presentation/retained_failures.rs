//! The brief text about failures that a server still remembers, and whether an incident can start from this read of them.
use super::{
    text::{BRIEF_FINDING_LIMIT, append_brief_titles},
    work_summary::{SourceQualification, Summary, append_entries_shown, render_summary},
};
use culprit_protocol::reports::retained_failure_report::RetainedFailureReport;

pub fn retained_failures<Source>(report: &RetainedFailureReport<Source>) -> String {
    let summary = Summary {
        title: &report.title,
        summary: &report.summary,
        source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
        limitations: &report.limitations,
    };
    let titles = report.entries.iter().map(|entry| entry.title.as_str());
    let mut text = render_summary(summary, |text| {
        append_brief_titles(text, titles);
        append_entries_shown(text, BRIEF_FINDING_LIMIT, report.entries.len());
    });
    text.push('\n');
    text.push_str(&report.incident_input_explanation);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{SourceState, i18n::ReportText};
    use culprit_protocol::{DiagnosticInputIneligibility, DiagnosticInputQualification};

    #[test]
    fn the_brief_text_says_how_the_read_ended_and_whether_an_incident_can_start_from_it() {
        let incident_input = DiagnosticInputQualification::<()>::Ineligible {
            reason: DiagnosticInputIneligibility::SharedOwnershipUnavailable,
        };
        let mut report = RetainedFailureReport {
            incident_input,
            incident_input_explanation: incident_input.explanation(),
            source_state: None,
            source_reason: Some(ReportText::display_only("native source reason")),
            title: ReportText::display_only("retained diagnostics"),
            summary: "observations are not incident counts".into(),
            limitations: vec![ReportText::display_only("native retained-buffer limitation")],
            entries: vec![],
        };
        for (state, key) in [
            (None, "evidence.cli.source_unknown"),
            (Some(SourceState::Partial), "evidence.cli.source_partial"),
            (Some(SourceState::Unavailable), "evidence.cli.source_unavailable"),
            (Some(SourceState::NotApplicable), "evidence.cli.source_unavailable"),
        ] {
            report.source_state = state;
            let text = retained_failures(&report);
            assert!(text.contains(&culprit_model::i18n::t(key, &[])));
            assert!(text.contains("native source reason"));
            assert!(text.contains("native retained-buffer limitation"));
            assert!(text.contains(&report.incident_input_explanation));
        }
    }
}

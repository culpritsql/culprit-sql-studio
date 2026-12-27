//! The brief text about who holds memory: a request with its reservation, or a session with what it allocated.
use super::work_summary::{SourceQualification, Summary, append_remaining_limitations, counted_work_summary};
use culprit_model::reports::memory_participants::MemoryParticipantsReport;

pub fn participants(report: &MemoryParticipantsReport) -> String {
    let mut text = counted_work_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        report.entries.iter().map(|entry| {
            (
                entry.title.as_str(),
                vec![entry.explanation.to_string(), entry.investigation.to_string(), entry.verify.to_string()],
            )
        }),
    );
    append_remaining_limitations(&mut text, &report.limitations);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presentation::{text::BRIEF_FINDING_LIMIT, work_summary::OBSERVATION_DETAIL_CHARS};
    use culprit_model::{
        coverage::SourceState, i18n::ReportText, identity::NativeIdentity,
        reports::memory_participants::MemoryParticipantExplanation, t,
    };

    #[test]
    fn participant_summaries_keep_partial_source_qualification_and_bound_native_entry_titles() {
        let report = MemoryParticipantsReport {
            source_state: Some(SourceState::Partial),
            source_reason: Some(ReportText::display_only("native ownership remains unresolved")),
            title: ReportText::display_only("observed request-memory participants"),
            summary: "one waiter and one reservation".into(),
            limitations: vec![ReportText::display_only("only the recorded observation is covered")],
            admission_resources: vec![],
            entries: (0..8)
                .map(|index| MemoryParticipantExplanation {
                    observation_key: format!("native-{index}"),
                    observation_identity: NativeIdentity::new(format!("native-{index}")),
                    mechanism: None,
                    qualified_request: None,
                    title: ReportText::display_only("界".repeat(OBSERVATION_DETAIL_CHARS + 1)),
                    explanation: ReportText::display_only("canonical native memory explanation"),
                    investigation: ReportText::display_only("resource-first investigation"),
                    verify: ReportText::display_only("equivalent work"),
                    grant_admission: None,
                })
                .collect(),
        };
        let text = participants(&report);
        assert!(text.contains(&t!("evidence.cli.source_partial")));
        assert!(text.contains(report.source_reason.as_deref().unwrap()));
        assert!(text.contains(report.limitations[0].as_str()));
        assert_eq!(text.matches('•').count(), BRIEF_FINDING_LIMIT);
        assert_eq!(
            text.chars().filter(|character| *character == '界').count(),
            BRIEF_FINDING_LIMIT * OBSERVATION_DETAIL_CHARS
        );
        assert!(!text.contains("native-"));
        assert!(text.contains("canonical native memory explanation"));
        assert!(text.contains("resource-first investigation"));
        assert!(text.contains("equivalent work"));
        assert!(text.contains(&t!("evidence.cli.entries_shown", shown = "3", available = "8")));
    }
}

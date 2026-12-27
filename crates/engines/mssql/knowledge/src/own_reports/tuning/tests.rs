use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use culprit_check_kit::presentation::text::BRIEF_TITLE_CHARS;
use culprit_model::{LocalizedText, SourceId, SourceOutcome, SourceState, i18n::ReportText, t};
use culprit_mssql_portable::reports::tuning::{QueryStoreScope, TuningExplanation};

const OF_THE_SERVER: &str = "the words of the server";

fn report(entries: usize) -> TuningReport {
    let entry = TuningExplanation {
        source: "native-source".into(),
        observation_key: "forced:3:9:Password=hunter22".into(),
        scope: Some(QueryStoreScope::Unknown),
        title: ReportText::display_only("x".repeat(BRIEF_TITLE_CHARS + 1)),
        explanation: ReportText::display_only("native-context-only"),
        investigation: ReportText::display_only("verify exact scope"),
        verify: ReportText::display_only("capture again"),
    };
    TuningReport {
        sources: vec![SourceOutcome {
            source: SourceId::parse("native-source").unwrap(),
            state: SourceState::Partial,
            reason: Some(LocalizedText::engine(OF_THE_SERVER)),
        }],
        title: report::REPORT_TITLE.display(),
        summary: ReportText::display_only("Retained native observations"),
        limitations: vec![ReportText::display_only("Unknown scope remains unknown")],
        entries: vec![entry; entries],
    }
}

#[test]
fn the_text_names_the_sources_and_the_first_titles_and_no_detail() {
    let text = text(&report(20));
    assert_eq!(text.matches('\u{2022}').count(), BRIEF_FINDING_LIMIT);
    assert_eq!(text.matches('x').count(), BRIEF_FINDING_LIMIT * BRIEF_TITLE_CHARS);
    assert!(text.contains("native-source") && text.contains("Unknown scope remains unknown"));
    assert!(!text.contains("native-context-only"));
    assert!(text.contains(&t!("evidence.cli.entries_shown", shown = "3", available = "20")));
}

#[test]
fn an_answer_has_the_first_entries_and_how_each_source_ended() {
    let value = shown(&report(ENTRY_LIMIT + 2), redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_omitted"], 2);
    assert_eq!(value["entries"][0]["explanation"], "native-context-only");
    assert_eq!(value["sources"][0]["state"], "partial");
    assert!(value["sources"][0]["reason"].is_null());
    assert!(!value.to_string().contains("hunter22"));
    let open = shown(&report(1), granted_policy());
    assert_eq!(open["sources"][0]["reason"], OF_THE_SERVER);
}

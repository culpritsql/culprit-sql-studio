use super::*;
use crate::capture_fixtures::table_temporal::TableTemporalCase;
use crate::capture_fixtures::table_temporal::table_temporal_evidence;
use culprit_mssql::catalog::tables::TableTemporalReport;
fn report(case: TableTemporalCase) -> TableTemporalReport {
    let (source, records) = table_temporal_evidence(case);
    own_reports::table_temporal::explained(&source, &records)
}
fn words(report: &TableTemporalReport) -> String {
    text(own_reports::table_temporal::finished(report.clone()))
}
#[test]
fn readable_configuration_uses_canonical_fields_availability_and_original_limits() {
    for case in TableTemporalCase::ALL {
        let report = report(case);
        let text = words(&report);
        assert!(text.contains(report.title.as_str()));
        assert!(text.contains(&report.summary));
        for entry in &report.entries {
            for field in &entry.fields {
                assert!(text.contains(&field.text));
            }
            assert!(text.contains(&report.qualification));
        }
        assert!(text.contains(&report.limitations[0]));
    }
}
#[test]
fn existing_entry_and_unicode_bounds_escape_native_labels_without_printing_original_keys() {
    let mut report = report(TableTemporalCase::SystemVersioned);
    report.entries = vec![report.entries[0].clone(); 9];
    report.entries[0].schema = "schema\n\u{1b}[31m".into();
    report.entries[0].table = "界".repeat(2048);
    let text = words(&report);
    assert_eq!(text.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("schema\\n\\u{1b}[31m"));
    assert!(!text.contains(&report.entries[0].table));
    assert!(text.lines().filter(|line| line.starts_with("• ")).all(
        |line| line.chars().count() <= culprit_check_kit::presentation::work_summary::OBSERVATION_DETAIL_CHARS + 3
    ));
}

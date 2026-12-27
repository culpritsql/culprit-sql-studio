use super::*;
use crate::capture_fixtures::table_full_text::TableFullTextCase;
use crate::capture_fixtures::table_full_text::table_full_text_evidence;
use culprit_mssql::catalog::tables::TableFullTextReport;
fn report(case: TableFullTextCase) -> TableFullTextReport {
    let (source, records) = table_full_text_evidence(case);
    own_reports::table_full_text::explained(&source, &records)
}
fn words(report: &TableFullTextReport) -> String {
    text(own_reports::table_full_text::finished(report.clone()))
}
#[test]
fn canonical_full_text_states_remain_informational_and_native_null_is_not_false() {
    for case in TableFullTextCase::ALL {
        let report = report(case);
        let output = words(&report);
        assert!(output.contains(report.title.as_str()));
        for entry in &report.entries {
            assert!(output.contains(&entry.summary));
            assert!(output.contains(&entry.qualification));
            for metric in &entry.metrics {
                assert!(output.contains(metric.text.as_deref().unwrap()));
            }
        }
        assert!(!output.contains("payload_sha256") && !output.contains("CREATE FULLTEXT"));
    }
}
#[test]
fn existing_three_entry_control_and_unicode_bounds_apply_to_table_catalog_context() {
    let mut report = report(TableFullTextCase::Enabled);
    let entry = report.entries[0].clone();
    report.entries = vec![entry; 9];
    report.entries[0].schema = "schema\n\u{1b}[31m".into();
    report.entries[0].table = "界".repeat(2048);
    let output = words(&report);
    assert_eq!(output.matches('•').count(), crate::presentation::text::BRIEF_FINDING_LIMIT);
    assert!(output.lines().filter(|line| line.starts_with("• ")).all(
        |line| line.chars().count() <= culprit_check_kit::presentation::work_summary::OBSERVATION_DETAIL_CHARS + 3
    ));
    assert!(!output.contains(&report.entries[0].table));
    assert!(!output.contains('\u{1b}'));
    assert!(output.contains("schema\\n\\u{1b}[31m"));
    assert_eq!(
        output.lines().filter(|line| line.starts_with("• ")).count(),
        crate::presentation::text::BRIEF_FINDING_LIMIT
    );
}

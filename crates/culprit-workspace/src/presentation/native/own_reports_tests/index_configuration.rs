use super::*;
use crate::capture_fixtures::index_configuration::{IndexConfigurationCase, index_configuration_evidence};
use culprit_mssql::catalog::indexes::configuration_report::IndexConfigurationReport;

const ENTRY_LIMIT: usize = 3;
const PARTITION_LIMIT: usize = 8;

fn report(case: IndexConfigurationCase) -> IndexConfigurationReport {
    let (source, records) = index_configuration_evidence(case);
    own_reports::index_configuration::explained(&source, &records)
}
fn words(report: &IndexConfigurationReport) -> String {
    text(own_reports::index_configuration::finished(report.clone()))
}
#[test]
fn human_configuration_uses_original_canonical_states_and_separate_partition_values() {
    for case in IndexConfigurationCase::ALL {
        let report = report(case);
        let text = words(&report);
        assert!(text.contains(report.title.as_str()));
        assert!(text.contains(&report.summary));
        assert!(text.contains(&report.qualification));
        for entry in report.entries.iter().take(ENTRY_LIMIT) {
            for field in &entry.fields {
                assert!(text.contains(&field.text));
            }
            for partition in entry.partitions.iter().take(PARTITION_LIMIT) {
                assert!(text.contains(&partition.partition_id));
            }
        }
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
    }
}
#[test]
fn human_native_names_and_future_descriptions_are_bounded_escaped_text() {
    let mut report = report(IndexConfigurationCase::UnknownCode);
    report.entries[0].parent_schema = "schema\n\u{1b}[31m".into();
    report.entries[0].parent_name = "界".repeat(2000);
    report.entries[0].partitions[0].fields[1].text = "<native>\n\u{1b}[31m".into();
    let before = serde_json::to_value(&report).unwrap();
    let text = words(&report);
    assert!(text.contains("schema\\n\\u{1b}[31m"));
    assert!(text.contains("<native>\\n\\u{1b}[31m"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains(&report.entries[0].parent_name));
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

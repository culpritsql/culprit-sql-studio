use super::*;
use crate::capture_fixtures::table_memory::TableMemoryCase;
use crate::capture_fixtures::table_memory::table_memory_evidence;
use crate::reports::mssql::TableMemoryReport;
use culprit_core::telemetry::TelemetryRecord;
use culprit_mssql::operations::table_memory;
fn report(case: TableMemoryCase) -> TableMemoryReport {
    let (source, records) = table_memory_evidence(case);
    let rows = records
        .iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    table_memory::explain_rows(&source, &rows, true).unwrap()
}
#[test]
fn selected_table_memory_human_output_keeps_exact_native_metrics_and_every_original_qualification() {
    for case in TableMemoryCase::ALL {
        let report = report(case);
        let text = table_memory(&report);
        assert!(text.contains(report.title.as_str()));
        assert!(text.contains(&report.summary));
        assert!(text.contains("dbo.Hot"));
        for metric in &report.metrics {
            assert!(text.contains(&culprit_core::analysis::metric_text(metric)));
        }
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
        for private in [
            "private-machine-canary",
            "private-instance-canary",
            "private-process-and-database-canary",
            "manifest_sha256",
            "source_sha256",
            "original.invalid",
        ] {
            assert!(!text.contains(private), "{private}");
        }
    }
}
#[test]
fn native_selected_table_labels_use_existing_escaped_bounded_unicode_preview() {
    let mut report = report(TableMemoryCase::Exact);
    report.original.as_mut().unwrap().metadata.schema = "dbo\n\u{1b}[31m".into();
    report.original.as_mut().unwrap().metadata.name = format!("<table>&{}", "界".repeat(500));
    let text = table_memory(&report);
    assert!(text.contains(&statement::preview(&report.original.as_mut().unwrap().metadata.schema)));
    assert!(text.contains(&statement::preview(&report.original.as_mut().unwrap().metadata.name)));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains(&report.original.as_mut().unwrap().metadata.schema));
    assert!(!text.contains(&report.original.as_mut().unwrap().metadata.name));
    assert!(text.len() < 4096);
}

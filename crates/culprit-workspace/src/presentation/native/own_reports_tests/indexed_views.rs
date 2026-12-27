use super::*;
use crate::capture_fixtures::indexed_views::{IndexedViewsCase, indexed_views_evidence};
use culprit_model::t;
use culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport;

fn report(case: IndexedViewsCase) -> IndexedViewsReport {
    let (source, records) = indexed_views_evidence(case);
    own_reports::indexed_views::explained(&source, &records)
}
fn words(report: &IndexedViewsReport) -> String {
    text(own_reports::indexed_views::finished(report.clone()))
}

#[test]
fn human_output_keeps_canonical_scope_qualification_and_native_usage_absence_separate() {
    for case in IndexedViewsCase::ALL {
        let report = report(case);
        let text = words(&report);
        assert!(text.contains(&report.summary));
        assert!(text.contains(&report.qualification));
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
        if case == IndexedViewsCase::Present {
            assert!(text.contains("Revenue"));
            assert!(text.contains(&report.entries[0].configuration.as_ref().unwrap().partitions[0].partition_id));
        }
        if case == IndexedViewsCase::UsageNotCollected {
            assert!(text.contains(&t!("view.indexed_views.usage", state = "not-collected")));
        }
        if case == IndexedViewsCase::Denied {
            assert!(report.entries.is_empty());
            assert!(text.contains(&t!("view.indexed_views.unavailable")));
        }
    }
}
#[test]
fn native_labels_are_escaped_and_compact_limits_do_not_change_original_evidence() {
    let mut report = report(IndexedViewsCase::Present);
    report.entries[0].parent_schema = "<native>\n\u{1b}[31m".into();
    report.entries[0].parent_name = "界".repeat(2000);
    report.entries = vec![report.entries[0].clone(); 10];
    let original = serde_json::to_value(&report).unwrap();
    let text = words(&report);
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("<native>\\n\\u{1b}[31m"));
    assert!(!text.contains(&report.entries[0].parent_name));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}

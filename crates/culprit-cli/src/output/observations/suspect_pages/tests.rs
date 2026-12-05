use super::*;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::test_support::SuspectPageHistoryCase;
use culprit_evidence::analytical::test_support::suspect_page_history_evidence;
fn report(case: SuspectPageHistoryCase) -> GenericSection {
    let (source, rows) = suspect_page_history_evidence(case);
    let observations = rows
        .iter()
        .map(|row| match row {
            TelemetryRecord::Operational(row) => row,
            _ => unreachable!(),
        })
        .collect::<Vec<_>>();
    culprit_core::reports::suspect_pages::from_retained(&source, &observations, true).unwrap()
}
#[test]
fn human_original_history_preserves_counts_native_local_time_and_all_historical_limits() {
    for case in SuspectPageHistoryCase::ALL {
        let report = report(case);
        let text = suspect_pages(&report);
        assert!(text.contains(&report.body.summary.as_ref().unwrap().to_string()));
        for limitation in &report.header.limitations {
            assert!(text.contains(&limitation.to_string()));
        }
        for key in ["active_rows", "retained_rows"] {
            if let Some(value) = report.text(key) {
                assert!(text.contains(&format::digits(value.to_string())));
            }
        }
        for private in ["private-member", "private-process", "private-database-guid", "manifest_sha256", "qualifiers"] {
            assert!(!text.contains(private));
        }
    }
}
#[test]
fn native_database_labels_are_escaped_without_changing_the_original_report() {
    let mut report = report(SuspectPageHistoryCase::Active);
    let database = report.body.values.iter_mut().find(|value| value.key == "database").unwrap();
    database.cell = culprit_core::SectionCell::Text { text: "shop\n\u{1b}[31m🧪".into() };
    let before = serde_json::to_value(&report).unwrap();
    let text = suspect_pages(&report);
    assert!(!text.contains("shop\n"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("🧪"));
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

#[test]
fn point_utc_and_last_active_native_local_time_keep_separate_labels_and_values() {
    let report = report(SuspectPageHistoryCase::Active);
    let point = report.text("observed_at").unwrap().to_string();
    let local = report.text("last_active_at").unwrap().to_string();
    let from = report.text("observed_from").unwrap().to_string();
    let until = report.text("observed_until").unwrap().to_string();
    assert_ne!(point, from);
    assert_ne!(point, until);
    let before = serde_json::to_value(&report).unwrap();
    let text = suspect_pages(&report);
    assert!(text.contains(&t!(
        "view.counter_ratios.cli.metric",
        label = t!("view.database_properties.native_clock"),
        value = &point
    )));
    assert!(text.contains(&t!(
        "view.counter_ratios.cli.metric",
        label = t!("view.suspect_pages.last_active_time"),
        value = &local
    )));
    assert!(!text.contains(&format!("{local}Z")), "the native local maximum has no established UTC offset");
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

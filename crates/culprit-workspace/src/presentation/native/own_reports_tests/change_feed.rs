use super::*;
use crate::capture_fixtures::change_feed::ChangeFeedCase;
use crate::capture_fixtures::change_feed::change_feed_evidence;
use crate::reports::fixtures::ReportFixture;
use culprit_model::t;
use culprit_mssql::operations::change_feed::ChangeFeedReport;
fn report(case: ChangeFeedCase) -> ChangeFeedReport {
    let (source, records) = change_feed_evidence(case);
    own_reports::change_feed::explained(&source, &records)
}
fn words(report: &ChangeFeedReport) -> String {
    text(own_reports::change_feed::finished(report.clone()))
}
#[test]
fn change_feed_text_preserves_canonical_native_context_actions_unknowns_and_no_delivery_verdict() {
    for case in ChangeFeedCase::ALL {
        let r = report(case);
        let text = words(&r);
        assert!(text.contains(&r.summary));
        for limitation in &r.limitations {
            assert!(text.contains(limitation));
        }
        for e in r.entries.iter().take(3) {
            for words in [&e.title, &e.investigation, &e.verify] {
                assert!(text.contains(words.as_str()));
            }
        }
        for private in
            ["error_message", "00000016:00000058:0001", "original-instance", "original.invalid", "source_sha256"]
        {
            assert!(!text.contains(private), "{case:?}:{private}");
        }
        assert!(text.contains(&t!("view.change_feed.limit.delivery")));
    }
}
#[test]
fn change_feed_native_fields_are_escaped_and_fixed_entry_field_and_text_budgets_hold() {
    let mut r = report(ChangeFeedCase::ProgressAndError);
    let first = &mut r.entries[0];
    first.fields[0].value = Some(format!("\x1b[31m\n{}", "x".repeat(4096)));
    let extra = first.fields[0].clone();
    first.fields.extend(vec![extra; 100]);
    let text = words(&r);
    assert!(!text.contains('\x1b'));
    assert!(!text.contains(&"x".repeat(141)));
    assert!(text.len() < 32768);
    let mut scan: culprit_core::Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    scan.put_engine_fixture(own_reports::change_feed::finished(r));
    assert!(crate::presentation::native::scan_markdown(&scan.sections).contains(&text));
}

#[test]
fn withdrawn_change_feed_has_no_fabricated_read_window_or_healthy_empty() {
    let r = culprit_mssql::operations::change_feed::unavailable(&culprit_model::message!(
        "view.change_capture.history.invalid"
    ));
    assert!(r.context.is_none());
    let text = words(&r);
    assert!(text.contains(&r.summary));
    assert!(!text.contains("2020-01-01"));
    assert!(r.entries.is_empty() && !r.read_complete);
}

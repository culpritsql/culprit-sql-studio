use super::*;
use crate::capture_fixtures::suspect_pages::{SuspectPageHistoryCase, suspect_page_history_section as original};
use crate::reports::fixtures::ReportFixture;
use culprit_model::presentation::section::public_generic;

#[test]
fn compact_history_retains_repaired_only_and_unknown_states_without_source_proof() {
    for case in [SuspectPageHistoryCase::RepairedOnly, SuspectPageHistoryCase::Denied] {
        let report = original(case);
        assert!(report.header.provenance.database.is_some());
        let shown = json!(public_generic(&report));
        case.assert_public_section(&shown, true);
        assert!(shown["header"]["provenance"]["database"].is_null());
        for private in [
            "private-host",
            "private-machine",
            "private-member",
            "private-process",
            "partition",
            "qualifiers",
            "manifest_sha256",
        ] {
            assert!(!shown.to_string().contains(private));
        }
    }
}

#[test]
fn health_drilldown_preserves_positive_retained_history_without_a_checksum_event_finding() {
    let mut scan: culprit_core::Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    scan.findings.clear();
    let mut history = original(SuspectPageHistoryCase::Active);
    history.header.provenance.taken_at = culprit_model::UtcInstant::parse(&scan.snapshot.taken_at).unwrap();
    history.header.provenance.scan_id = Some(scan.snapshot.id.clone());
    history.header.provenance.database = scan.snapshot.identity.clone();
    scan.set_generic(vec![history.clone()]);
    let shown = crate::presentation::waits::wire::render_granted_fixture_report(&scan).unwrap();
    assert_eq!(shown["sections"][0], json!(public_generic(&history)));
    SuspectPageHistoryCase::Active.assert_public_section(&shown["sections"][0], true);
}

#[test]
fn waits_report_public_section_matches_the_mcp_golden() {
    let report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/report-sections/mssql-agent-and-suspect-pages.report.json"
    )))
    .unwrap();
    let response = crate::presentation::waits::wire::render_granted_fixture_report(&report).unwrap();
    let expected: Value = serde_json::from_str(include_str!("section-publication-before.json")).unwrap();
    assert_eq!(response["sections"], json!([expected["suspect_pages"]]));
}

#[test]
fn redacted_waits_report_public_section_matches_redacted_expectation_without_database_name() {
    let report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/report-sections/mssql-agent-and-suspect-pages.report.json"
    )))
    .unwrap();
    let response = crate::presentation::waits::wire::render_redacted_fixture_report(&report).unwrap();
    let expected: Value = serde_json::from_str(include_str!("section-publication-redacted.json")).unwrap();
    assert_eq!(response["sections"], json!([expected["suspect_pages"]]));
    let serialized = serde_json::to_string(&response["sections"]).unwrap();
    assert!(!serialized.contains("culprit_demo"));
    assert!(!serialized.contains("agent.example"));
}

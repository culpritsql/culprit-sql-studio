use super::*;
use culprit_core::telemetry::TelemetryRecord;
use culprit_evidence::analytical::test_support::{SuspectPageHistoryCase, suspect_page_history_evidence};

fn original(case: SuspectPageHistoryCase) -> GenericSection {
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
fn compact_history_retains_repaired_only_and_unknown_states_without_source_proof() {
    for case in [SuspectPageHistoryCase::RepairedOnly, SuspectPageHistoryCase::Denied] {
        let report = original(case);
        assert!(report.header.provenance.database.is_some());
        let shown = value(&report);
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
    history.header.provenance.taken_at = culprit_core::UtcInstant::parse(&scan.snapshot.taken_at).unwrap();
    history.header.provenance.scan_id = Some(scan.snapshot.id.clone());
    history.header.provenance.database = scan.snapshot.identity.clone();
    scan.sections = Some(vec![history.clone()]);
    let shown = crate::waits_view::render_fixture_report(&scan).unwrap();
    assert_eq!(shown[SECTION_ID], value(&history));
    SuspectPageHistoryCase::Active.assert_public_section(&shown[SECTION_ID], true);
}

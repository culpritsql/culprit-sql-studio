use crate::{Finding, SnapshotDraft, analysis::checks::context::CheckContext, source_id};
use culprit_model::finding::Actionability;
use culprit_model::workload::LoggedFailure;
use culprit_model::{
    Capability, Severity, UtcInstant,
    coverage::{SourceOutcome, SourceState},
};

fn snapshot(code: &str, last_at: Option<&str>) -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/sqlite-demo.json")).expect("SQLite fixture");
    snapshot.taken_at = "2026-10-20T12:00:00Z".into();
    snapshot.options = None;
    if !snapshot.server.capabilities.contains(&Capability::QueryLog) {
        snapshot.server.capabilities.push(Capability::QueryLog);
    }
    snapshot.sources.retain(|source| source.source != source_id::QUERY_LOG);
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(source_id::QUERY_LOG).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    snapshot.set_log_failures(vec![LoggedFailure {
        query_id: "affected-statement".into(),
        statement: "SELECT value FROM items WHERE id = ?".into(),
        code: code.into(),
        count: 1.0,
        first_at: last_at.map(|at| UtcInstant::parse(at).unwrap()),
        last_at: last_at.map(|at| UtcInstant::parse(at).unwrap()),
    }]);
    snapshot
}

fn logged_errors(snapshot: SnapshotDraft) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    report.findings.into_iter().filter(|finding| finding.check == "logged-errors").collect()
}

#[test]
fn native_allocation_failure_codes_identify_an_affected_operation_without_naming_a_memory_owner() {
    for code in ["SQLITE_NOMEM", "SQLITE_IOERR_NOMEM"] {
        let findings = logged_errors(snapshot(code, Some("2026-10-20T11:59:00Z")));
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.actionability, Actionability::NeedsAttention);
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.subject.name, "affected-statement");
        assert!(finding.summary.contains("required to complete this operation"));
        assert!(finding.summary.contains("does not identify the memory consumer"));
        assert!(finding.fix.as_ref().expect("bounded next investigation").sql.is_none());
    }
}

#[test]
fn an_old_undated_or_future_failure_is_retained_without_a_current_incident_claim() {
    for at in [None, Some("2026-10-01T08:00:00Z"), Some("2026-10-21T12:00:00Z")] {
        let findings = logged_errors(snapshot("SQLITE_NOMEM", at));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].actionability, Actionability::Information);
        assert_eq!(findings[0].severity, Severity::Low);
    }
    let mut empty = snapshot("SQLITE_NOMEM", None);
    empty.clear_log_failures();
    assert!(logged_errors(empty).is_empty());
}

#[test]
fn bound_file_diagnoses_reject_evidence_from_another_scan() {
    let source = snapshot("SQLITE_NOMEM", Some("2026-10-20T11:59:00Z"));
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&source.server.engine)).unwrap();
    let owner = roster.require(&source.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pair = source.checked_pair().unwrap();
    let scan =
        culprit_check_kit::Scan::open(pair.base(), owner, &contributions, crate::engines::builtin_analysis_policies())
            .unwrap();
    let context = CheckContext::new(crate::ResolvedSnapshot::resolve(&source, &roster).unwrap(), &scan).unwrap();
    let checks = super::bound(&context).unwrap();
    assert!(!checks.is_empty());
    assert!(checks.iter().all(|check| check.run(&scan).is_ok()));

    let mut other = source.clone();
    other.id.push_str("-other");
    let pair = other.checked_pair().unwrap();
    let scan =
        culprit_check_kit::Scan::open(pair.base(), owner, &contributions, crate::engines::builtin_analysis_policies())
            .unwrap();
    assert!(checks.iter().all(|check| check.run(&scan).is_err()));
}

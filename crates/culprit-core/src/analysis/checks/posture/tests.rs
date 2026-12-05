use crate::{CheckStatus, PostureSnapshot, SnapshotDraft as Snapshot};
use culprit_model::finding::Category;
use culprit_model::{Environment, Severity};

fn demo_mssql_snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap()
}

#[test]
fn unobserved_posture_marks_checks_insufficient_without_false_clean_verdicts() {
    let mut snap = demo_mssql_snapshot();
    snap.set_posture(None);
    let report = {
        let snapshot = snap;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };

    for check_id in [
        "public-endpoint",
        "unencrypted-connections",
        "password-auth-enabled",
        "audit-disabled",
        "backup-retention-short",
        "integrity-check-overdue",
    ] {
        assert!(!report.findings.iter().any(|f| f.check == check_id));
        let assessment = report.assessments.iter().find(|a| a.check == check_id).expect(check_id);
        assert_eq!(
            assessment.status,
            CheckStatus::InsufficientEvidence,
            "{check_id} must not claim Assessed when unobserved"
        );
    }
}

#[test]
fn posture_checks_emit_actionable_posture_findings_with_zero_db_time_share() {
    let mut snap = demo_mssql_snapshot();
    snap.environment = Environment::Production;
    snap.set_posture(Some(Box::new(PostureSnapshot {
        public_network_access: Some(true),
        private_endpoint_only: Some(false),
        tls_enforced: Some(false),
        min_tls_version: Some("1.0".into()),
        unencrypted_sessions: Some(4),
        password_auth_enabled: Some(true),
        auditing_enabled: Some(false),
        backup_retention_days: Some(0),
        last_full_backup_days: Some(12.0),
        last_integrity_check_days: Some(45.0),
        exported_log_types: None,
        coverage_notes: Vec::new(),
    })));

    let report = {
        let snapshot = snap;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let posture_findings: Vec<_> = report.findings.iter().filter(|f| f.category == Category::Posture).collect();
    assert_eq!(posture_findings.len(), 6);

    for f in &posture_findings {
        assert_eq!(f.impact.db_time_share, None, "{} must never claim a share of DB time", f.id);
        assert_eq!(f.impact.time_ms_per_day, None);
        assert!(f.fix.is_some(), "{} needs a fix", f.id);
        assert!(!f.verify.is_empty(), "{} needs a verification step", f.id);
    }

    let pub_ep = posture_findings.iter().find(|f| f.check == "public-endpoint").unwrap();
    assert_eq!(pub_ep.severity, Severity::High);
    let backup = posture_findings.iter().find(|f| f.check == "backup-retention-short").unwrap();
    assert_eq!(backup.severity, Severity::High);
    let integrity = posture_findings.iter().find(|f| f.check == "integrity-check-overdue").unwrap();
    assert_eq!(integrity.severity, Severity::High);
}

#[test]
fn measured_zero_and_missing_posture_remain_distinct_through_the_kit_adapter() {
    use crate::{Check, CheckEngines, EngineAccess};

    let mut snapshot = demo_mssql_snapshot();
    snapshot.environment = Environment::Production;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let access = EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    let plans = CheckEngines::Admitted(&roster).plans();
    let retention = super::backup_retention_short::BackupRetentionShortCheck;
    let tls = super::unencrypted_connections::UnencryptedConnectionsCheck;
    snapshot.set_posture(Some(Box::new(PostureSnapshot {
        unencrypted_sessions: Some(0),
        backup_retention_days: Some(0),
        ..Default::default()
    })));
    assert!(matches!(tls.evidence_in(&snapshot, access), crate::CheckEvidence::Available));
    assert!(tls.run_in(&snapshot, access, plans).is_empty());
    let findings = retention.run_in(&snapshot, access, plans);
    let [retention_finding] = findings.as_slice() else { panic!("expected one measured retention finding") };
    assert_eq!(retention_finding.severity, Severity::High);
    assert_eq!(retention_finding.metrics[0].value, 0.0);

    snapshot.set_posture(None);
    assert!(matches!(tls.evidence_in(&snapshot, access), crate::CheckEvidence::Insufficient(_)));
    assert!(tls.run_in(&snapshot, access, plans).is_empty());
    assert!(retention.run_in(&snapshot, access, plans).is_empty());
}

#[test]
fn posture_input_from_one_acquisition_cannot_answer_another() {
    use culprit_check_kit::{Contributions, Scan};

    let original = demo_mssql_snapshot();
    let another = original.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&original.server.engine)).unwrap();
    let owner = roster.require(&original.server.engine).unwrap();
    let original = original.checked_pair().unwrap();
    let another = another.checked_pair().unwrap();
    let slots = Contributions::default();
    let same = Scan::open(original.base(), owner, &slots).unwrap();
    let different = Scan::open(another.base(), owner, &slots).unwrap();
    let input = super::Bound::new(
        original.base(),
        super::Measurements { public_network_access: Some(true), ..Default::default() },
    );
    assert_eq!(input.get(&same).and_then(|measurements| measurements.public_network_access), Some(true));
    assert!(input.get(&different).is_none());
}

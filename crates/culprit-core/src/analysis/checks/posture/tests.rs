use crate::SnapshotDraft as Snapshot;
use culprit_model::finding::Category;
use culprit_model::{Environment, Severity};
use culprit_model::{check_evidence::CheckStatus, posture::PostureSnapshot};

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
        days_without_full_backup: None,
        last_integrity_check_days: Some(45.0),
        days_without_integrity_check: None,
        page_checksums: None,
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
fn measured_zero_and_missing_posture_remain_distinct_in_the_registered_pipeline() {
    let mut snapshot = demo_mssql_snapshot();
    snapshot.environment = Environment::Production;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let pipeline = crate::analysis::Pipeline::builtin();
    let slots = culprit_check_kit::Contributions::default();
    let run = |snapshot| pipeline.run_with_contributions(snapshot, &roster, owner, &slots).unwrap();
    let retained = |snapshot| {
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        culprit_protocol::assemble_report::<crate::synthesis_report::RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
            |input| pipeline.build(input),
        )
        .unwrap()
    };

    snapshot.set_posture(Some(Box::new(PostureSnapshot {
        unencrypted_sessions: Some(0),
        backup_retention_days: Some(0),
        ..Default::default()
    })));
    let live = run(snapshot.clone());
    let replay = retained(snapshot.clone());
    let posture_findings = |report: &crate::Report| {
        report
            .findings
            .iter()
            .filter(|finding| finding.category == Category::Posture)
            .map(|finding| serde_json::to_value(finding).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(posture_findings(&live), posture_findings(&replay));
    assert!(!live.findings.iter().any(|finding| finding.check == "unencrypted-connections"));
    let finding = live.findings.iter().find(|finding| finding.check == "backup-retention-short").unwrap();
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.metrics[0].value, 0.0);
    assert_eq!(
        live.assessments.iter().find(|assessment| assessment.check == "unencrypted-connections").unwrap().status,
        CheckStatus::Assessed
    );

    // A history without a usable full backup doesn't show that nobody ever took one.
    snapshot
        .set_posture(Some(Box::new(PostureSnapshot { days_without_full_backup: Some(30.0), ..Default::default() })));
    let unrecorded = run(snapshot.clone());
    let finding = unrecorded.findings.iter().find(|finding| finding.check == "backup-retention-short").unwrap();
    let said = format!("The server's backup history has no usable full backup of {}", snapshot.server.database);
    assert_eq!(finding.title, said);

    snapshot.set_posture(None);
    let absent = run(snapshot.clone());
    assert!(posture_findings(&absent).is_empty());
    assert!(posture_findings(&retained(snapshot)).is_empty());
    assert_eq!(
        absent.assessments.iter().find(|assessment| assessment.check == "unencrypted-connections").unwrap().status,
        CheckStatus::InsufficientEvidence
    );
}

#[test]
fn posture_input_from_one_acquisition_cannot_answer_another() {
    use culprit_check_kit::{Check as _, Contributions, Scan};
    use culprit_checks::posture::{PostureInput, public_endpoint};

    let original = demo_mssql_snapshot();
    let another = original.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&original.server.engine)).unwrap();
    let owner = roster.require(&original.server.engine).unwrap();
    let original = original.checked_pair().unwrap();
    let another = another.checked_pair().unwrap();
    let slots = Contributions::default();
    let same = Scan::open(original.base(), owner, &slots, crate::engines::builtin_analysis_policies()).unwrap();
    let different = Scan::open(another.base(), owner, &slots, crate::engines::builtin_analysis_policies()).unwrap();
    let observed = culprit_model::PostureSnapshot { public_network_access: Some(true), ..Default::default() };
    let input = PostureInput::bind(original.base(), Some(&observed));
    let bound = public_endpoint::bind(input);
    assert_eq!(bound.run(&same).unwrap().listed.len(), 1);
    assert!(bound.run(&different).is_err());
}

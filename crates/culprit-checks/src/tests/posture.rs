use culprit_check_kit::{
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
    test_support::{ScanFixture, assert_reports, findings_prepared, profile::PROFILE, run, severity},
};
use culprit_model::{Environment, PostureSnapshot, Severity};

use crate::posture::{self, PostureInput};

/// Run one posture check on what the server's control plane said.
macro_rules! posture {
    ($rule:ident, $environment:ident, $field:ident: $value:expr) => {{
        let fixture = ScanFixture::healthy().with(|fields| fields.environment = Environment::$environment).admit();
        let seen = PostureSnapshot { $field: Some($value), ..Default::default() };
        findings_prepared(&fixture, |fixture| {
            run(fixture, &posture::$rule::bind(PostureInput::bind(fixture.base(), Some(&seen))))
        })
    }};
}

#[test]
fn posture_checks_report() {
    assert_reports(
        "audit-disabled:orders",
        Severity::Medium,
        posture!(audit_disabled, Production, auditing_enabled: false),
    );
    assert_reports(
        "backup-retention-short:orders",
        Severity::Medium,
        posture!(backup_retention_short, Production, backup_retention_days: 6),
    );
    assert_reports(
        "integrity-check-overdue:orders",
        Severity::High,
        posture!(integrity_check_overdue, Production, last_integrity_check_days: 31.0),
    );
    assert_reports(
        "password-auth-enabled:orders",
        Severity::Medium,
        posture!(password_auth_enabled, Production, password_auth_enabled: true),
    );
    assert_reports(
        "public-endpoint:orders",
        Severity::High,
        posture!(public_endpoint, Production, public_network_access: true),
    );
    assert_reports(
        "unencrypted-connections:orders",
        Severity::High,
        posture!(unencrypted_connections, Production, tls_enforced: false),
    );
}

/// How to turn an audit log on differs by engine. One that names no way gets no advice, not another engine's.
#[test]
fn each_engine_says_how_it_audits() {
    static AUDITED: EngineAnalysisPolicy = EngineAnalysisPolicy {
        audit_log: Some(culprit_model::catalog_key!("check.audit_disabled.verify")),
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let fix = |owner| {
        let fixture = ScanFixture::healthy().admit().with_policies(AnalysisPolicies::new([owner]).unwrap());
        let seen = PostureSnapshot { auditing_enabled: Some(false), ..Default::default() };
        let found = findings_prepared(&fixture, |fixture| {
            run(fixture, &posture::audit_disabled::bind(PostureInput::bind(fixture.base(), Some(&seen))))
        });
        let [finding] = <[_; 1]>::try_from(found).unwrap();
        finding.fix.map(|fix| fix.summary)
    };
    static SILENT: EngineAnalysisPolicy = EngineAnalysisPolicy::default_for(PROFILE.id);
    assert_eq!(fix(&AUDITED), Some(culprit_model::t!("check.audit_disabled.verify")));
    assert_eq!(fix(&SILENT), None);
}

/// The database's age must not read as the time since a check.
#[test]
fn a_database_without_a_recorded_check_is_told_so() {
    let found = posture!(integrity_check_overdue, Production, days_without_integrity_check: 400.0);
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(finding.title, "No integrity check is recorded for orders");
    assert!(finding.summary.contains("which is 400 days old"), "{}", finding.summary);
    assert_eq!(finding.metrics[0].label, "Database age");
}

/// The server never says so by itself, so this is all that a person can read about it.
#[test]
fn pages_without_a_checksum_are_told_and_never_called_overdue() {
    assert!(posture!(integrity_check_overdue, Production, page_checksums: true).is_empty());
    let found = posture!(integrity_check_overdue, Production, page_checksums: false);
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(
        (finding.severity, finding.title.as_str()),
        (Severity::Low, "Nobody would notice a damaged page of orders")
    );
    assert!(finding.metrics.is_empty());
}

/// Each row is a rule's last value that is fine and the first that isn't, in production and in development.
#[test]
fn posture_is_graded_by_age_and_environment() {
    use Severity::{High, Low, Medium};

    macro_rules! graded {
        ($rule:ident, $field:ident: $value:expr) => {
            [posture!($rule, Production, $field: $value), posture!($rule, Development, $field: $value)]
                .map(severity)
        };
    }

    assert_eq!(graded!(audit_disabled, auditing_enabled: true), [None, None]);
    assert_eq!(graded!(audit_disabled, auditing_enabled: false), [Some(Medium), Some(Low)]);
    assert_eq!(graded!(password_auth_enabled, password_auth_enabled: false), [None, None]);
    assert_eq!(graded!(password_auth_enabled, password_auth_enabled: true), [Some(Medium), Some(Low)]);
    assert_eq!(graded!(public_endpoint, public_network_access: false), [None, None]);
    assert_eq!(graded!(public_endpoint, public_network_access: true), [Some(High), Some(Medium)]);
    assert_eq!(graded!(unencrypted_connections, tls_enforced: true), [None, None]);
    assert_eq!(graded!(unencrypted_connections, tls_enforced: false), [Some(High), Some(Medium)]);
    assert_eq!(graded!(unencrypted_connections, unencrypted_sessions: 0), [None, None]);
    assert_eq!(graded!(unencrypted_connections, unencrypted_sessions: 1), [Some(High), Some(High)]);
    assert_eq!(graded!(backup_retention_short, backup_retention_days: 7), [None, None]);
    assert_eq!(graded!(backup_retention_short, backup_retention_days: 6), [Some(Medium), None]);
    assert_eq!(graded!(backup_retention_short, backup_retention_days: 0), [Some(High), Some(Medium)]);
    assert_eq!(graded!(backup_retention_short, last_full_backup_days: 7.0), [None, None]);
    assert_eq!(graded!(backup_retention_short, last_full_backup_days: 14.0), [Some(Medium), Some(Medium)]);
    assert_eq!(graded!(backup_retention_short, last_full_backup_days: 14.1), [Some(High), Some(Medium)]);
    assert_eq!(graded!(backup_retention_short, days_without_full_backup: 7.0), [None, None]);
    // Without a record there may still be a backup.
    assert_eq!(graded!(backup_retention_short, days_without_full_backup: 900.0), [Some(Medium), Some(Medium)]);
    assert_eq!(graded!(integrity_check_overdue, last_integrity_check_days: 14.0), [None, None]);
    assert_eq!(graded!(integrity_check_overdue, last_integrity_check_days: 30.0), [Some(Medium), Some(Medium)]);
    assert_eq!(graded!(integrity_check_overdue, last_integrity_check_days: 30.1), [Some(High), Some(Medium)]);
    assert_eq!(graded!(integrity_check_overdue, days_without_integrity_check: 14.0), [None, None]);
    // A check may have run on a restored copy, which leaves no record here.
    assert_eq!(graded!(integrity_check_overdue, days_without_integrity_check: 900.0), [Some(Medium), Some(Medium)]);
}

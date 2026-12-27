use super::*;
use culprit_check_kit::test_support::ScanFixture;
use culprit_postgres_portable::PROFILE;

#[test]
fn the_freeze_backlog_score_needs_the_configured_threshold_until_age_itself_is_dangerous() {
    let risk = |age: &str, observed_limit| {
        let mut fixture = ScanFixture::of(&PROFILE).setting(crate::settings::DATABASE_FROZEN_XID_AGE, age);
        if observed_limit {
            fixture = fixture.setting("autovacuum_freeze_max_age", "200000000");
        }
        let scan = fixture.admit();
        let base = scan.base();
        decide(base, &Ages::of(base), None, &[]).map(|case| (case.severity, case.score))
    };
    assert_eq!(risk("499999999", true), None);
    assert_eq!(risk("500000000", false), Some((Severity::Low, 8.0)));
    assert_eq!(risk("500000000", true), Some((Severity::Medium, 35.0)));
    assert_eq!(risk("1200000000", false), Some((Severity::High, 70.0)));
}

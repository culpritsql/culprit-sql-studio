use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings, severity};
use culprit_model::{Severity, catalog::Setting, finding::Finding, waits::WaitStat};

use super::healthy;
use crate::{activity::waits::SYNC_STATS_WAIT, pressure_checks::sync_stats_refresh::SyncStatsRefreshDiagnosis};

/// Statements waited `wait_ms` for statistics to refresh, in `hours` of counters.
fn statistics_waits(wait_ms: f64, hours: Option<f64>, asynchronous: bool) -> Vec<Finding> {
    let fixture = healthy()
        .with(|fields| {
            fields.waits.push(WaitStat {
                category: None,
                wait_type: Some(SYNC_STATS_WAIT.into()),
                wait_ms: Some(wait_ms),
                tasks: None,
                mechanism: None,
            });
            fields.settings.push(Setting {
                name: "is_auto_update_stats_async_on".into(),
                value: u8::from(asynchronous).to_string(),
                default_value: None,
                scope: "database".into(),
            });
        })
        .pressure(|pressure| pressure.uptime_hours = hours)
        .admit();
    findings(&fixture, &SyncStatsRefreshDiagnosis::bind(fixture.origin()))
}

#[test]
fn pressure_checks_report() {
    let ten_days = Some(ScanFixture::WINDOW_HOURS);
    assert_reports("sync-stats-refresh:server", Severity::High, statistics_waits(14_400_000.0, ten_days, false));
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn pressure_checks_change_their_mind_at_the_stated_values() {
    use Severity::{High, Low, Medium};

    let ten_days = Some(ScanFixture::WINDOW_HOURS);
    assert_eq!(severity(statistics_waits(4_999.0, Some(1.0), true)), None);
    assert_eq!(severity(statistics_waits(5_000.0, Some(1.0), true)), Some(Low));
    assert_eq!(severity(statistics_waits(239_999.0, ten_days, true)), None);
    assert_eq!(severity(statistics_waits(240_000.0, ten_days, true)), Some(Low));
    assert_eq!(severity(statistics_waits(2_400_000.0, ten_days, true)), Some(Medium));
    assert_eq!(severity(statistics_waits(240_000.0, ten_days, false)), Some(Medium));
    assert_eq!(severity(statistics_waits(14_399_999.0, ten_days, false)), Some(Medium));
    assert_eq!(severity(statistics_waits(14_400_000.0, ten_days, false)), Some(High));
    for asynchronous in [true, false] {
        let undated = statistics_waits(14_400_000.0, None, asynchronous);
        assert_eq!(severity(undated), Some(Low), "any amount could be small over a period nobody knows");
    }
}

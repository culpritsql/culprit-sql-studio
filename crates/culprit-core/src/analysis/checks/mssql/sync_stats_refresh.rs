//! Register the SQL Server owner's sync stats refresh diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use crate::source_id;
use culprit_check_kit::Contributed;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_model::SnapshotBase;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};
use culprit_mssql::pressure_checks::sync_stats_refresh::SyncStatsRefreshDiagnosis;

const ID: &str = "sync-stats-refresh";

pub fn sync_stats_refresh_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.sync_stats_refresh.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_portable_roster::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.sync_stats_refresh.info.description"),
    })
}

check!(
    SyncStatsRefreshCheck: sync_stats_refresh_info,
    kit = run,
    evidence = &[Evidence::Observed(
        Observation::SyncStatsWaits,
        &[source_id::WAITS, culprit_model::coverage::sources::QUERY_WAITS],
    )],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> SyncStatsRefreshDiagnosis {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let (wait_hours, _) = crate::analysis::checks::pressure::waits_window(snapshot, access);
    let async_off = base
        .setting("is_auto_update_stats_async_on")
        .is_some_and(|setting| !crate::analysis::config::is_on(&setting.value));
    let input = culprit_mssql::pressure_checks::sync_stats_refresh::RefreshInput {
        query_positions: crate::analysis::portable::application_query_positions(source),
        wait_hours,
        async_off,
    };
    SyncStatsRefreshDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), input),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests {
    use super::{Scan, SyncStatsRefreshCheck, bind};
    use crate::{Pressure, SnapshotDraft as Snapshot, WaitStat};
    use culprit_model::{Severity, catalog::Setting};

    fn mssql_snapshot(wait_ms: f64, async_value: Option<&str>, uptime_hours: Option<f64>) -> Snapshot {
        let mut s: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        s.waits = vec![WaitStat {
            category: "Compilation".into(),
            wait_type: Some("WAIT_ON_SYNC_STATISTICS_REFRESH".into()),
            wait_ms: Some(wait_ms),
            tasks: Some(18.0),
            mechanism: None,
        }];
        s.settings.retain(|setting| setting.name != "is_auto_update_stats_async_on");
        if let Some(val) = async_value {
            s.settings.push(Setting {
                name: "is_auto_update_stats_async_on".into(),
                value: val.into(),
                default_value: None,
                scope: "database".into(),
            });
        }
        s.pressure.get_or_insert_with(Pressure::default).uptime_hours = uptime_hours;
        if let Some(w) = &mut s.workload {
            for q in &mut w.queries {
                q.waits.clear();
            }
        }
        s
    }

    #[test]
    fn sync_stats_refresh_stalls_recommend_async_auto_stats_when_off() {
        let snap = mssql_snapshot(120_000.0, Some("0"), Some(1.5));
        let findings = crate::analysis::checks::test_kit_run(&SyncStatsRefreshCheck, &snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].summary.contains("AUTO_UPDATE_STATISTICS_ASYNC"));
        assert!(
            crate::test_support::granted_fix(&snap, findings[0].fix.as_ref().unwrap())
                .unwrap()
                .contains("SET AUTO_UPDATE_STATISTICS_ASYNC ON;")
        );
    }

    #[test]
    fn refresh_waits_require_an_explicit_uncontested_disabled_setting_for_configuration_sql() {
        let cases = [None, Some("unknown"), Some(""), Some("1")];
        let no_change = |snapshot: &Snapshot| {
            let findings = crate::analysis::checks::test_kit_run(&SyncStatsRefreshCheck, snapshot);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].severity, Severity::Medium);
            assert!(findings[0].fix.as_ref().unwrap().sql.is_none());
            assert!(!findings[0].summary.contains(" is OFF"));
        };
        for value in cases {
            no_change(&mssql_snapshot(120_000.0, value, Some(1.5)));
        }
        let mut disputed = mssql_snapshot(120_000.0, Some("0"), Some(1.5));
        let mut conflict = disputed.settings.last().unwrap().clone();
        conflict.value = "1".into();
        disputed.settings.push(conflict);
        no_change(&disputed);
        disputed.settings.reverse();
        no_change(&disputed);
    }

    #[test]
    fn refresh_wait_evidence_cannot_be_reused_for_another_acquisition() {
        let snapshot = mssql_snapshot(120_000.0, Some("0"), Some(1.5));
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let check = bind(source, inputs.base());
        let supplied = culprit_check_kit::Contributions::default();
        assert_eq!(culprit_check_kit::Check::run(&check, &inputs.scan(&supplied).unwrap()).unwrap().len(), 1);
        let mut other = snapshot.clone();
        other.id.push_str("-other");
        let pair = other.checked_pair().unwrap();
        let scan = Scan::open(pair.base(), source.engine(), &supplied).unwrap();
        assert!(culprit_check_kit::Check::run(&check, &scan).is_err());
    }

    #[test]
    fn minor_historical_blips_over_long_uptime_do_not_false_flag() {
        let snap = mssql_snapshot(10_000.0, Some("0"), Some(720.0));
        assert!(crate::analysis::checks::test_kit_run(&SyncStatsRefreshCheck, &snap).is_empty());
    }
}

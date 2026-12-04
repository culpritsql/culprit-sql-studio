//! The `sync-stats-refresh` check: Queries stalling on `WAIT_ON_SYNC_STATISTICS_REFRESH` while SQL Server updates
//! outdated statistics synchronously during compilation (especially with `AUTO_UPDATE_STATISTICS_ASYNC = OFF`).

use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::checks::pressure::*;
use crate::evidence::{Observation, Requirement as Evidence};
use culprit_core::source_id;
use culprit_model::finding::QueryRef;

const SYNC_STATS_WAIT: &str = "WAIT_ON_SYNC_STATISTICS_REFRESH";
const MIN_TOTAL_WAIT_MS: f64 = 5_000.0;
const MIN_HOURLY_WAIT_MS: f64 = 1_000.0;
const HIGH_HOURLY_WAIT_MS: f64 = 60_000.0;

const ID: &str = "sync-stats-refresh";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        ID,
        Category::Configuration,
        &[],
        &[Requirement::Observed(|scan| !scan.base().fields().waits.is_empty())],
    )
});

kit::native_diagnosis!(
    SyncStatsRefreshCheck, case<'native> = SyncStatsCase<'native>, declaration = DECLARATION,
    decide = |input| sync_stats_cases(input.snapshot, input.access).into_iter().map(decision).collect(),
    verdict = verdict, word = words,
);

pub fn sync_stats_refresh_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.sync_stats_refresh.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.sync_stats_refresh.info.description"),
    }
}

check!(
    SyncStatsRefreshCheck: sync_stats_refresh_info,
    decide = sync_stats_cases, policy = admitted,
    render = sync_stats_finding,
    case<'s> = SyncStatsCase<'s>,
    evidence = &[Evidence::Observed(
        Observation::SyncStatsWaits,
        &[source_id::WAITS, source_id::QUERY_WAITS],
    )],
);

pub struct SyncStatsCase<'s> {
    database: &'s str,
    access: EngineAccess,
    wait_ms: f64,
    tasks: Option<f64>,
    async_off: bool,
    severity: Severity,
    queries: Vec<(&'s QueryStat, f64)>,
}

fn sync_stats_cases(snapshot: &Snapshot, access: EngineAccess) -> Vec<SyncStatsCase<'_>> {
    if access.id() != culprit_core::engine_ids::MSSQL {
        return Vec::new();
    }
    let db_wait: (f64, Option<f64>) = snapshot
        .waits
        .iter()
        .filter(|w| w.wait_type.as_deref() == Some(SYNC_STATS_WAIT))
        .filter_map(|w| w.measured_wait_ms().filter(|ms| *ms > 0.0).map(|ms| (w, ms)))
        .fold((0.0, None), |(ms, tasks), (w, wait_ms)| {
            let next_tasks = match (tasks, w.tasks.filter(|t| t.is_finite() && *t > 0.0)) {
                (Some(a), Some(b)) => Some(a + b),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            (ms + wait_ms, next_tasks)
        });

    let mut queries: Vec<(&QueryStat, f64)> = app_queries_in(snapshot, access)
        .filter_map(|q| {
            let ms: f64 = q
                .waits
                .iter()
                .filter(|w| w.wait_type.as_deref() == Some(SYNC_STATS_WAIT))
                .filter_map(|w| w.measured_wait_ms().filter(|ms| *ms > 0.0))
                .sum();
            (ms > 0.0).then_some((q, ms))
        })
        .collect();
    queries.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    let query_wait_ms: f64 = queries.iter().map(|(_, ms)| *ms).sum();
    queries.truncate(5);

    let wait_ms = db_wait.0.max(query_wait_ms);
    if wait_ms < MIN_TOTAL_WAIT_MS {
        return Vec::new();
    }
    let (hours, _) = waits_window(snapshot, access);
    if let Some(hours) = hours
        && wait_ms / hours < MIN_HOURLY_WAIT_MS
    {
        return Vec::new();
    }
    let async_off = snapshot.setting("is_auto_update_stats_async_on").is_some_and(|s| !crate::config::is_on(&s.value));
    let hourly = hours.map(|h| wait_ms / h);
    let severity = if async_off && hourly.is_some_and(|rate| rate >= HIGH_HOURLY_WAIT_MS) {
        Severity::High
    } else if async_off || hourly.is_some_and(|rate| rate >= MIN_HOURLY_WAIT_MS * 10.0) {
        Severity::Medium
    } else {
        Severity::Low
    };
    vec![SyncStatsCase {
        database: &snapshot.server.database,
        access,
        wait_ms,
        tasks: db_wait.1,
        async_off,
        severity,
        queries,
    }]
}

fn verdict(case: &SyncStatsCase<'_>) -> Verdict {
    let category = if case.async_off { Category::Configuration } else { Category::Queries };
    kit::verdict(category, case.severity, Confidence::High)
}

fn metrics(case: &SyncStatsCase<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = vec![kit::metric(key!("check.sync_stats_refresh.metric.wait_ms"), case.wait_ms, Unit::Ms)];
    if let Some(tasks) = case.tasks {
        metrics.push(kit::metric(key!("check.sync_stats_refresh.metric.tasks"), tasks, Unit::Count));
    }
    metrics
}

fn decision(case: SyncStatsCase<'_>) -> Decision<SyncStatsCase<'_>> {
    let database = case.database;
    let mut decided = kit::decision(case, "server", SubjectKind::Database, database);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.queries = decided
        .case
        .queries
        .iter()
        .map(|(query, _)| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect();
    decided
}

fn sync_stats_finding(_: &Snapshot, case: SyncStatsCase<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case), verdict, words)
}

fn words(case: &SyncStatsCase<'_>) -> Words {
    let mut f = Words {
        metric_labels: kit::metric_labels(&metrics(case)),
        query_notes: case.queries.iter().map(|(_, ms)| Some(format::duration(*ms))).collect(),
        ..Default::default()
    };
    let waited = format::duration(case.wait_ms);
    f.title = if case.async_off {
        t!("check.sync_stats_refresh.title.async_off", waited = &waited)
    } else {
        t!("check.sync_stats_refresh.title.async_on", waited = &waited)
    };
    f.summary = if case.async_off {
        t!("check.sync_stats_refresh.summary.async_off", waited = &waited)
    } else {
        t!("check.sync_stats_refresh.summary.async_on", waited = &waited)
    };
    f.impact_label = t!("check.sync_stats_refresh.impact", waited = &waited);
    let db = quote_in(case.access.profile().dialect(), case.database);
    f.fix = Some(if case.async_off {
        Fix {
            summary: t!("check.sync_stats_refresh.fix.async_off"),
            sql: Some(format!("ALTER DATABASE {db} SET AUTO_UPDATE_STATISTICS_ASYNC ON;")),
            cost: Some(t!("check.sync_stats_refresh.fix_cost")),
        }
    } else {
        Fix { summary: t!("check.sync_stats_refresh.fix.async_on"), sql: None, cost: None }
    });
    f.verify = vec![t!("check.sync_stats_refresh.verify")];
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{Setting, WaitStat};

    fn mssql_snapshot(wait_ms: f64, async_value: Option<&str>, uptime_hours: Option<f64>) -> Snapshot {
        let mut s: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        s.waits = vec![WaitStat {
            category: "Compilation".into(),
            wait_type: Some(SYNC_STATS_WAIT.into()),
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
        let findings = {
            let snapshot: &culprit_core::SnapshotDraft = &snap;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::Check::run_in(
                &SyncStatsRefreshCheck,
                snapshot,
                culprit_core::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].summary.contains("AUTO_UPDATE_STATISTICS_ASYNC"));
        assert!(
            findings[0].fix.as_ref().unwrap().sql.as_deref().unwrap().contains("SET AUTO_UPDATE_STATISTICS_ASYNC ON;")
        );
    }

    #[test]
    fn minor_historical_blips_over_long_uptime_do_not_false_flag() {
        let snap = mssql_snapshot(10_000.0, Some("0"), Some(720.0));
        assert!(sync_stats_cases(&snap, crate::signals::test_access(&snap)).is_empty());
    }
}

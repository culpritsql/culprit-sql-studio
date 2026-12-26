//! Interpret native synchronous statistics waits against their selected database and time window.

use crate::MssqlCheck;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use std::sync::LazyLock;

use culprit_check_kit::first_few;
use culprit_check_kit::wait_policy::DatabaseWaitWindow;
use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words,
    evidence::requirements::{Observation, Requirement},
};
use culprit_model::finding::{Category, Confidence, QueryRef, SubjectKind};
use culprit_model::workload::QueryStat;
use culprit_model::{Fix, Result, SectionProvenance, Severity, Unit, format, key, t};

use crate::activity::waits::SYNC_STATS_WAIT;
const MIN_TOTAL_WAIT_MS: f64 = 5_000.0;
const MIN_HOURLY_WAIT_MS: f64 = 1_000.0;
const HIGH_HOURLY_WAIT_MS: f64 = 60_000.0;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    super::declaration(
        MssqlCheck::SyncStatsRefresh,
        Category::Configuration,
        Responsibility::ItsSubject,
        &[Requirement::Observed(
            Observation::SyncStatsWaits,
            &[culprit_model::coverage::sources::WAITS, culprit_model::coverage::sources::QUERY_WAITS],
        )],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.sync_stats_refresh.info.title"),
            description: culprit_model::t!("check.sync_stats_refresh.info.description"),
        },
    )
});

pub struct SyncStatsRefreshDiagnosis {
    origin: SectionProvenance,
}

impl SyncStatsRefreshDiagnosis {
    pub fn bind(origin: SectionProvenance) -> Self {
        Self { origin }
    }
}

impl Diagnosis for SyncStatsRefreshDiagnosis {
    type Case<'s> = SyncStatsCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<SyncStatsCase<'s>>>> {
        scan.require_origin(&self.origin)?;
        Ok(sync_stats_case(scan).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &SyncStatsCase<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &SyncStatsCase<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(SyncStatsRefreshDiagnosis);

pub struct SyncStatsCase<'s> {
    database: &'s str,
    wait_ms: f64,
    tasks: Option<f64>,
    async_off: bool,
    severity: Severity,
    queries: Vec<(&'s QueryStat, f64)>,
}

fn sync_stats_case<'s>(scan: &Scan<'s>) -> Option<SyncStatsCase<'s>> {
    let snapshot = scan.base().fields();
    let db_wait: (f64, Option<f64>) = snapshot
        .waits
        .iter()
        .filter(|w| w.wait_type.as_deref() == Some(SYNC_STATS_WAIT))
        .filter_map(|w| w.wait_ms.filter(|ms| ms.is_finite() && *ms > 0.0).map(|ms| (w, ms)))
        .fold((0.0, None), |(ms, tasks), (w, wait_ms)| {
            let next_tasks = match (tasks, w.tasks.filter(|t| t.is_finite() && *t > 0.0)) {
                (Some(a), Some(b)) => Some(a + b),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            (ms + wait_ms, next_tasks)
        });

    let mut queries: Vec<_> = scan
        .application_queries()
        .filter_map(|(_, q)| {
            let ms: f64 = q
                .waits
                .iter()
                .filter(|w| w.wait_type.as_deref() == Some(SYNC_STATS_WAIT))
                .filter_map(|w| w.wait_ms.filter(|ms| ms.is_finite() && *ms > 0.0))
                .sum();
            (ms > 0.0).then_some((q, ms))
        })
        .collect();
    queries.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    let query_wait_ms: f64 = queries.iter().map(|(_, ms)| *ms).sum();

    let wait_ms = db_wait.0.max(query_wait_ms);
    if wait_ms < MIN_TOTAL_WAIT_MS {
        return None;
    }
    let counted = crate::resources::scan_pressure::signals::wait_hours(scan);
    let hours = DatabaseWaitWindow::for_scan(scan, counted).hours();
    if let Some(hours) = hours
        && wait_ms / hours < MIN_HOURLY_WAIT_MS
    {
        return None;
    }
    let async_off = crate::catalog::settings::SettingsCatalog::Database
        .switch(&snapshot.settings, "is_auto_update_stats_async_on")
        == Some(false);
    let severity = match hours.map(|hours| wait_ms / hours) {
        Some(hourly) if async_off && hourly >= HIGH_HOURLY_WAIT_MS => Severity::High,
        Some(hourly) if async_off || hourly >= MIN_HOURLY_WAIT_MS * 10.0 => Severity::Medium,
        // Over a period nobody knows, any amount could be small.
        _ => Severity::Low,
    };
    Some(SyncStatsCase {
        database: &snapshot.server.database,
        wait_ms,
        tasks: db_wait.1,
        async_off,
        severity,
        queries: first_few(5, queries),
    })
}

fn verdict(case: &SyncStatsCase<'_>) -> Verdict {
    let category = if case.async_off { Category::Configuration } else { Category::Queries };
    super::verdict(category, case.severity, Confidence::High)
}

fn metrics(case: &SyncStatsCase<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = vec![super::metric(key!("check.sync_stats_refresh.metric.wait_ms"), case.wait_ms, Unit::Ms)];
    if let Some(tasks) = case.tasks {
        metrics.push(super::metric(key!("check.sync_stats_refresh.metric.tasks"), tasks, Unit::Count));
    }
    metrics
}

fn decision(case: SyncStatsCase<'_>) -> Decision<SyncStatsCase<'_>> {
    let database = case.database;
    let mut decided = super::decision(case, "server", SubjectKind::Database, database);
    decided.facts.cause = Some(culprit_model::finding::FindingCause::SynchronousStatisticsRefresh);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.queries = decided
        .case
        .queries
        .iter()
        .map(|(query, _)| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect();
    decided
}

fn words(case: &SyncStatsCase<'_>) -> Words {
    let mut f = Words {
        metric_labels: super::metric_labels(&metrics(case)),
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
    f.fix = Some(if case.async_off {
        Fix {
            summary: t!("check.sync_stats_refresh.fix.async_off"),
            sql: Some(crate::config_check::database_option(
                case.database,
                culprit_mssql_portable::advice_fragments::SET_AUTO_UPDATE_STATS_ASYNC,
            )),
            cost: Some(t!("check.sync_stats_refresh.fix_cost")),
        }
    } else {
        Fix { summary: t!("check.sync_stats_refresh.fix.async_on"), sql: None, cost: None }
    });
    f.verify = vec![t!("check.sync_stats_refresh.verify")];
    f
}

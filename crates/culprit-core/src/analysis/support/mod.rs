mod handles;
pub(crate) mod mssql;
// bridge(core-cut): removed by the Core re-export sweep
pub(crate) use culprit_model::coverage as source_coverage;
pub(crate) use mssql::request_memory;
#[cfg(test)]
pub(crate) mod tests;

use crate::i18n::Message;
pub use culprit_check_kit::predicate_columns::predicate_columns;
pub use handles::{
    Handle, app_queries_in, first_verb, is_monitoring_query_in, is_monitoring_text, main_statement, mentions_word,
    names_table, query_handle, query_handle_of, statement_handle, statement_handle_of, write_target_in,
    writes_table_in,
};
pub(crate) use handles::{
    app_queries_with_profile, check_monitoring_query, check_queries_touching, check_query_plan,
    is_monitoring_query_for_check, statistics_maintenance_table, write_targets_with,
};

use crate::{Finding, FindingFacts, IndexStat, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::finding::{Category, Confidence, Impact, Subject};
#[cfg(test)]
use culprit_model::finding::{DashboardSignalSlot, ElapsedTimeExplanation, FindingRole};
#[cfg(test)]
use culprit_model::format;
#[cfg(test)]
use culprit_model::key;
use culprit_model::{EngineId, Severity};

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::evidence::{severity_for_recent_time, severity_for_share};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::index_findings::{index_name, lower_set, qualified_in, score_for_share, subject};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::lock_advice::LockHolder;
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::settings::{
    days_between, parse_epoch_seconds, per_day_is_measured, setting_change as setting_change_in,
};
// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::workload_finding::{QueryImpact, query_refs, window_phrase};
// bridge(core-cut): removed by the Core re-export sweep
pub use crate::SettingChange;

#[cfg(test)]
pub fn finding(check: &str, key: &str, category: Category, subject: Subject) -> Finding {
    let refine_role = match check {
        culprit_checks::heavy_query::ID => Some(FindingRole::HeavyQuery),
        culprit_mssql::workload_advice::plan_regression::ID => Some(FindingRole::PlanRegression),
        culprit_mssql::workload_advice::tuning::ID => Some(FindingRole::TuningAdvice),
        "parameter-sensitive" => Some(FindingRole::ParameterSensitive),
        "filtered-scan" => Some(FindingRole::FilteredScan),
        "missing-index" => Some(FindingRole::MissingIndex),
        "unindexed-fk" => Some(FindingRole::UnindexedForeignKey),
        "regression" => Some(FindingRole::Regression),
        "stale-stats" => Some(FindingRole::StaleStats),
        _ => None,
    };
    let signal_slot = match check {
        "failing-query" => Some(DashboardSignalSlot::FailingQuery),
        "deadlocks" => Some(DashboardSignalSlot::Deadlocks),
        "multixact-age" => Some(DashboardSignalSlot::OperationalHealth),
        _ => None,
    };
    let explains_elapsed_time = match check {
        culprit_mssql::workload_advice::plan_regression::ID
        | culprit_mssql::workload_advice::tuning::ID
        | "scan-heavy"
        | "filtered-scan"
        | "missing-index"
        | "unindexed-fk"
        | "parameter-sensitive"
        | "regression"
        | "large-rows"
        | "query-family" => Some(ElapsedTimeExplanation::Direct),
        _ => None,
    };
    let check = crate::CheckId::parse(check).expect("declared check ID");
    finding_with_facts(
        &check,
        key,
        category,
        subject,
        culprit_model::finding::FindingFacts { refine_role, signal_slot, explains_elapsed_time, ..Default::default() },
    )
}

pub(crate) fn finding_with_facts(
    check: &crate::CheckId,
    key: &str,
    category: Category,
    subject: Subject,
    facts: culprit_model::finding::FindingFacts,
) -> Finding {
    let id = crate::FindingId::new(check, key).expect("bounded finding subject key");
    Finding {
        base: culprit_model::finding::Finding {
            id,
            check: check.clone(),
            category,
            severity: Severity::Low,
            actionability: Default::default(),
            confidence: Confidence::Medium,
            title: String::new(),
            summary: String::new(),
            subject,
            impact: Impact::default(),
            metrics: Vec::new(),
            queries: Vec::new(),
            fix: None,
            verify: Vec::new(),
            verification_basis: Default::default(),
            caveats: Vec::new(),
            last_seen: None,
            inactive: false,
            facts: FindingFacts { base: facts, ..Default::default() },
        },
    }
}

pub fn severity_for_time(snapshot: &Snapshot, time_ms: f64, share: f64) -> Severity {
    culprit_check_kit::workload_finding::severity_for_time(snapshot.workload.as_ref(), time_ms, share)
}

pub fn severity_for_time_of(snapshot: &Snapshot, queries: &[&QueryStat], time_ms: f64, share: f64) -> Severity {
    culprit_check_kit::workload_finding::severity_for_time_of(snapshot.workload.as_ref(), queries, time_ms, share)
}

pub fn severity_for_share_of(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    culprit_check_kit::workload_finding::severity_for_share_of(snapshot.workload.as_ref(), queries, share)
}

pub fn severity_for_impact(snapshot: &Snapshot, queries: &[&QueryStat], impact: &QueryImpact) -> Severity {
    culprit_check_kit::workload_finding::severity_for_impact(snapshot.workload.as_ref(), queries, impact)
}

pub fn severity_for_statement_share(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    snapshot.workload.as_ref().map_or_else(
        || severity_for_share_of(snapshot, queries, share),
        |workload| culprit_check_kit::workload_finding::severity_for_statement_share(workload, queries, share),
    )
}

pub fn amount_severity_of(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    culprit_check_kit::workload_finding::amount_severity_of(snapshot.workload.as_ref(), queries, share)
}

pub fn burst_hours(snapshot: &Snapshot, q: &QueryStat, hours: f64) -> f64 {
    culprit_check_kit::workload_finding::burst_hours(snapshot.workload.as_ref(), q, hours)
}

pub fn base_score(severity: Severity) -> f64 {
    culprit_check_kit::severity_score(severity)
}

pub fn query_impact(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<QueryImpact> {
    culprit_check_kit::workload_finding::query_impact(snapshot.workload.as_ref()?, queries)
}

pub(crate) fn index_work_is_material(snapshot: &Snapshot, queries: &[&QueryStat]) -> bool {
    culprit_check_kit::workload_finding::index_work_is_material(
        snapshot.workload.as_ref(),
        snapshot.workload_absence_problem().is_none(),
        queries,
    )
}

pub(crate) fn query_cost_context(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<String> {
    culprit_check_kit::workload_finding::query_cost_context(snapshot.workload.as_ref(), queries)
}

#[cfg(test)]
pub fn apply_query_impact(f: &mut Finding, impact: &QueryImpact) {
    f.impact.db_time_share = Some(impact.share);
    f.impact.time_ms_per_day = impact.per_day_ms;
    f.impact.score = score_for_share(impact.share);
    f.impact.set_keyed_label(key!("support.impact.share"), format::database_time_share(impact.share));
}

// Cut 5: moves to culprit-mssql.
/// Coverage established before redaction stays attached to the statement that supplied it.
pub(crate) fn fits_index_filter(index: &IndexStat, asking: &[&QueryStat]) -> bool {
    let Some(filter) = index.filter.as_deref() else {
        return true;
    };
    if let Some(facts) = &index.filter_facts {
        return !asking.is_empty() && asking.iter().all(|q| facts.matching_queries.contains(&q.id));
    }
    !asking.is_empty() && asking.iter().all(|q| culprit_mssql::index_filter::matches(&index.table, filter, &q.text))
}

pub(crate) fn writes_per_day(snapshot: &Snapshot, schema: &str, table: &str) -> Option<f64> {
    let base = snapshot.indexes_on(schema, table).find(|i| i.is_clustered || i.is_primary_key).and_then(|i| i.writes);
    let row_writes = snapshot
        .table(schema, table)
        .and_then(|t| Some(t.inserts? + t.updates.unwrap_or(0.0) + t.deletes.unwrap_or(0.0)));
    culprit_check_kit::index_findings::table_writes_per_day(
        base,
        row_writes,
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
    )
}

// Cut 5: moves to culprit-mssql.
pub(crate) use culprit_mssql::included_columns::LargeIncludes;

// Cut 5: moves to culprit-mssql.
/// Keep the existing observation and its table's stored allocation together.
pub(crate) fn large_includes_in(
    snapshot: &Snapshot,
    engine: EngineId,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<LargeIncludes> {
    if engine != crate::engine_ids::MSSQL {
        return None;
    }
    let apart = snapshot.table(schema, table).and_then(|table| match (table.lob_bytes, table.overflow_bytes) {
        (None, None) => None,
        (lob, overflow) => Some(lob.unwrap_or(0.0) + overflow.unwrap_or(0.0)),
    });
    culprit_mssql::included_columns::assess(&snapshot.columns, schema, table, include, apart)
}

// Cut 5: moves to culprit-mssql.
/// [`large_includes_in`], and the sentence that says what was left out.
pub(crate) fn drop_large_includes(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<String> {
    drop_large_includes_in(snapshot, snapshot.server.engine.clone(), schema, table, include)
}

// Cut 5: moves to culprit-mssql.
pub(crate) fn drop_large_includes_in(
    snapshot: &Snapshot,
    id: EngineId,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<String> {
    large_includes_in(snapshot, id, schema, table, include).map(|l| l.note(schema, table))
}

pub fn supports_online_index_in(snapshot: &Snapshot, profile: &crate::Profile) -> bool {
    culprit_check_kit::index_findings::supports_online_index_in(&snapshot.server, profile)
}

/// Create an index that holds only the rows `filter` keeps.
pub fn create_filtered_index_sql_in(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    keys: &[String],
    include: &[String],
    filter: &str,
    profile: &crate::Profile,
) -> Option<String> {
    let kind = snapshot.table(schema, table).and_then(|t| t.kind.as_deref());
    culprit_check_kit::index_findings::create_filtered_index_sql_in(
        &snapshot.server,
        kind,
        schema,
        table,
        keys,
        include,
        filter,
        profile,
    )
}

pub(crate) fn create_statement_index_sql_in(
    snapshot: &Snapshot,
    table: &crate::TableStat,
    token: &str,
    columns: &[String],
    keys: &[&str],
    profile: &crate::Profile,
) -> Option<String> {
    culprit_check_kit::index_findings::create_statement_index_sql_in(
        &snapshot.server,
        &table.schema,
        &table.name,
        table.kind.as_deref(),
        token,
        columns,
        keys,
        profile,
    )
}

pub fn drop_index_for_snapshot_in(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    index: &str,
    profile: &crate::Profile,
) -> String {
    let kind = snapshot.table(schema, table).and_then(|t| t.kind.as_deref());
    culprit_check_kit::index_findings::drop_index_for_table_in(kind, schema, table, index, profile)
}

pub fn counter_days(snapshot: &Snapshot) -> Option<f64> {
    culprit_check_kit::settings::counter_days(snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours))
}

pub fn how_many_in(snapshot: &Snapshot, total: f64, days: f64, noun: &str, engine: crate::EngineAccess) -> String {
    culprit_check_kit::settings::how_many(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        total,
        days,
        noun,
        engine.profile(),
    )
}

pub fn counters_measure_a_day_in(snapshot: &Snapshot, days: f64, profile: &crate::Profile) -> bool {
    culprit_check_kit::settings::counters_measure_a_day(&snapshot.server, snapshot.workload.as_ref(), days, profile)
}

#[cfg(test)]
pub fn counters_may_be_reset(snapshot: &Snapshot) -> bool {
    counters_may_be_reset_in(snapshot, {
        let engine_id = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub fn counters_may_be_reset_in(snapshot: &Snapshot, profile: &crate::Profile) -> bool {
    culprit_check_kit::settings::statement_counters_may_have_reset(
        &snapshot.server,
        snapshot.workload.as_ref(),
        profile,
    )
}

#[cfg(test)]
fn watched_days(snapshot: &Snapshot) -> Option<f64> {
    watched_days_in(snapshot, {
        let engine_id = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub fn watched_days_in(snapshot: &Snapshot, profile: &crate::Profile) -> Option<f64> {
    culprit_check_kit::settings::watched_days(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        &snapshot.sources,
        crate::source_id::DOCDB_INDEX_USAGE,
        snapshot.indexes.iter().filter(|i| i.reads.is_some()).map(|i| i.counters_since.as_deref()),
        profile,
    )
}

pub fn since_phrase_in(snapshot: &Snapshot, engine: crate::EngineAccess) -> String {
    culprit_check_kit::settings::since_phrase(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        engine.profile(),
    )
}

#[cfg(test)]
pub fn runs_phrase(snapshot: &Snapshot, executions: f64) -> String {
    culprit_check_kit::workload_finding::runs_phrase(snapshot.workload.as_ref(), executions)
}

#[cfg(test)]
pub fn statement_runs(snapshot: &Snapshot, q: &QueryStat) -> (String, String) {
    culprit_check_kit::workload_finding::statement_runs(snapshot.workload.as_ref(), q)
}

#[cfg(test)]
pub fn runs_of(snapshot: &Snapshot, q: &QueryStat) -> String {
    culprit_check_kit::workload_finding::runs_of(snapshot.workload.as_ref(), q)
}

#[cfg(test)]
pub fn runs_of_all(snapshot: &Snapshot, queries: &[&QueryStat]) -> String {
    culprit_check_kit::workload_finding::runs_of_all(snapshot.workload.as_ref(), queries)
}

#[cfg(test)]
pub fn scans_sentence(snapshot: &Snapshot, q: &QueryStat, of: &str) -> Option<String> {
    culprit_check_kit::workload_finding::scans_sentence(snapshot.workload.as_ref(), q, of)
}

pub(crate) fn top_findings_cost<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a Finding>,
) -> Option<String> {
    culprit_check_kit::workload_finding::top_findings_cost(
        snapshot.workload.as_ref(),
        findings.into_iter().map(|f| &f.base),
    )
}

pub(crate) fn top_findings_cost_message<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a Finding>,
) -> Option<Message> {
    culprit_check_kit::workload_finding::top_findings_cost_message(
        snapshot.workload.as_ref(),
        findings.into_iter().map(|f| &f.base),
    )
}

pub fn top_findings_share<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Option<f64> {
    culprit_check_kit::workload_finding::top_findings_share(
        snapshot.workload.as_ref(),
        findings.into_iter().map(|f| &f.base),
    )
}

pub fn top_findings_scans_message<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Option<Message> {
    culprit_check_kit::workload_finding::top_findings_scans_message(
        snapshot.workload.as_ref(),
        findings.into_iter().map(|f| &f.base),
    )
}

pub(crate) fn summary_window_with(
    snapshot: &Snapshot,
    profile: impl FnOnce() -> &'static crate::Profile,
) -> Option<Message> {
    culprit_check_kit::workload_finding::summary_window_with(
        snapshot.workload.as_ref(),
        snapshot.options.as_ref(),
        profile,
    )
}

pub fn rate_per_day(snapshot: &Snapshot, value: f64) -> Option<f64> {
    snapshot.workload.as_ref()?.rate_per_day(value)
}

pub fn counter_days_for_rate(snapshot: &Snapshot) -> Option<f64> {
    culprit_check_kit::settings::counter_days_for_rate(snapshot.pressure.as_ref().and_then(|p| p.uptime_hours))
}

pub fn counter_rate_per_day(snapshot: &Snapshot, total: f64) -> Option<f64> {
    culprit_check_kit::settings::counter_rate_per_day(snapshot.pressure.as_ref().and_then(|p| p.uptime_hours), total)
}

pub fn counter_days_since(snapshot: &Snapshot, reset: &crate::ResetMarker) -> Option<f64> {
    culprit_check_kit::settings::counter_days_since(reset, &snapshot.taken_at)
}

pub fn counter_rate_per_day_since(snapshot: &Snapshot, total: f64, reset: &crate::ResetMarker) -> Option<f64> {
    culprit_check_kit::settings::counter_rate_per_day_since(total, reset, &snapshot.taken_at)
}

#[cfg(test)]
fn setting_change(server: &crate::ServerInfo, name: &str, value: &str) -> SettingChange {
    setting_change_in(server, name, value, {
        let engine_id = server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

#[cfg(test)]
fn log_next_waits(snapshot: &Snapshot, slow_ms: Option<f64>) -> LockHolder {
    let engine = &snapshot.server.engine;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(engine)).unwrap();
    let owner = roster.require(engine).unwrap();
    log_next_waits_in(snapshot, slow_ms, owner.spec())
}

#[cfg(test)]
pub fn log_next_waits_in(snapshot: &Snapshot, slower_than: Option<f64>, profile: &crate::Profile) -> LockHolder {
    log_lock_waits(&snapshot.server, &snapshot.settings, slower_than, profile)
}

// Cut 5: moves to engine knowledge dispatch (Postgres / MySQL lock capture).
pub(crate) fn log_lock_waits(
    server: &crate::ServerInfo,
    settings: &[culprit_model::catalog::Setting],
    slower_than: Option<f64>,
    profile: &crate::Profile,
) -> LockHolder {
    use crate::engines::LockCapture;
    match profile.lock_history(profile.server_policy(server)).capture {
        LockCapture::Existing(message) => LockHolder { lead: crate::i18n::t(message, &[]), sql: None },
        LockCapture::LogLockWaits => {
            culprit_postgres_knowledge::lock_capture::log_next_waits(server, settings, slower_than, profile)
        }
        LockCapture::SlowQueryLog => {
            culprit_mysql_knowledge::lock_capture::log_next_waits(server, settings, slower_than, profile)
        }
    }
}

fn lock_advice(snapshot: &Snapshot, query: &QueryStat, waits: Option<f64>) -> culprit_check_kit::evidence::LockAdvice {
    culprit_check_kit::evidence::lock_advice(
        snapshot.workload.as_ref(),
        query,
        snapshot.workload_absence_problem().is_none(),
        waits,
    )
}

pub fn find_lock_holder_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    waits: Option<f64>,
    profile: &crate::Profile,
) -> LockHolder {
    culprit_check_kit::lock_advice::words(
        lock_advice(snapshot, q, waits),
        &snapshot.server,
        &snapshot.settings,
        profile,
        snapshot.workload.as_ref(),
        q,
        waits,
        log_lock_waits,
    )
}

// Cut 5: moves to culprit-mssql.
/// A statistic a plan was compiled with, as SQL Server's plan XML names it (its `StatisticsInfo`, kept in the plan's raw
/// XML; the parser keeps nothing else of it): unquoted names.
pub struct PlanStatistic {
    pub schema: String,
    pub table: String,
    pub name: String,
}

// Cut 5: moves to culprit-mssql.
/// The statistics `plan` was compiled with ([`PlanStatistic`]): none for a plan without raw XML, or another engine's.
pub fn plan_statistics(plan: &crate::Plan) -> Vec<PlanStatistic> {
    let Some(raw) = plan.raw.as_deref() else { return Vec::new() };
    let attr = |tag: &str, key: &str| -> Option<String> {
        let at = tag.find(&format!(" {key}=\""))? + key.len() + 3;
        Some(tag[at..].split('"').next()?.trim_matches(['[', ']']).to_string())
    };
    raw.split("<StatisticsInfo ")
        .skip(1)
        .filter_map(|rest| {
            let tag = format!(" {}", rest.split('>').next()?);
            Some(PlanStatistic {
                schema: attr(&tag, "Schema")?,
                table: attr(&tag, "Table")?,
                name: attr(&tag, "Statistics")?,
            })
        })
        .collect()
}

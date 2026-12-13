mod handles;
pub(crate) mod mssql;
pub(crate) use culprit_model::coverage as source_coverage;
pub(crate) use mssql::request_memory;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use culprit_check_kit::statement_handle::write_targets_with;
pub use handles::{
    app_queries_in, is_monitoring_query_in, is_monitoring_text, query_handle, query_handle_of, statement_handle,
    statement_handle_of,
};
pub(crate) use handles::{
    app_queries_with_profile, check_monitoring_query, check_queries_touching, check_query_plan, indexed_app_queries,
    is_monitoring_query_for_check, table_target,
};

#[cfg(test)]
use crate::FindingFacts;
use crate::{Finding, IndexStat, QueryStat, SnapshotDraft as Snapshot};
#[cfg(test)]
pub(crate) use culprit_check_kit::index_findings::subject;
#[cfg(test)]
use culprit_model::finding::{
    Category, Confidence, DashboardSignalSlot, ElapsedTimeExplanation, FindingRole, Impact, Subject,
};
#[cfg(test)]
use culprit_model::format;
#[cfg(test)]
use culprit_model::key;
use culprit_model::{EngineId, Severity};

use culprit_check_kit::{lock_advice::LockHolder, workload_finding::QueryImpact};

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
    let check = culprit_model::CheckId::parse(check).expect("declared check ID");
    let id = culprit_model::FindingId::new(&check, key).expect("bounded finding subject key");
    let facts =
        culprit_model::finding::FindingFacts { refine_role, signal_slot, explains_elapsed_time, ..Default::default() };
    Finding {
        base: culprit_model::finding::Finding {
            id,
            check,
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

#[cfg(test)]
pub fn apply_query_impact(f: &mut Finding, impact: &QueryImpact) {
    f.impact.db_time_share = Some(impact.share);
    f.impact.time_ms_per_day = impact.per_day_ms;
    f.impact.score = culprit_check_kit::index_findings::score_for_share(impact.share);
    f.impact.set_keyed_label(key!("support.impact.share"), format::database_time_share(impact.share));
}

/// Coverage established before redaction stays attached to the statement that supplied it.
/// Carry predicate proof and display text separately. Retained equalities always take precedence.
pub(crate) fn index_filter_evidence(
    grammar: &culprit_model::GrammarProfile,
    index: &IndexStat,
    asking: &[&QueryStat],
) -> culprit_check_kit::index_remedy::FilterEvidence {
    use culprit_check_kit::index_filter::{captured_equalities, readable_filter};
    use culprit_check_kit::index_remedy::{FilterEvidence, FilterPredicate};

    let fixed_columns = captured_equalities(index.filter_facts.as_ref(), index.filter.as_deref())
        .unwrap_or_default()
        .into_iter()
        .map(|(column, _)| column)
        .collect();
    let predicate = index.filter.as_deref().map(|filter| FilterPredicate {
        applies: fits_index_filter(grammar, index, asking),
        description: readable_filter(filter),
    });
    FilterEvidence { predicate, fixed_columns }
}

pub(crate) fn fits_index_filter(
    grammar: &culprit_model::GrammarProfile,
    index: &IndexStat,
    asking: &[&QueryStat],
) -> bool {
    let queries: Vec<(&str, &str)> = asking.iter().map(|q| (q.id.as_str(), q.text.as_str())).collect();
    culprit_check_kit::index_filter::fits_index_filter_parts(
        grammar,
        &index.table,
        index.filter.as_deref(),
        index.filter_facts.as_ref(),
        &queries,
    )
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

use culprit_mssql::included_columns::LargeIncludes;

/// Keep the existing observation and its table's stored allocation together.
pub(crate) fn large_includes_in(
    snapshot: &Snapshot,
    engine: EngineId,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<LargeIncludes> {
    let table_row = snapshot.table(schema, table);
    culprit_mssql::included_columns::assess_for_engine(
        &engine,
        &snapshot.columns,
        table_row.and_then(|t| t.lob_bytes),
        table_row.and_then(|t| t.overflow_bytes),
        schema,
        table,
        include,
    )
}

/// [`large_includes_in`], and the sentence that says what was left out.
pub(crate) fn drop_large_includes(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<String> {
    drop_large_includes_in(snapshot, snapshot.server.engine.clone(), schema, table, include)
}

pub(crate) fn drop_large_includes_in(
    snapshot: &Snapshot,
    id: EngineId,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<String> {
    large_includes_in(snapshot, id, schema, table, include).map(|l| l.note(schema, table))
}

pub fn supports_online_index_in(snapshot: &Snapshot, profile: &culprit_model::Profile) -> bool {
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
    profile: &culprit_model::Profile,
) -> Option<culprit_model::AdviceSql> {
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

pub fn drop_index_for_snapshot_in(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    index: &str,
    profile: &culprit_model::Profile,
) -> Option<culprit_model::AdviceSql> {
    let kind = snapshot.table(schema, table).and_then(|t| t.kind.as_deref());
    culprit_check_kit::index_findings::drop_index_for_table_in(kind, schema, table, index, profile)
}

pub fn counter_days(snapshot: &Snapshot) -> Option<f64> {
    culprit_check_kit::settings::counter_days(snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours))
}

pub fn how_many_in(
    snapshot: &Snapshot,
    total: f64,
    days: f64,
    noun: &str,
    engine: culprit_model::engine_access::EngineAccess,
) -> String {
    let per_day = counters_measure_a_day_in(snapshot, days, engine.profile());
    counter_period_in(snapshot, engine).how_many(total, days, noun, per_day)
}

pub(crate) fn counter_period_in(
    snapshot: &Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> culprit_check_kit::counter_period::CounterPeriod {
    culprit_check_kit::settings::CounterClock::observed(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        engine.profile(),
    )
    .period()
}

pub fn counters_measure_a_day_in(snapshot: &Snapshot, days: f64, profile: &culprit_model::Profile) -> bool {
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

pub fn counters_may_be_reset_in(snapshot: &Snapshot, profile: &culprit_model::Profile) -> bool {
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

pub fn watched_days_in(snapshot: &Snapshot, profile: &culprit_model::Profile) -> Option<f64> {
    culprit_check_kit::settings::watched_days(
        &snapshot.server,
        snapshot.workload.as_ref(),
        snapshot.pressure.as_ref().and_then(|p| p.uptime_hours),
        &snapshot.taken_at,
        &snapshot.sources,
        crate::engines::native_spec_for_id(profile.id).evidence_policy().per_node_index_usage_source,
        snapshot.indexes.iter().filter(|i| i.reads.is_some()).map(|i| i.counters_since.as_deref()),
        profile,
    )
}

pub fn since_phrase_in(snapshot: &Snapshot, engine: culprit_model::engine_access::EngineAccess) -> String {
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

pub fn top_findings_share<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Option<f64> {
    culprit_check_kit::workload_finding::top_findings_share(
        snapshot.workload.as_ref(),
        findings.into_iter().map(|f| &f.base),
    )
}

pub fn counter_days_for_rate(snapshot: &Snapshot) -> Option<f64> {
    culprit_check_kit::settings::counter_days_for_rate(snapshot.pressure.as_ref().and_then(|p| p.uptime_hours))
}

#[cfg(test)]
pub fn counter_rate_per_day(snapshot: &Snapshot, total: f64) -> Option<f64> {
    culprit_check_kit::settings::counter_rate_per_day(snapshot.pressure.as_ref().and_then(|p| p.uptime_hours), total)
}

pub fn counter_days_since(snapshot: &Snapshot, reset: &culprit_model::time::ResetMarker) -> Option<f64> {
    culprit_check_kit::settings::counter_days_since(reset, &snapshot.taken_at)
}

pub fn counter_rate_per_day_since(
    snapshot: &Snapshot,
    total: f64,
    reset: &culprit_model::time::ResetMarker,
) -> Option<f64> {
    culprit_check_kit::settings::counter_rate_per_day_since(total, reset, &snapshot.taken_at)
}

#[cfg(test)]
fn setting_change(server: &culprit_model::ServerInfo, name: &str, value: &str) -> culprit_model::SettingChange {
    culprit_check_kit::settings::setting_change(server, name, &culprit_model::SettingValue::user(value), {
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
pub fn log_next_waits_in(
    snapshot: &Snapshot,
    slower_than: Option<f64>,
    profile: &culprit_model::Profile,
) -> LockHolder {
    log_lock_waits(&snapshot.server, &snapshot.settings, slower_than, profile)
}

// Cut 5: moves to engine knowledge dispatch (Postgres / MySQL lock capture).
pub(crate) fn log_lock_waits(
    server: &culprit_model::ServerInfo,
    settings: &[culprit_model::catalog::Setting],
    slower_than: Option<f64>,
    profile: &culprit_model::Profile,
) -> LockHolder {
    use culprit_model::LockCapture;
    let Ok(policy) = profile.server_policy(server) else {
        return LockHolder { lead: String::new(), sql: None };
    };
    match profile.lock_history(policy).capture {
        LockCapture::Existing(message) => LockHolder { lead: culprit_model::i18n::t(message, &[]), sql: None },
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
    profile: &culprit_model::Profile,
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

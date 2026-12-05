mod handles;
pub(crate) mod mssql;
mod predicates;
pub(crate) mod source_coverage;
pub(crate) use mssql::request_memory;
#[cfg(test)]
pub(crate) mod tests;

use crate::i18n::{Message, MessageValue};
pub use handles::*;
pub use predicates::*;

use crate::{Finding, FindingFacts, IndexStat, QueryStat, SnapshotDraft as Snapshot};
use culprit_model::finding::{
    Category, Confidence, DashboardSignalSlot, ElapsedTimeExplanation, FindingRole, Impact, QueryRef, Subject,
    SubjectKind,
};
use culprit_model::{EngineId, Severity, format, key, t};

pub fn finding(check: &str, key: &str, category: Category, subject: Subject) -> Finding {
    let refine_role = match check {
        "heavy-query" => Some(FindingRole::HeavyQuery),
        "chatty-query" => Some(FindingRole::ChattyQuery),
        "unstable-query" => Some(FindingRole::UnstableQuery),
        "parameter-sensitive" => Some(FindingRole::ParameterSensitive),
        "lock-time" => Some(FindingRole::LockTime),
        "filtered-scan" => Some(FindingRole::FilteredScan),
        "missing-index" => Some(FindingRole::MissingIndex),
        "unindexed-fk" => Some(FindingRole::UnindexedForeignKey),
        "plan-regression" => Some(FindingRole::PlanRegression),
        "regression" => Some(FindingRole::Regression),
        "missing-histogram" => Some(FindingRole::MissingHistogram),
        "stale-stats" => Some(FindingRole::StaleStats),
        "tuning-advice" => Some(FindingRole::TuningAdvice),
        "plan-insights" => Some(FindingRole::PlanInsights),
        "compile-pressure" => Some(FindingRole::CompilePressure),
        "held-cleanup" => Some(FindingRole::HeldCleanup),
        "replica-lag" => Some(FindingRole::ReplicaLag),
        "table-bloat" => Some(FindingRole::TableBloat),
        "log-volume" => Some(FindingRole::LogVolume),
        "tier-limit" => Some(FindingRole::TierLimit),
        _ => None,
    };
    let signal_slot = match check {
        "deadlocks" => Some(DashboardSignalSlot::Deadlocks),
        "slow-storage" => Some(DashboardSignalSlot::SlowStorage),
        "held-cleanup" => Some(DashboardSignalSlot::HeldCleanup),
        "connection-churn" => Some(DashboardSignalSlot::ConnectionChurn),
        "replica-lag" => Some(DashboardSignalSlot::ReplicaLag),
        "logged-errors" => Some(DashboardSignalSlot::LoggedErrors),
        "failing-query" => Some(DashboardSignalSlot::FailingQuery),
        "clickhouse-health" => Some(DashboardSignalSlot::ColumnarHealth),
        "storage-capacity" | "sequence-capacity" | "multixact-age" | "operational-errors" | "cluster-health"
        | "sqlite-wal" => Some(DashboardSignalSlot::OperationalHealth),
        _ => None,
    };
    let explains_elapsed_time = match check {
        "plan-insights" | "plan-warnings" => Some(ElapsedTimeExplanation::AtOwnSeverity),
        "scan-heavy"
        | "filtered-scan"
        | "missing-index"
        | "unindexed-fk"
        | "tuning-advice"
        | "parameter-sensitive"
        | "plan-regression"
        | "regression"
        | "big-result"
        | "failing-query"
        | "jit-overhead"
        | "log-volume"
        | "planning-time"
        | "chatty-query"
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

pub(crate) fn declared_finding(
    declaration: &culprit_check_kit::CheckDecl,
    key: &str,
    category: Category,
    subject: Subject,
) -> Finding {
    finding_with_facts(
        &declaration.id,
        key,
        category,
        subject,
        culprit_model::finding::FindingFacts {
            refine_role: declaration.refine_role,
            signal_slot: declaration.dashboard_slot,
            explains_elapsed_time: declaration.explains_elapsed_time,
            ..Default::default()
        },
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

pub fn subject(kind: SubjectKind, name: impl Into<String>) -> Subject {
    Subject { kind, name: name.into() }
}

/// Ranking score for findings measured in database time: √share keeps a 4% query above a 1% one without letting one giant query flatten everything else.
pub fn score_for_share(share: f64) -> f64 {
    (share.clamp(0.0, 1.0).sqrt() * 100.0).min(100.0)
}

pub fn severity_for_share(share: f64) -> Severity {
    if share >= 0.15 {
        return Severity::High;
    }
    if share >= 0.03 {
        return Severity::Medium;
    }
    Severity::Low
}

/// Database time a day a finding needs behind it for Medium, and for High: a share of a quiet database's time is still a
/// small number.
pub const MEDIUM_MS_A_DAY: f64 = 60_000.0;
pub const HIGH_MS_A_DAY: f64 = 600_000.0;

/// Severity for a finding from the database time behind it (`time_ms` in the workload's window, `share` of all
/// of it): the share says how much of the workload it is, the amount whether that's worth anyone's time. The amount is
/// the time a day over at least an hour of window; under an hour, the window's own total, which a day holds at least.
/// A window of unknown length (statistics never reset where the engine doesn't date them) says no amount a day: such
/// time is never High.
/// Where the source left time unattributed (MySQL's catch-all digest row once its table is full), shares are of the time
/// it could attribute: the grade takes the share of everything there may be, the lower bound.
pub fn severity_for_time(snapshot: &Snapshot, time_ms: f64, share: f64) -> Severity {
    severity_on_amount(snapshot, rate_per_day(snapshot, time_ms), time_ms, share)
}

/// [`severity_for_time`] for time spent by statements (`time_ms` of `queries`' time: theirs, their spills, their
/// waits), graded at the pace their runs came ([`rate_per_day_of`]): a burst on its total, never extrapolated to a day.
pub fn severity_for_time_of(snapshot: &Snapshot, queries: &[&QueryStat], time_ms: f64, share: f64) -> Severity {
    severity_on_amount(snapshot, rate_per_day_of(snapshot, queries, time_ms), time_ms, share)
}

fn severity_on_amount(snapshot: &Snapshot, a_day: Option<f64>, time_ms: f64, share: f64) -> Severity {
    let by_amount = match snapshot.workload.as_ref() {
        Some(w) if w.window_unknown() => Severity::Medium,
        Some(_) => severity_for_amount(a_day.unwrap_or(time_ms)),
        None => Severity::Low,
    };
    let share = match snapshot.workload.as_ref().and_then(|w| Some((w, w.untracked_time_ms?))) {
        Some((w, untracked)) if w.total_time_ms + untracked > 0.0 => share.min(time_ms / (w.total_time_ms + untracked)),
        _ => share,
    };
    severity_for_share(share).min(by_amount)
}

/// [`severity_for_time_of`] for a share of all the workload's database time spent by `queries`.
pub fn severity_for_share_of(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    let total = snapshot.workload.as_ref().map_or(0.0, |w| w.total_time_ms);
    severity_for_time_of(snapshot, queries, share * total, share)
}

/// The grade of `queries`' whole impact ([`query_impact`]): over Culprit's scans where they measured them, the share
/// and the amount a day it is of what the database ran in those scans ([`severity_over_scans`]); otherwise their share
/// of the workload at the pace their runs came ([`severity_for_share_of`]).
pub fn severity_for_impact(snapshot: &Snapshot, queries: &[&QueryStat], impact: &QueryImpact) -> Severity {
    severity_for_statement_share(snapshot, queries, impact.share)
}

/// The grade of `share` of database time spent by `queries` (their share as [`query_impact`] states it, or a fraction
/// of it: what an index would save of their time), on one basis: over Culprit's scans where they measured them, the
/// share and the amount a day it is of what the database ran in those scans ([`severity_over_scans`]); otherwise at the
/// pace their runs came ([`severity_for_share_of`]). Never the scans' share with the time their totals hold.
pub fn severity_for_statement_share(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    severity_over_scans(snapshot, queries, share).unwrap_or_else(|| severity_for_share_of(snapshot, queries, share))
}

/// The amount alone of [`severity_for_statement_share`]: what `share` of database time spent by `queries` comes to a
/// day, on the basis their share is on (Culprit's scans where they measured them, the workload's window otherwise),
/// graded as `severity_for_time` grades an amount. For a check that grades the share its own way.
pub fn amount_severity_of(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Severity {
    match scans_time_per_day(snapshot, queries) {
        Some(a_day) => severity_for_amount(a_day * share),
        None => {
            let total = snapshot.workload.as_ref().map_or(0.0, |w| w.total_time_ms);
            severity_for_time_of(snapshot, queries, share * total, 1.0)
        }
    }
}

/// What a figure kept only in a statement's totals is over, where it sits beside the statement's figures over Culprit's
/// scans (its share, runs and average, [`culprit_core::Workload::scans_of`]): "the 1277 days since statistics were
/// reset". A part of its time (its slow runs' excess, a spill, its waits), the rows or temp files a run handles: the
/// source keeps them only in its totals, so each figure's basis is named and the two aren't read as one period. `None`
/// where the statement's figures are the totals' (no scans measured it), or for a recent entry, whose totals are mostly
/// those scans' runs.
pub fn totals_basis(snapshot: &Snapshot, q: &QueryStat) -> Option<String> {
    let w = snapshot.workload.as_ref()?;
    w.scans_of(q).filter(|s| !s.is_recent(q))?;
    Some(w.window_phrase())
}

/// The hours [`severity_for_recent_time`] rates statement `q`'s recent time over: `hours`, or for runs that came in
/// bursts at least a day, so their total is never extrapolated to a day it didn't run.
pub fn burst_hours(snapshot: &Snapshot, q: &QueryStat, hours: f64) -> f64 {
    if ran_in_bursts(snapshot, q) { hours.max(24.0) } else { hours }
}

/// [`severity_for_time`] for time spent over the last `hours` of the window (since a plan took over, since a change):
/// the amount a day over those hours, or under an hour their own total, so a regression that began this morning isn't
/// diluted by the week before it.
pub fn severity_for_recent_time(hours: f64, time_ms: f64, share: f64) -> Severity {
    let a_day = if hours >= crate::RATE_MIN_HOURS { time_ms * 24.0 / hours } else { time_ms };
    severity_for_share(share).min(severity_for_amount(a_day))
}

fn severity_for_amount(a_day_ms: f64) -> Severity {
    if a_day_ms >= HIGH_MS_A_DAY {
        Severity::High
    } else if a_day_ms >= MEDIUM_MS_A_DAY {
        Severity::Medium
    } else {
        Severity::Low
    }
}

pub fn base_score(severity: Severity) -> f64 {
    match severity {
        Severity::High => 45.0,
        Severity::Medium => 22.0,
        Severity::Low => 8.0,
    }
}

pub struct QueryImpact {
    pub share: f64,
    /// Database time a day, when the window is long enough to say so without extrapolating.
    pub per_day_ms: Option<f64>,
}

pub fn query_impact(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<QueryImpact> {
    let workload = snapshot.workload.as_ref()?;
    if queries.is_empty() {
        return None;
    }
    let total_ms: f64 = queries.iter().map(|q| q.total_time_ms).sum();
    // Each statement's share as every surface states it (`Workload::statement_share`): over Culprit's scans where they
    // measured it, otherwise weighed as the source allows (a plan cached for a month against one compiled an hour ago).
    let share: f64 = queries.iter().map(|q| workload.statement_share(q)).sum();
    let per_day_ms = if queries.iter().any(|q| workload.scans_of(q).is_some()) {
        // What the scans measured a day, beside the others' a day over the window.
        let days: Vec<f64> = queries.iter().filter_map(|q| workload.statement_time_per_day(q)).collect();
        (!days.is_empty()).then(|| days.iter().sum())
    } else {
        // A day's worth only of runs that came that way: a burst's or a single run's time spread over the window is a
        // rate it never ran at.
        workload.per_day_measured(total_ms).filter(|_| queries.iter().any(|q| workload.runs_per_day_of(q).is_some()))
    };
    Some(QueryImpact { share: share.min(1.0), per_day_ms })
}

/// The database's time a day over Culprit's scans, where they measured one of `queries` ([`culprit_core::Workload::scans_of`]): what
/// a share of database time over them is a share of. `None` where none of them is read by the scans.
pub fn scans_time_per_day(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<f64> {
    let w = snapshot.workload.as_ref()?;
    queries.iter().find_map(|q| w.scans_of(q)).map(|s| s.per_day(s.workload_time_ms))
}

/// The grade of a share of database time over Culprit's scans ([`scans_time_per_day`]): the share, and the amount a
/// day it is of what the database ran in them. `None` where none of `queries` is read by the scans.
pub fn severity_over_scans(snapshot: &Snapshot, queries: &[&QueryStat], share: f64) -> Option<Severity> {
    let a_day = scans_time_per_day(snapshot, queries)? * share;
    Some(severity_for_share(share).min(severity_for_amount(a_day)))
}

/// Measured workload supporting a query-driven index change, shared by checks and the advisor. Reuse the
/// existing amount bar and plan materiality bar: fast reads can still matter through sustained aggregate cost.
/// Schema obligations such as foreign keys have separate evidence and do not use this gate.
pub(crate) fn index_work_is_material(snapshot: &Snapshot, queries: &[&QueryStat]) -> bool {
    let current: Vec<_> = queries.iter().copied().filter(|q| !crate::analysis::query_is_history(snapshot, q)).collect();
    let Some(w) = &snapshot.workload else { return false };
    let Some(impact) = query_impact(snapshot, &current) else { return false };
    amount_severity_of(snapshot, &current, impact.share) >= Severity::Medium
        || current.iter().any(|q| q.executions > 0.0 && w.statement_mean_ms(q) >= culprit_plans::insights::MATERIAL_MS)
}

/// Absolute query cost and its period on the same basis as the share. Mixed scan intervals cannot honestly be
/// added into a single measured total; in that case retain the individual evidence rather than inventing a period.
pub(crate) fn query_cost_context(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<String> {
    query_cost_message(snapshot, queries).map(|message| message.render())
}

pub(crate) fn query_cost_message(snapshot: &Snapshot, queries: &[&QueryStat]) -> Option<Message> {
    let w = snapshot.workload.as_ref()?;
    let impact = query_impact(snapshot, queries)?;
    // What the time is of: all database time, or only the runs the slow query log kept.
    let of = if crate::analysis::queries::slow_log_only(snapshot) { "slow_log" } else { "database" };
    let said = |time: f64, span: Message| {
        crate::message!(
            "support.cost.time_over",
            time = MessageValue::Duration(time),
            of = of,
            span = span,
            share = MessageValue::Percent(impact.share)
        )
    };
    if queries.iter().any(|q| w.scans_of(q).is_some()) {
        if queries.len() != 1 {
            return None;
        }
        let scans = w.scans_of(queries[0])?;
        Some(said(scans.time_ms, scans.phrase_message()))
    } else {
        // Plan-cache shares can weight entries with different ages. Their raw totals are not an amount over one
        // common interval, so keep their existing per-entry evidence rather than manufacture a matching total.
        if w.hourly_time_ms.is_some() {
            return None;
        }
        Some(said(queries.iter().map(|q| q.total_time_ms).sum(), w.window_message()))
    }
}

pub fn apply_query_impact(f: &mut Finding, impact: &QueryImpact) {
    f.impact.db_time_share = Some(impact.share);
    f.impact.time_ms_per_day = impact.per_day_ms;
    f.impact.score = score_for_share(impact.share);
    f.impact.set_keyed_label(key!("support.impact.share"), share_label(impact.share));
}

pub fn share_label(share: f64) -> String {
    t!("support.impact.share", share = format::percent(share))
}

pub fn query_refs(queries: &[&QueryStat]) -> Vec<QueryRef> {
    queries.iter().map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None }).collect()
}

/// Coverage established before redaction stays attached to the statement that supplied it.
pub(crate) fn fits_index_filter(index: &IndexStat, asking: &[&QueryStat]) -> bool {
    let Some(filter) = index.filter.as_deref() else {
        return true;
    };
    if let Some(facts) = &index.filter_facts {
        return !asking.is_empty() && asking.iter().all(|q| facts.matching_queries.contains(&q.id));
    }
    !asking.is_empty() && asking.iter().all(|q| crate::index_filter::matches(&index.table, filter, &q.text))
}

/// Inserts, updates and deletes a day on a table, from the clustered index's update counter (SQL Server) or the
/// table's row counters (Postgres, MySQL), over the days the counters have been accumulating.
pub(crate) fn writes_per_day(snapshot: &Snapshot, schema: &str, table: &str) -> Option<f64> {
    let base = snapshot.indexes_on(schema, table).find(|i| i.is_clustered || i.is_primary_key).and_then(|i| i.writes);
    let row_writes = snapshot
        .table(schema, table)
        .and_then(|t| Some(t.inserts? + t.updates.unwrap_or(0.0) + t.deletes.unwrap_or(0.0)));
    let writes = base.or(row_writes)?;
    // A rate a day only over 20 hours of counters: under that it would be an extrapolation.
    let days = counter_days(snapshot).filter(|d| per_day_is_measured(*d))?;
    Some(writes / days)
}

pub(crate) use culprit_mssql::included_columns::LargeIncludes;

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

pub fn quote_in(dialect: &dyn crate::dialect::Dialect, ident: &str) -> String {
    dialect.quote(ident)
}

pub fn qualified_in(dialect: &dyn crate::dialect::Dialect, schema: &str, name: &str) -> String {
    dialect.qualified(&[schema, name])
}

pub fn index_name(table: &str, columns: &[String]) -> String {
    let mut name = format!("IX_{table}");
    for c in columns {
        name.push('_');
        name.push_str(&c.replace(' ', ""));
    }
    name.chars().filter(|c| c.is_alphanumeric() || *c == '_').take(60).collect()
}

pub fn supports_online_index_in(snapshot: &Snapshot, profile: &crate::Profile) -> bool {
    profile.supports_online_rebuild(profile.server_policy(&snapshot.server))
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
    index_sql(snapshot, profile, IndexTarget::Catalog { schema, table }, keys, include, Some(filter))
}

pub(crate) fn create_statement_index_sql_in(
    snapshot: &Snapshot,
    table: &crate::TableStat,
    token: &str,
    columns: &[String],
    keys: &[&str],
    profile: &crate::Profile,
) -> Option<String> {
    index_sql(snapshot, profile, IndexTarget::Statement { table, token, keys }, columns, &[], None)
}

enum IndexTarget<'a> {
    Catalog { schema: &'a str, table: &'a str },
    Statement { table: &'a crate::TableStat, token: &'a str, keys: &'a [&'a str] },
}

fn index_sql(
    snapshot: &Snapshot,
    profile: &crate::Profile,
    target: IndexTarget<'_>,
    keys: &[String],
    include: &[String],
    filter: Option<&str>,
) -> Option<String> {
    use crate::dialect::IndexKeys;
    use std::borrow::Cow;

    let (table, dialect, target, key_source) = match target {
        IndexTarget::Catalog { schema, table } => {
            let kind = snapshot.table(schema, table).and_then(|t| t.kind.as_deref());
            let dialect = profile.table_dialect(kind);
            (table, dialect, Cow::Owned(dialect.qualified(&[schema, table])), IndexKeys::Catalog)
        }
        IndexTarget::Statement { table, token, keys } => {
            let dialect = profile.table_dialect(table.kind.as_deref());
            (
                table.name.as_str(),
                dialect,
                Cow::Borrowed(token),
                IndexKeys::Statement { keys, table_schema: &table.schema },
            )
        }
    };
    let name = index_name(table, keys);
    let name = if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
    let online = if supports_online_index_in(snapshot, profile) { crate::Online::Yes } else { crate::Online::No };
    let index = crate::NewIndex { target: &target, unique: false, name: &name, keys, include, filter, online };
    dialect.create_index_with_keys(&index, key_source)
}

pub fn drop_index_for_snapshot_in(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    index: &str,
    profile: &crate::Profile,
) -> String {
    let kind = snapshot.table(schema, table).and_then(|t| t.kind.as_deref());
    profile.table_dialect(kind).drop_index(schema, table, index)
}

/// Days the cumulative counters (index usage, table stats) have been accumulating, from the age their source
/// supplied. Server metadata can describe a different native owner and does not establish the counters' lifetime.
pub fn counter_days(snapshot: &Snapshot) -> Option<f64> {
    snapshot
        .pressure
        .as_ref()?
        .uptime_hours
        .filter(|hours| hours.is_finite() && *hours >= 0.0)
        .map(|hours| hours / 24.0)
}

/// Whether the counters cover enough time (20 hours) for a per-day rate that isn't an extrapolation.
pub fn per_day_is_measured(days: f64) -> bool {
    days * 24.0 >= crate::PER_DAY_MIN_HOURS
}

pub fn how_many_in(snapshot: &Snapshot, total: f64, days: f64, noun: &str, engine: crate::EngineAccess) -> String {
    how_many_with(snapshot, total, days, noun, engine.profile(), || since_phrase_in(snapshot, engine))
}

fn how_many_with(
    snapshot: &Snapshot,
    total: f64,
    days: f64,
    noun: &str,
    profile: &crate::Profile,
    since: impl FnOnce() -> String,
) -> String {
    // Counters that may have started long after the server did have no length to divide by: said as counted.
    if counters_measure_a_day_in(snapshot, days, profile) {
        let per_day = total / days;
        crate::t!("common.how_many.per_day", count = format::count(per_day), noun = counted(noun, per_day.round()))
    } else {
        crate::t!("common.how_many.since", count = format::count(total), noun = counted(noun, total), since = since())
    }
}

/// A counted noun for `n` of it, in the current language: `noun` is the key of a plural message, such as
/// `common.noun.time` (`{n, plural, one {time} other {times}}`).
pub fn counted(noun: &str, n: f64) -> String {
    crate::i18n::t(noun, &[("n", crate::i18n::Arg::Number(n))])
}

/// [`per_day_is_measured`] for counters of this snapshot: also never on counters that may have been reset since the
/// server started ([`counters_may_be_reset_in`]), whose length is unknown.
pub fn counters_measure_a_day_in(snapshot: &Snapshot, days: f64, profile: &crate::Profile) -> bool {
    per_day_is_measured(days) && !counters_may_be_reset_in(snapshot, profile)
}

/// Minutes performance_schema's statement digests may begin after the server started before its counters count as
/// possibly reset: the application's first statements come within moments of a start.
const PS_RESET_MINUTES: f64 = 10.0;

/// Whether MySQL's or MariaDB's performance_schema counters (table and index I/O, as well as statements) may have
/// started after the server did: its statement digests begin well after the start. They were truncated then (setup
/// scripts and `sys.ps_truncate_all_tables()` truncate the table and index counters with them), or no statement ran
/// before; either way the counters' length is unknown, so they are named "since the server started or its
/// performance_schema counters were last reset", with no span and no rate a day.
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
    let Some(w) = snapshot.workload.as_ref().filter(|w| w.kind() == Some(crate::WorkloadKind::PerformanceSchema))
    else {
        return false;
    };
    let started = snapshot.server.started_at.as_deref().and_then(parse_epoch_seconds);
    let digests = w.window_start.as_deref().and_then(parse_epoch_seconds);
    profile.statement_digests_reset_with_table_counters()
        && started.zip(digests).is_some_and(|(started, digests)| digests - started > PS_RESET_MINUTES * 60.0)
}

/// Days the usage counters have surely counted, for a claim of absence (an index never read, a table never deleted
/// from): their age ([`counter_days`]), or, where performance_schema's may have been reset since the server started
/// ([`counters_may_be_reset_in`]), the days its statement digests have counted: they start over together, so the server's
/// uptime, which a reset leaves as it was, says nothing about how long the counters have watched.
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
    if profile.per_node_index_usage_resets() {
        if !snapshot
            .source_outcome(crate::source_id::DOCDB_INDEX_USAGE)
            .is_some_and(|o| matches!(o.state, crate::SourceState::Collected | crate::SourceState::Empty))
        {
            return None;
        }
        // Each contributing node can reset independently. The latest proven reset bounds absence, but cannot be
        // used as the denominator of older positive totals from the other nodes.
        return snapshot
            .indexes
            .iter()
            .filter(|i| i.reads.is_some())
            .map(|i| days_between(i.counters_since.as_deref()?, &snapshot.taken_at))
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .filter(|d| *d >= 0.0)
            .reduce(f64::min);
    }
    if counters_may_be_reset_in(snapshot, profile) {
        return snapshot.workload.as_ref().and_then(|w| w.measurement_hours()).map(|hours| hours / 24.0);
    }
    counter_days(snapshot)
}

/// Whether the counters started at a statistics reset rather than at the last restart (PostgreSQL keeps statistics
/// across a clean restart, and `pg_stat_reset()` starts them over without one).
fn counters_since_reset(snapshot: &Snapshot, engine: crate::EngineAccess) -> bool {
    use crate::engines::CounterResetBasis;
    match engine.profile().counter_reset_basis() {
        CounterResetBasis::AlwaysResetTimestamp => snapshot.pressure.as_ref().and_then(|p| p.uptime_hours).is_some(),
        CounterResetBasis::CompareWithServerStart => {
            let (Some(hours), Some(started)) =
                (snapshot.pressure.as_ref().and_then(|p| p.uptime_hours), snapshot.server.started_at.as_deref())
            else {
                return false;
            };
            days_between(started, &snapshot.taken_at).map(|d| d * 24.0).is_some_and(|h| (h - hours).abs() > 0.1)
        }
        CounterResetBasis::ServerRestart => false,
    }
}

pub fn days_between(from: &str, to: &str) -> Option<f64> {
    let a = parse_epoch_seconds(from)?;
    let b = parse_epoch_seconds(to)?;
    Some((b - a) / 86_400.0)
}

/// Seconds since 1970 for an ISO timestamp (`2026-10-14T08:54:29Z`, with or without an offset); None for anything
/// that isn't a real date and time. The one parser is `culprit_core::format::epoch_seconds`.
pub fn parse_epoch_seconds(text: &str) -> Option<f64> {
    crate::format::epoch_seconds(text)
}

/// How long the server's counters have counted: since what, and for how long when that is known.
enum Counted {
    /// Only since what ("since the server last restarted"), with no span.
    Since(String),
    Days {
        days: String,
        since: String,
    },
    Hours {
        n: f64,
        since: String,
    },
    Minutes {
        n: f64,
        since: String,
    },
}

fn counted_since(snapshot: &Snapshot, engine: crate::EngineAccess) -> Counted {
    let profile = engine.profile();
    if counter_days(snapshot).is_none()
        && let Some(key) = profile.unknown_counter_start_key(profile.server_policy(&snapshot.server))
    {
        return Counted::Since(crate::i18n::t(key, &[]));
    }
    // MariaDB's userstat counters run from when userstat was turned on (or flushed), which the server doesn't say —
    // even when server uptime is known!
    if let Some(key) = profile
        .unknown_counter_start_key(profile.server_policy(&snapshot.server))
        .filter(|k| *k == crate::key!("support.since.userstat"))
    {
        return Counted::Since(crate::i18n::t(key, &[]));
    }
    // Truncated with the statements (`sys.ps_truncate_all_tables`), the table and index counters' start is unknown:
    // named for what it may be, with no span.
    if counters_may_be_reset_in(snapshot, profile) {
        return Counted::Since(t!("support.since.performance_schema"));
    }
    let since =
        if counters_since_reset(snapshot, engine) { t!("support.since.reset") } else { t!("support.since.restart") };
    match counter_days(snapshot) {
        Some(days) if days >= 2.0 => Counted::Days { days: days_counted(days), since },
        Some(days) if days * 24.0 < 1.0 => Counted::Minutes { n: (days * 24.0 * 60.0).round().max(1.0), since },
        // An hour and a half or more rounds to 2 hours: "in the hour" is under that.
        Some(days) => Counted::Hours { n: (days * 24.0).round(), since },
        None => Counted::Since(t!("support.since.unknown")),
    }
}

pub fn since_phrase_in(snapshot: &Snapshot, engine: crate::EngineAccess) -> String {
    match counted_since(snapshot, engine) {
        Counted::Since(since) => since,
        Counted::Days { days, since } => t!("support.since.days", days = days, since = since),
        Counted::Hours { n, since } => t!("support.since.hours", n = n, since = since),
        Counted::Minutes { n, since } => t!("support.since.minutes", n = n, since = since),
    }
}

/// Days counted, never more than were: a tenth under 10 (9.51 days are "9.5", not "10"), whole days from 10 on. One
/// implementation for prose, metrics (`format::days`) and the app's `format.ts`.
pub use crate::format::days_counted;

/// "once", never "1 times": a count of runs in a sentence.
fn times(n: f64) -> String {
    let n = n.round();
    t!("support.times", n = n, count = format::count(n))
}

/// "about 48K times a day".
fn about_a_day(per_day: f64) -> String {
    t!("support.runs.per_day", times = times(per_day))
}

/// "48K times in the last 6 days".
fn times_in(runs: f64, window: String) -> String {
    t!("support.runs.in", times = times(runs), window = window)
}

/// "about 48K times a day" over a day or more of history, otherwise the real count: extrapolating 35 minutes to a day
/// misleads, and so does "0.2 times a day" for one run in six days.
pub fn runs_phrase(snapshot: &Snapshot, executions: f64) -> String {
    match &snapshot.workload {
        Some(w)
            if w.measurement_hours().is_some_and(|hours| hours >= 20.0)
                && w.per_day(executions).is_some_and(|runs| runs < 1.0) =>
        {
            times_in(executions, w.window_phrase())
        }
        Some(w) if w.measurement_hours().is_some_and(|hours| hours >= 20.0) => {
            about_a_day(w.per_day(executions).expect("a measured positive window"))
        }
        // A window nobody can date (a log without timestamps, counters with no reset time) isn't "1 minute".
        Some(w) if w.window_unknown() => {
            t!("support.runs.over", times = times(executions), window = w.window_phrase())
        }
        Some(w) => times_in(executions, crate::span_words(w.measurement_hours().unwrap_or_default())),
        None => times(executions),
    }
}

/// How often statement `q` ran, for a sentence that names its window right after it ("It ran {} at 2 ms on average:
/// 25% of all database time in the last 6 days"): the count and, where it's part of the answer, when
/// ([`culprit_core::Workload::cadence`]). A rate a day only for runs that came that way: "750 times" and ", on Oct 11,
/// 15:51–15:55 UTC" for a burst, the count alone for fewer runs than the window has days.
pub fn statement_runs(snapshot: &Snapshot, q: &QueryStat) -> (String, String) {
    let Some(w) = snapshot.workload.as_ref() else { return (times(q.executions), String::new()) };
    let cadence = w.cadence(q);
    let when = match (cadence.when(), &cadence) {
        (Some(when), crate::Cadence::Burst { .. }) => format!(", {when}"),
        (Some(when), _) => format!(" {when}"),
        (None, _) => String::new(),
    };
    let count = match cadence {
        crate::Cadence::Daily(per_day) | crate::Cadence::DailyWithin { per_day, .. } => about_a_day(per_day),
        crate::Cadence::Burst { runs, .. } => times(runs),
        // The window the sentence names holds them.
        crate::Cadence::Counted(runs)
            if w.measurement_hours().is_some_and(|hours| hours >= crate::PER_DAY_MIN_HOURS) =>
        {
            times(runs)
        }
        crate::Cadence::Counted(runs) => runs_phrase(snapshot, runs),
    };
    (count, when)
}

/// How often statement `q` ran, said whole for a title or a sentence that names no window after it: "30K times on Oct
/// 17 at 10:17 UTC" for a burst, "120K times on Oct 11 and Oct 17" for runs on a few days, "about 4.2K times a day"
/// where its runs came that way, otherwise [`runs_phrase`]'s count and window ("4.0K times in 2 hours").
pub fn runs_of(snapshot: &Snapshot, q: &QueryStat) -> String {
    let Some(w) = snapshot.workload.as_ref() else { return times(q.executions) };
    let cadence = w.cadence(q);
    // On a source of running totals, what Culprit's scans measured where they did: "about 31K times a day over 89
    // hours of Culprit's scans".
    if let Some(s) = w.scans_of(q).filter(|_| !matches!(cadence, crate::Cadence::Burst { .. })) {
        let per_day = s.per_day(s.runs);
        return if per_day >= 1.0 {
            t!("support.runs.per_day_over", times = times(per_day), span = s.phrase())
        } else {
            t!("support.runs.over", times = times(s.runs), window = s.phrase())
        };
    }
    match (&cadence, cadence.when()) {
        (crate::Cadence::Burst { runs, .. }, Some(when)) => {
            t!("support.runs.when", times = times(*runs), when = when)
        }
        (crate::Cadence::Daily(per_day) | crate::Cadence::DailyWithin { per_day, .. }, when) => match when {
            Some(when) => t!("support.runs.per_day_when", times = times(*per_day), when = when),
            None => about_a_day(*per_day),
        },
        _ => runs_phrase(snapshot, q.executions),
    }
}

/// How often statements ran together, said whole: [`runs_of`] for one; for several a rate a day only where every one
/// of them ran that way ([`culprit_core::Workload::runs_per_day_of`]), otherwise what was counted and over how long.
pub fn runs_of_all(snapshot: &Snapshot, queries: &[&QueryStat]) -> String {
    let runs: f64 = queries.iter().map(|q| q.executions).sum();
    match (queries, snapshot.workload.as_ref()) {
        ([q], _) => runs_of(snapshot, q),
        (_, Some(w))
            if w.measurement_hours().is_some_and(|hours| hours >= crate::PER_DAY_MIN_HOURS)
                && queries.iter().any(|q| w.runs_per_day_of(q).is_none()) =>
        {
            times_in(runs, w.window_phrase())
        }
        _ => runs_phrase(snapshot, runs),
    }
}

/// Whether statement `q`'s runs came in bursts ([`culprit_core::Cadence::Burst`]): said by when they came, graded on
/// their total.
pub fn ran_in_bursts(snapshot: &Snapshot, q: &QueryStat) -> bool {
    snapshot.workload.as_ref().is_some_and(|w| w.cadence(q).is_burst())
}

/// What Culprit's own scans measured of `q` on a source of running totals, as the sentence that says what it costs,
/// where they measured it ([`culprit_core::Workload::scans_of`]): what runs now, with the totals since the source began
/// counting beside it where those differ twofold ([`culprit_core::Workload::totals_beside`]). `of` names what the share
/// is of ("of all database time"). "It ran about 1.7K times a day at 4.0 ms on average over 74 hours of Culprit's own
/// scans: 43% of all database time in them (about 388 runs a day and 2.6 ms on average over the 1277 days since
/// statistics were reset)."
pub fn scans_sentence(snapshot: &Snapshot, q: &QueryStat, of: &str) -> Option<String> {
    let w = snapshot.workload.as_ref()?;
    let s = w.scans_of(q)?;
    // Runs that came in bursts within the scans are said by when they came, never a rate a day: "It ran 750 times at
    // 5.4 ms on average, on Oct 11, 15:51–15:55 UTC: 3% of all database time in 37 hours of Culprit's own scans".
    let mean = format::duration(s.mean_ms().unwrap_or(q.mean_time_ms));
    let (share, span, totals) = (format::percent(s.share()), s.length(), w.totals_beside(q, &s));
    let average = |runs: f64| if runs > 1.0 { "yes" } else { "no" };
    if let Some(when) = Some(w.cadence(q)).filter(|c| c.is_burst()).and_then(|c| c.when()) {
        let (times, average) = (times(q.executions), average(q.executions));
        return Some(match totals {
            Some(totals) => t!(
                "support.scans.burst_totals",
                times = times,
                mean = mean,
                average = average,
                when = when,
                share = share,
                of = of,
                span = span,
                totals = totals
            ),
            None => t!(
                "support.scans.burst",
                times = times,
                mean = mean,
                average = average,
                when = when,
                share = share,
                of = of,
                span = span
            ),
        });
    }
    let per_day = s.per_day(s.runs);
    let runs = if per_day >= 1.0 { about_a_day(per_day) } else { times(s.runs) };
    let average = average(s.runs);
    Some(match totals {
        Some(totals) => t!(
            "support.scans.steady_totals",
            runs = runs,
            mean = mean,
            average = average,
            span = span,
            share = share,
            of = of,
            totals = totals
        ),
        None => {
            t!("support.scans.steady", runs = runs, mean = mean, average = average, span = span, share = share, of = of)
        }
    })
}

/// Absolute cost of the same distinct statements the top-findings share counts.
pub(crate) fn top_findings_cost<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a Finding>,
) -> Option<String> {
    top_findings_cost_message(snapshot, findings).map(|message| message.render())
}

pub(crate) fn top_findings_cost_message<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a Finding>,
) -> Option<Message> {
    query_cost_message(snapshot, &top_queries(snapshot, findings))
}

/// The distinct statements behind the top three active findings.
fn top_queries<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Vec<&'a QueryStat> {
    let Some(w) = snapshot.workload.as_ref() else { return Vec::new() };
    let ids: std::collections::BTreeSet<&str> = findings
        .into_iter()
        .filter(|f| f.is_actionable())
        .take(3)
        .flat_map(|f| f.queries.iter().map(|q| q.id.as_str()))
        .collect();
    w.queries.iter().filter(|q| ids.contains(q.id.as_str())).collect()
}

/// Share of database time behind the top three active findings: their distinct queries, each counted once, so
/// two findings about the same query don't double it. The one number both the summary and the dashboard state. A
/// statement Culprit's scans measured counts at its share over them ([`culprit_core::Workload::statement_share`]).
pub fn top_findings_share<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Option<f64> {
    let w = snapshot.workload.as_ref()?;
    let queries = top_queries(snapshot, findings);
    if queries.is_empty() {
        return None;
    }
    let share: f64 = queries
        .iter()
        .map(|q| if w.scans_of(q).is_some() { w.statement_share(q) } else { w.share(q.total_time_ms) })
        .sum();
    Some(share.min(1.0))
}

/// What the share behind the top three active findings ([`top_findings_share`]) is over, when Culprit's scans measured
/// every statement behind them: "89 hours of Culprit's scans". `None` otherwise: it is over the workload's window.
pub fn top_findings_scans_message<'a>(
    snapshot: &'a Snapshot,
    findings: impl IntoIterator<Item = &'a crate::Finding>,
) -> Option<Message> {
    let w = snapshot.workload.as_ref()?;
    let spans: Option<Vec<crate::ScanSpan>> = top_queries(snapshot, findings).iter().map(|q| w.scans_of(q)).collect();
    spans?.into_iter().max_by(|a, b| a.hours.total_cmp(&b.hours)).map(|s| s.phrase_message())
}

/// "the last 7 days" for windowed history, "the 35 minutes since statistics were reset" for cumulative counters.
pub fn window_phrase(workload: &crate::Workload) -> String {
    workload.window_phrase()
}

/// The window a summary names: the one the scan asked for. Query Store keeps whole intervals (an hour by default), so
/// `--window 6h` reads up to an interval more, and the rounding is said when it shows: "the last 6 hours (Query Store
/// keeps whole intervals, so this covers 7)". Data that covers less than asked for is named as it is.
pub(crate) fn summary_window_with(
    snapshot: &Snapshot,
    profile: impl FnOnce() -> &'static crate::Profile,
) -> Option<Message> {
    let w = snapshot.workload.as_ref()?;
    let asked = snapshot.options.as_ref().map(|o| f64::from(o.window_in_minutes()) / 60.0);
    let Some(asked) = asked.filter(|a| {
        w.is_windowed()
            && profile().rounds_windowed_workload_to_intervals()
            && w.measurement_hours().is_some_and(|hours| hours > *a)
            && w.measurement_hours().is_some_and(|hours| hours <= a + 1.5)
    }) else {
        return Some(w.window_message());
    };
    use crate::SpanLength::{Days, Hours, Minutes};
    let (said, covered) = (crate::span_length(asked), crate::span_length(w.measurement_hours().unwrap_or_default()));
    let window = crate::last_span_message(asked);
    if said == covered {
        return Some(window);
    }
    // "7" after "6 hours"; the unit too when it differs (in its unit, or one against several).
    let covered = match (said, covered) {
        (Days(a), Days(n)) | (Hours(a), Hours(n)) | (Minutes(a), Minutes(n)) if (a == 1.0) == (n == 1.0) => {
            MessageValue::Digits(n.to_string())
        }
        _ => crate::span_words_message(w.measurement_hours().unwrap_or_default()).into(),
    };
    Some(crate::message!("support.window.query_store_intervals", window = window, covered = covered))
}

/// `value` from the workload window as a daily rate for comparing with a threshold, over at least an hour of data
/// ([`culprit_core::RATE_MIN_HOURS`]); None under that, so minutes of history never pass for a busy day. Sentences that
/// say "a day" use [`culprit_core::Workload::per_day_measured`] or [`runs_phrase`] instead.
pub fn rate_per_day(snapshot: &Snapshot, value: f64) -> Option<f64> {
    snapshot.workload.as_ref()?.rate_per_day(value)
}

/// [`rate_per_day`] for a part of statements' counts (`value` of `queries`' runs, time, rows or log), at the pace their
/// runs came ([`culprit_core::Workload::rate_per_day_of`]): a burst's total, never extrapolated to a day; runs on a few
/// days over those days. With several statements, each one's part in proportion to its time (its runs where none has
/// any). Every statement-level threshold a day (a "busy" bar, an amount behind a severity) is judged on it.
pub fn rate_per_day_of(snapshot: &Snapshot, queries: &[&QueryStat], value: f64) -> Option<f64> {
    let w = snapshot.workload.as_ref()?;
    let (time, runs): (f64, f64) = queries.iter().fold((0.0, 0.0), |(t, r), q| (t + q.total_time_ms, r + q.executions));
    if queries.is_empty() {
        return w.rate_per_day(value);
    }
    queries
        .iter()
        .map(|q| {
            let part = match (time > 0.0, runs > 0.0) {
                (true, _) => q.total_time_ms / time,
                (false, true) => q.executions / runs,
                _ => 1.0 / queries.len() as f64,
            };
            w.rate_per_day_of(q, value * part)
        })
        .sum()
}

/// Whether statement `q`'s `total` (its runs, rows, log…), counted over the workload window, comes to at least `per_day`
/// a day, judged at the rate it ran while it ran ([`rate_per_day_of`], over at least an hour of data), or, in a window
/// shorter than a day, a total that is already that many (the day that window sits in held at least as many). Nothing
/// is extrapolated: a burst passes a "busy" bar only with as many in its own day, and runs on a few days with as many a
/// day of them. 120K runs in four 2-hour stretches on two days are busy; 4,000 in six seconds aren't "57.8K a day", and
/// 14 runs in a minute aren't "20K a day". False when the window is unknown.
pub fn at_least_per_day_of(snapshot: &Snapshot, q: &QueryStat, total: f64, per_day: f64) -> bool {
    let Some(w) = snapshot.workload.as_ref() else { return false };
    if w.window_unknown() {
        return false;
    }
    rate_per_day_of(snapshot, &[q], total).is_some_and(|r| r >= per_day)
        || (w.measurement_hours().is_some_and(|hours| hours > 0.0)
            && w.measurement_hours().is_some_and(|hours| hours <= 24.0)
            && total >= per_day)
}

/// Days of cumulative counters (see [`counter_days`]) when they cover at least an hour
/// ([`culprit_core::RATE_MIN_HOURS`]): enough to compare a rate with a threshold. Sentences that say "a day" also need
/// [`per_day_is_measured`], or say what was counted with [`how_many`].
pub fn counter_days_for_rate(snapshot: &Snapshot) -> Option<f64> {
    counter_days(snapshot).filter(|d| d * 24.0 >= crate::RATE_MIN_HOURS)
}

/// A cumulative counter's `total` (since the server started or statistics were reset) as a daily rate for comparing
/// with a threshold (see [`counter_days_for_rate`]).
pub fn counter_rate_per_day(snapshot: &Snapshot, total: f64) -> Option<f64> {
    counter_days_for_rate(snapshot).map(|d| total / d)
}

/// A counter's own declared reset, without borrowing the server or workload clock.
pub fn counter_days_since(snapshot: &Snapshot, reset: &crate::ResetMarker) -> Option<f64> {
    crate::counter_rates::counter_span_seconds(reset, &snapshot.taken_at).map(|seconds| seconds / 86400.0)
}
pub fn counter_rate_per_day_since(snapshot: &Snapshot, total: f64, reset: &crate::ResetMarker) -> Option<f64> {
    counter_days_since(snapshot, reset)
        .and_then(|days| crate::counter_rates::AdmittedCounterRate::new(total, days * 86400.0))
        .map(crate::counter_rates::AdmittedCounterRate::per_day)
}

pub fn lower_set(items: &[String]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| s.to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

pub use crate::SettingChange;

/// How to change a server setting where this server runs. On a server you manage it is SQL, as the engine spells it
/// (`Profile::change_setting`: `ALTER SYSTEM` and a reload on PostgreSQL, `SET PERSIST`/`SET GLOBAL` on MySQL and
/// MariaDB…); a managed service refuses those, so there it is the platform's own control (a DB parameter group, server
/// parameters, database flags) and no SQL. A setting the engine keeps per database, which the database's owner may set
/// (`Profile::database_setting`: PostgreSQL's `random_page_cost`, `work_mem`), is set for this database first there:
/// it changes nothing else on the instance and needs no parameter group or reboot; the platform's control is the
/// route for every database. Every check that suggests a setting words it with this, so advice is always something the
/// reader can run.
#[cfg(test)]
fn setting_change(server: &crate::ServerInfo, name: &str, value: &str) -> SettingChange {
    setting_change_in(server, name, value, {
        let engine_id = server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub fn setting_change_in(
    server: &crate::ServerInfo,
    name: &str,
    value: &str,
    profile: &crate::Profile,
) -> SettingChange {
    // A managed service changes server settings in its own control, not with SQL (`Platform::settings_control`).
    let policy = profile.server_policy(server);
    if let Some(control) = server.platform().and_then(|p| p.settings_control()) {
        if let Some(mut database) = profile.database_setting(policy, name, value) {
            database.how.push(' ');
            database.how.push_str(&t!("support.setting.every_database", control = control));
            return database;
        }
        return SettingChange {
            how: t!("support.setting.in_control", name = name, value = value, control = control),
            sql: None,
        };
    }
    profile.change_setting(policy, name, value)
}

/// Live shows who holds a lock only while someone waits for it: waits that come less than once an hour over the data's
/// window (`waits` of them, at least) are too few to count on catching one. A window that can't be dated says nothing
/// of how often, and isn't too rare.
pub fn too_rare_to_catch(snapshot: &Snapshot, waits: f64) -> bool {
    snapshot
        .workload
        .as_ref()
        .filter(|w| !w.window_unknown() && w.measurement_hours().is_some_and(|hours| hours > 0.0))
        .is_some_and(|w| w.measurement_hours().is_some_and(|hours| waits.ceil() / hours < 1.0))
}

/// What to find a lock wait's holder with ([`find_lock_holder_in`]), and the SQL that sets it up where that is SQL.
pub struct LockHolder {
    pub lead: String,
    pub sql: Option<String>,
}

#[cfg(test)]
fn log_next_waits(snapshot: &Snapshot, slow_ms: Option<f64>) -> LockHolder {
    log_next_waits_in(snapshot, slow_ms, {
        let engine_id = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

/// How to see the next lock waits too rare to catch live ([`too_rare_to_catch`]), and, with `slower_than` (ms), the
/// next runs slower than that, whatever they waited for: the engine's own log, set the way settings are set on this
/// server, or what the engine already keeps. "Have the next ones logged instead. …", and its SQL where it has one.
pub fn log_next_waits_in(snapshot: &Snapshot, slower_than: Option<f64>, profile: &crate::Profile) -> LockHolder {
    let server = &snapshot.server;
    let on = |name: &str| snapshot.setting(name).is_some_and(|s| crate::analysis::config::is_on(&s.value));
    use crate::engines::LockCapture;
    match profile.lock_history(profile.server_policy(server)).capture {
        LockCapture::Existing(message) => LockHolder { lead: crate::i18n::t(message, &[]), sql: None },
        LockCapture::LogLockWaits => {
            let deadlock = match snapshot.setting("deadlock_timeout").map(|s| s.value.trim().to_string()) {
                Some(v) if v.parse::<f64>().is_ok() => t!("common.duration.ms", n = v),
                Some(v) => v,
                None => t!("support.lock_holder.postgres.deadlock_default"),
            };
            // A value for the setting, as PostgreSQL reads it (never translated): "2.5s", "800ms".
            let threshold =
                slower_than.map(|ms| if ms >= 1_000.0 { format!("{}s", ms / 1_000.0) } else { format!("{ms}ms") });
            let mut changes: Vec<(&str, &str)> = Vec::new();
            let already = on("log_lock_waits");
            if !already {
                changes.push(("log_lock_waits", "on"));
            }
            if let Some(t) = threshold.as_deref() {
                changes.push(("log_min_duration_statement", t));
            }
            if changes.is_empty() {
                return LockHolder {
                    lead: t!("support.lock_holder.postgres.on_already", deadlock = deadlock),
                    sql: None,
                };
            }
            let on = if already { "yes" } else { "no" };
            let logs = match threshold.as_deref() {
                Some(threshold) => {
                    t!("support.lock_holder.postgres.logs_slow", on = on, deadlock = deadlock, threshold = threshold)
                }
                None => t!("support.lock_holder.postgres.logs", on = on, deadlock = deadlock),
            };
            let change = crate::analysis::config::settings_change_in(server, &changes, profile);
            let lead = [t!("support.lock_holder.logged_instead"), change.how, logs].join(" ");
            LockHolder { lead, sql: change.sql }
        }
        LockCapture::SlowQueryLog => {
            // A run worth logging: the bar asked for, else the second the slow-log finding suggests; never a raise.
            let seconds = slower_than.map_or(1.0, |ms| ms / 1_000.0);
            let current = snapshot.setting("long_query_time").and_then(|s| s.value.trim().parse::<f64>().ok());
            let logging = on("slow_query_log") || on("log_slow_query");
            let mut changes: Vec<(&str, String)> = Vec::new();
            if !logging {
                changes.push(("slow_query_log", "ON".into()));
            }
            if current.is_none_or(|c| c > seconds) {
                changes.push(("long_query_time", format!("{seconds}")));
            }
            let bar = format::digits(format!("{}", current.filter(|c| *c <= seconds).unwrap_or(seconds)));
            let keeps = |logging: &str| {
                let product = profile.product(&server.product);
                let name = product.map_or_else(|| profile.label(), |product| product.label);
                let keeps = t!("support.lock_holder.mysql.keeps", logging = logging, bar = &bar, server = name);
                // MariaDB writing its slow log to a table counts a statement's whole run as its lock time.
                if product.is_some_and(|product| product.slow_log_table_lock_time_counts_run) {
                    [keeps, t!("check.config.slow_query_log.fix_cost.mariadb_lock_time")].join(" ")
                } else {
                    keeps
                }
            };
            if changes.is_empty() {
                return LockHolder {
                    lead: [t!("support.lock_holder.mysql.look"), keeps("already")].join(" "),
                    sql: None,
                };
            }
            let pairs: Vec<(&str, &str)> = changes.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let change = crate::analysis::config::settings_change_in(server, &pairs, profile);
            LockHolder {
                lead: [t!("support.lock_holder.logged_instead"), change.how, keeps("then")].join(" "),
                sql: change.sql,
            }
        }
    }
}

/// Whether [`find_lock_holder_in`] has what holds `q`'s locks found live, while it waits: it still runs, more than once,
/// and its waits (`waits`, at least; every run without it) come at least once an hour.
pub fn catches_live(snapshot: &Snapshot, q: &QueryStat, waits: Option<f64>) -> bool {
    lock_advice(snapshot, q, waits) == culprit_check_kit::evidence::LockAdvice::Live
}

fn lock_advice(snapshot: &Snapshot, query: &QueryStat, waits: Option<f64>) -> culprit_check_kit::evidence::LockAdvice {
    culprit_check_kit::evidence::lock_advice(
        snapshot.workload.as_ref(),
        query,
        snapshot.workload_absence_problem().is_none(),
        waits,
    )
}

/// How to find what holds the locks statement `q` waits for, in the words every check that names a lock wait uses: Live
/// while it waits, where its waits come at least once an hour (`waits`, at least; every run without it); otherwise the
/// next ones logged ([`log_next_waits`]); and for a statement that no longer runs, nothing to catch until it comes back.
pub fn find_lock_holder_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    waits: Option<f64>,
    profile: &crate::Profile,
) -> LockHolder {
    use culprit_check_kit::evidence::LockAdvice;
    // What logs the next ones, by name: no settings are given for a statement that ran once or no longer runs.
    let log = || crate::i18n::t(profile.lock_history(profile.server_policy(&snapshot.server)).label, &[]);
    match lock_advice(snapshot, q, waits) {
        LockAdvice::RanOnce => {
            let window = snapshot
                .workload
                .as_ref()
                .map(|w| w.window_phrase())
                .unwrap_or_else(|| t!("support.lock_holder.the_window"));
            return LockHolder { lead: t!("support.lock_holder.ran_once", window = window, log = log()), sql: None };
        }
        LockAdvice::Stopped { rare } => {
            let lead = if rare {
                t!("support.lock_holder.stopped_rare", log = log())
            } else {
                t!("support.lock_holder.stopped")
            };
            return LockHolder { lead, sql: None };
        }
        LockAdvice::Live => return LockHolder { lead: t!("support.lock_holder.live"), sql: None },
        LockAdvice::Log => {}
    }
    let logged = log_next_waits_in(snapshot, None, profile);
    let window = snapshot.workload.as_ref().map(|w| w.window_phrase()).unwrap_or_default();
    let few = match waits {
        Some(n) => t!("support.lock_holder.few_waits", n = n.ceil(), count = format::count(n.ceil()), window = window),
        None => t!("support.lock_holder.few_runs", runs = runs_of(snapshot, q)),
    };
    LockHolder { lead: [few, logged.lead].join(" "), sql: logged.sql }
}

/// A statistic a plan was compiled with, as SQL Server's plan XML names it (its `StatisticsInfo`, kept in the plan's raw
/// XML; the parser keeps nothing else of it): unquoted names.
pub struct PlanStatistic {
    pub schema: String,
    pub table: String,
    pub name: String,
}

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

//! The `over-indexed` check: Tables with many secondary indexes that are written a lot: every insert updates each index.

use super::*;
use crate::evidence::Requirement as Evidence;
use culprit_core::engines::IndexWriteAccounting;
use culprit_core::t;

pub fn over_indexed_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_core::CheckId::parse("over-indexed").expect("declared check ID"),
        title: t!("check.over_indexed.info.title"),
        category: Category::Indexes,
        engines: engines.where_supported(|s| s.over_indexed),
        requires: vec![Capability::TableStats],
        description: t!("check.over_indexed.info.description"),
    }
}

check!(
    OverIndexedCheck: over_indexed_info, select = roster,
    decide = over_indexed_tables, policy = admitted,
    render = over_indexed_finding,
    case<'s> = OverIndexed<'s>,
    evidence = &[Evidence::IndexCatalog, Evidence::Tables(crate::evidence::TableMeasure::Writes)],
);

pub(crate) const MANY_INDEXES: usize = 7;

/// Writes a day that make many secondary indexes a cost worth a finding: statements on SQL Server, rows elsewhere
/// (see [`IndexWrites`]). A statement writes at least a row, so the bar is never looser on SQL Server.
pub(crate) const MANY_WRITES_A_DAY: f64 = 50_000.0;

/// The writes to a table that maintain its secondary indexes, since its counters started, and what the count counts.
pub(crate) struct IndexWrites {
    pub(crate) total: f64,
    pub(crate) days: f64,
    /// SQL Server counts write statements on the clustered index (`user_updates`), whatever rows each touched;
    /// PostgreSQL and MySQL count rows.
    pub(crate) statements: bool,
}

impl IndexWrites {
    /// The counted noun's key ([`crate::support::counted`]): write statements on SQL Server, rows written elsewhere.
    pub(crate) fn unit(&self) -> &'static str {
        if self.statements {
            culprit_core::key!("common.noun.write_statement")
        } else {
            culprit_core::key!("common.noun.row_written")
        }
    }
}

/// [`measured_writes`] without the updates that maintain no index: PostgreSQL's HOT updates change no indexed column
/// and stay on their page, so they write no index entry at all.
pub(crate) fn index_writes_in(
    snapshot: &Snapshot,
    t: &culprit_core::TableStat,
    profile: &culprit_core::Profile,
) -> Option<IndexWrites> {
    index_writes_for(snapshot, t, profile.index_write_accounting())
}

fn index_writes_for(
    snapshot: &Snapshot,
    t: &culprit_core::TableStat,
    accounting: IndexWriteAccounting,
) -> Option<IndexWrites> {
    let (total, days) = measured_writes(snapshot, &t.schema, &t.name)?;
    let hot = if accounting == IndexWriteAccounting::NonHotRows {
        t.storage.as_ref().and_then(|s| s.hot_updates).unwrap_or(0.0).min(t.updates.unwrap_or(0.0))
    } else {
        0.0
    };
    Some(IndexWrites {
        total: (total - hot).max(0.0),
        days,
        statements: accounting == IndexWriteAccounting::Statements,
    })
}

/// A write-heavy table with many secondary indexes, and what its finding concludes.
pub struct OverIndexed<'s> {
    access: culprit_core::EngineAccess,
    table: &'s culprit_core::TableStat,
    /// Its secondary indexes that writes maintain.
    secondary: usize,
    writes: IndexWrites,
    /// The writes are said a day (over 20 hours of counters), otherwise as counted.
    measured: bool,
    /// What each write does to the indexes, as the engine keeps them.
    upkeep: IndexWriteAccounting,
    /// Those nothing reads, a wider one covers, or that are hidden or invalid and still maintained: where to start.
    idle: Vec<&'s IndexStat>,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

fn over_indexed_tables(snapshot: &Snapshot, engine: culprit_core::EngineAccess) -> Vec<OverIndexed<'_>> {
    // By table and name: MySQL and SQL Server index names are unique only within a table.
    let redundant: Vec<(&str, &str, &str)> = crate::indexes::redundant_indexes_in(snapshot, engine)
        .iter()
        .map(|(a, _)| (a.schema.as_str(), a.table.as_str(), a.name.as_str()))
        .collect();
    let mut out = Vec::new();
    // A partition carries its parent's indexes: one finding per partition would be one cause many times.
    for t in snapshot.tables.iter().filter(|t| t.partition_of.is_none()) {
        let secondary: Vec<&IndexStat> = snapshot
            .indexes_on(&t.schema, &t.name)
            .filter(|i| !i.is_primary_key && !i.is_clustered && i.maintained.unwrap_or(!i.is_disabled))
            .collect();
        if secondary.len() < MANY_INDEXES {
            continue;
        }
        let profile = engine.profile();
        let accounting = profile.index_write_accounting();
        let Some(w) = index_writes_for(snapshot, t, accounting) else { continue };
        // Judged per day; said per day only over 20 hours of counters.
        let writes = w.total / w.days;
        if writes < MANY_WRITES_A_DAY {
            continue;
        }
        let measured = counters_measure_a_day_in(snapshot, w.days, profile);
        let idle: Vec<&IndexStat> = secondary
            .iter()
            .copied()
            .filter(|i| {
                crate::indexes::is_unused_in(snapshot, i, profile)
                    || redundant.contains(&(i.schema.as_str(), i.table.as_str(), i.name.as_str()))
                    || (i.is_disabled
                        && i.maintained == Some(true)
                        && !i.is_unique
                        && !too_new(snapshot, i)
                        && (profile.inactive_index_state(profile.server_policy(&snapshot.server))
                            == culprit_core::IndexState::Invalid
                            || i.reads == Some(0.0)))
            })
            .collect();
        let severity = if idle.is_empty() { Severity::Low } else { Severity::Medium };
        out.push(OverIndexed {
            access: engine,
            table: t,
            secondary: secondary.len(),
            writes: w,
            measured,
            upkeep: accounting,
            severity,
            score: base_score(severity) + (writes.log10() - 4.0).max(0.0) * 3.0,
            confidence: if idle.is_empty() { Confidence::Low } else { Confidence::Medium },
            idle,
        });
    }
    out
}

fn over_indexed_finding(snapshot: &Snapshot, o: OverIndexed<'_>) -> Finding {
    let t = o.table;
    let w = &o.writes;
    let (total, days) = (w.total, w.days);
    let writes = total / days;
    let count = o.secondary.to_string();
    let table_name = t.qualified();
    let mut f = finding("over-indexed", &table_name, Category::Indexes, subject(SubjectKind::Table, &table_name));
    f.facts.refine_role = Some(culprit_core::FindingRole::OverIndexed);
    f.title = t!(
        "check.over_indexed.title",
        table = &t.name,
        count = &count,
        how_many = how_many_in(snapshot, total, days, w.unit(), o.access)
    );
    let index_writes = |noun: &str| how_many_in(snapshot, total * o.secondary as f64, days, noun, o.access);
    let upkeep = match o.upkeep {
        IndexWriteAccounting::Statements => t!(
            "check.over_indexed.summary.upkeep_statements",
            table = &table_name,
            count = &count,
            how_many = how_many_in(snapshot, total, days, w.unit(), o.access)
        ),
        IndexWriteAccounting::NonHotRows => t!(
            "check.over_indexed.summary.upkeep_entries",
            table = &table_name,
            count = &count,
            how_many = index_writes(culprit_core::key!("common.noun.index_entry"))
        ),
        IndexWriteAccounting::Changes => t!(
            "check.over_indexed.summary.upkeep_changes",
            table = &table_name,
            count = &count,
            how_many = index_writes(culprit_core::key!("common.noun.index_change"))
        ),
    };
    let start = match o.idle.as_slice() {
        [] => t!("check.over_indexed.summary.all_read"),
        [one] => t!("check.over_indexed.summary.one_idle", index = &one.name),
        many => t!(
            "check.over_indexed.summary.idle",
            count = many.len().to_string(),
            indexes = format::list(&many.iter().map(|i| i.name.clone()).collect::<Vec<_>>())
        ),
    };
    f.summary = [upkeep, start].join(" ");
    f.severity = o.severity;
    f.impact.score = o.score;
    f.impact.set_label(match (w.statements, o.measured) {
        (true, true) => {
            t!("check.over_indexed.impact.statements_per_day", count = &count, writes = format::count(writes))
        }
        (false, true) => t!("check.over_indexed.impact.rows_per_day", count = &count, writes = format::count(writes)),
        (true, false) => t!("check.over_indexed.impact.statements", count = &count, writes = format::count(total)),
        (false, false) => t!("check.over_indexed.impact.rows", count = &count, writes = format::count(total)),
    });
    f.confidence = o.confidence;
    f.metrics.push(Metric::said(
        culprit_core::key!("check.over_indexed.metric.secondary"),
        o.secondary as f64,
        Unit::Count,
    ));
    f.metrics.push(match (w.statements, o.measured) {
        (true, true) => {
            Metric::said(culprit_core::key!("check.over_indexed.metric.statements_per_day"), writes, Unit::Count)
        }
        (false, true) => {
            Metric::said(culprit_core::key!("check.over_indexed.metric.rows_per_day"), writes, Unit::Count)
        }
        (true, false) => Metric::said(culprit_core::key!("check.over_indexed.metric.statements"), total, Unit::Count),
        (false, false) => Metric::said(culprit_core::key!("check.over_indexed.metric.rows"), total, Unit::Count),
    });
    f.metrics.push(Metric::said(
        culprit_core::key!("check.over_indexed.metric.idle"),
        o.idle.len() as f64,
        Unit::Count,
    ));
    f.fix = Some(Fix {
        summary: if o.idle.is_empty() {
            t!("check.over_indexed.fix.review")
        } else if o.idle.iter().all(|i| i.is_disabled) {
            t!("check.over_indexed.fix.drop_hidden")
        } else {
            t!("check.over_indexed.fix.hide")
        },
        sql: (!o.idle.is_empty())
            .then(|| o.idle.iter().map(|i| hide_index_sql_in(snapshot, i, o.access)).collect::<Vec<_>>().join("\n")),
        cost: None,
    });
    f.verify = vec![t!("check.over_indexed.verify", table = &t.name)];
    f
}

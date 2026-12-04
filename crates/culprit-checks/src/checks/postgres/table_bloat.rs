//! The `table-bloat` check: Tables whose pages hold far fewer rows than they could, estimated from row counts and column widths in pg_stats (no extension needed). Every scan still reads the empty space.

use std::sync::LazyLock;

use culprit_check_kit::{CheckDecl, Decision, Diagnosis, Scan, Verdict, Wording, Words, evidence::Requirement};
use culprit_model::finding::FindingBloat;

use crate::checks::config::kit;
use crate::checks::signals::*;
use crate::evidence::Requirement as Evidence;

pub fn table_bloat_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.table_bloat.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.table_bloat.info.description"),
    }
}

check!(
    TableBloatCheck: table_bloat_info,
    decide = table_bloat, policy = admitted,
    render = table_bloat_finding,
    case<'s> = (EngineAccess, TableBloat<'s>),
    evidence = &[Evidence::Tables(crate::evidence::TableMeasure::Bloat)],
);

pub(super) fn table_heap_bytes(t: &TableStat) -> Option<f64> {
    t.data_bytes.or(t.total_bytes).filter(|b| *b > 0.0)
}

/// Dead rows explain the estimated empty space when their share of the row versions is at least this part of its
/// share: the estimate is good to tens of percent.
pub(crate) const DEAD_EXPLAINS_BLOAT: f64 = 0.9;

/// What table-bloat finds: a table that is mostly empty space, a DEFAULT partition that holds rows, a range-partitioned
/// table about to run out of partitions, or a large B-tree a BRIN index could replace.
#[derive(Clone)]
pub enum TableBloat<'s> {
    Bloated(Bloated<'s>),
    DefaultPartition(DefaultPartition<'s>),
    Expiring(ExpiringPartition),
    Brin(BrinCandidate<'s>),
}

impl TableBloat<'_> {
    fn severity(&self) -> Severity {
        match self {
            TableBloat::Bloated(b) => b.severity,
            TableBloat::DefaultPartition(d) => d.severity,
            TableBloat::Expiring(e) => e.severity,
            TableBloat::Brin(b) => b.severity,
        }
    }
}

/// A table estimated 40% or more empty space (100 MB or more), or 30% of a gigabyte or more.
#[derive(Clone)]
pub struct Bloated<'s> {
    table: &'s TableStat,
    bloat: f64,
    size: f64,
    share: f64,
    /// The share of its row versions that are dead, when they explain the empty space: VACUUM is the fix.
    dead: Option<f64>,
    severity: Severity,
}

/// A DEFAULT partition holding 100,000 rows or 100 MB or more.
#[derive(Clone)]
pub struct DefaultPartition<'s> {
    table: &'s TableStat,
    parent: &'s str,
    rows: f64,
    size: f64,
    severity: Severity,
}

/// A range-partitioned table whose last partition ends within a week, or ended within one, with no DEFAULT or MAXVALUE
/// partition to catch what comes after.
#[derive(Clone)]
pub struct ExpiringPartition {
    parent: String,
    parts: usize,
    last_part: String,
    bound_literal: String,
    days_remaining: f64,
    severity: Severity,
}

/// A large single-column B-tree on an append-only table's time column, which a BRIN index could replace.
#[derive(Clone)]
pub struct BrinCandidate<'s> {
    table: &'s TableStat,
    index: &'s IndexStat,
    column: &'s str,
    rows: f64,
    size: f64,
    index_bytes: f64,
    inserts: f64,
    changes: f64,
    severity: Severity,
}

fn table_bloat(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, TableBloat<'_>)> {
    decide(snapshot, access).into_iter().map(|case| (access, case)).collect()
}

fn decide(snapshot: &Snapshot, access: EngineAccess) -> Vec<TableBloat<'_>> {
    let mut bloated: Vec<Bloated<'_>> = snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let bloat = t.storage.as_ref()?.bloat_bytes?;
            let size = table_heap_bytes(t)?;
            let share = (bloat / size).min(1.0);
            ((bloat >= 100.0 * MB && share >= 0.4) || (bloat >= GB && share >= 0.3)).then_some((t, bloat, size, share))
        })
        .map(|(table, bloat, size, share)| {
            // The estimate counts every byte beyond the live rows, dead rows VACUUM hasn't cleared yet included. When
            // they account for it, VACUUM is the fix, not a rewrite.
            let dead = dead_share(table).filter(|d| *d >= share * DEAD_EXPLAINS_BLOAT);
            let severity = if bloat >= GB && dead.is_none() { Severity::Medium } else { Severity::Low };
            Bloated { table, bloat, size, share, dead, severity }
        })
        .collect();
    bloated.sort_by(|a, b| base_score(b.severity).total_cmp(&base_score(a.severity)));
    bloated.truncate(5);
    let mut cases: Vec<TableBloat<'_>> = bloated.into_iter().map(TableBloat::Bloated).collect();
    cases.extend(default_partitions(snapshot).into_iter().map(TableBloat::DefaultPartition));
    cases.extend(expiring_partitions(snapshot, access).into_iter().map(TableBloat::Expiring));
    cases.extend(brin_opportunities(snapshot, access).into_iter().map(TableBloat::Brin));
    cases.sort_by(|a, b| base_score(b.severity()).total_cmp(&base_score(a.severity())));
    cases
}

fn table_bloat_finding(_: &Snapshot, (access, case): (EngineAccess, TableBloat<'_>)) -> Finding {
    let dialect = access.profile().dialect();
    let words = words(&case, |schema, table| dialect.qualified(&[schema, table]), |ident| dialect.quote(ident));
    let verdict = verdict(&case);
    kit::legacy("table-bloat", evidence(case), verdict, words)
}

fn verdict(case: &TableBloat<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: case.severity(),
        confidence: match case {
            TableBloat::DefaultPartition(_) | TableBloat::Expiring(_) => Confidence::High,
            TableBloat::Bloated(_) | TableBloat::Brin(_) => Confidence::Medium,
        },
        actionability: Default::default(),
    }
}

fn evidence(case: TableBloat<'_>) -> Decision<TableBloat<'_>> {
    let (key, kind, name, metrics, bloat) = match &case {
        TableBloat::Bloated(row) => {
            let name = row.table.qualified();
            (
                name.clone(),
                SubjectKind::Table,
                name,
                vec![
                    kit::numeric(culprit_core::key!("check.table_bloat.metric.empty"), row.bloat, Unit::Bytes),
                    kit::numeric(culprit_core::key!("check.table_bloat.metric.size"), row.size, Unit::Bytes),
                    kit::numeric(culprit_core::key!("check.table_bloat.metric.share"), row.share, Unit::Ratio),
                ],
                Some(FindingBloat { bytes: row.bloat, share: row.share }),
            )
        }
        TableBloat::DefaultPartition(row) => {
            let name = row.table.qualified();
            let metrics = [
                (row.rows > 0.0).then(|| {
                    kit::numeric(culprit_core::key!("check.table_bloat.default.metric.rows"), row.rows, Unit::Rows)
                }),
                (row.size > 0.0).then(|| kit::numeric(culprit_core::key!("common.metric.size"), row.size, Unit::Bytes)),
            ]
            .into_iter()
            .flatten()
            .collect();
            (format!("default-partition:{name}"), SubjectKind::Table, name, metrics, None)
        }
        TableBloat::Expiring(row) => (
            format!("expiring-partition:{}", row.parent),
            SubjectKind::Table,
            row.parent.clone(),
            vec![
                kit::numeric(
                    culprit_core::key!("check.table_bloat.partition.metric.partitions"),
                    row.parts as f64,
                    Unit::Count,
                ),
                kit::numeric(
                    culprit_core::key!("check.table_bloat.partition.metric.days"),
                    row.days_remaining.max(0.0),
                    Unit::Days,
                ),
            ],
            None,
        ),
        TableBloat::Brin(row) => {
            let name = format!("{}.{}", row.table.qualified(), row.index.name);
            (
                format!("brin-candidate:{name}"),
                SubjectKind::Index,
                name,
                vec![
                    kit::numeric(
                        culprit_core::key!("check.table_bloat.brin.metric.index_size"),
                        row.index_bytes,
                        Unit::Bytes,
                    ),
                    kit::numeric(culprit_core::key!("check.table_bloat.brin.metric.rows"), row.rows, Unit::Rows),
                    kit::numeric(culprit_core::key!("check.table_bloat.brin.metric.inserts"), row.inserts, Unit::Rows),
                ],
                None,
            )
        }
    };
    let mut decision = kit::decision(case, key, subject(kind, name));
    decision.facts.bloat = bloat;
    decision.evidence.metrics = metrics;
    decision
}

fn words(case: &TableBloat<'_>, qualified: impl Fn(&str, &str) -> String, quote: impl Fn(&str) -> String) -> Words {
    match case {
        TableBloat::Bloated(row) => bloated_words(row, qualified),
        TableBloat::DefaultPartition(row) => default_partition_words(row),
        TableBloat::Expiring(row) => expiring_partition_words(row),
        TableBloat::Brin(row) => brin_words(row, qualified, quote),
    }
}

fn bloated_words(b: &Bloated<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let Bloated { table: t, bloat, size, share, dead, .. } = *b;
    let mut words = Words::default();
    words.title =
        t!("check.table_bloat.title", table = &t.name, share = format::percent(share), bloat = format::bytes(bloat));
    let mut summary = vec![t!(
        "check.table_bloat.summary.estimate",
        table = &t.name,
        needed = format::bytes((size - bloat).max(0.0)),
        size = format::bytes(size)
    )];
    if let Some(d) = dead {
        summary.push(t!("check.table_bloat.summary.dead", share = format::percent(d)));
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.table_bloat.impact", bloat = format::bytes(bloat));
    words.metric_labels = vec![
        t!("check.table_bloat.metric.empty"),
        t!("check.table_bloat.metric.size"),
        t!("check.table_bloat.metric.share"),
    ];
    let target = qualified(&t.schema, &t.name);
    words.fix = Some(if dead.is_some() {
        Fix {
            summary: t!("check.table_bloat.fix.vacuum"),
            sql: Some(format!("VACUUM (ANALYZE) {target};")),
            cost: Some(t!("check.table_bloat.fix.vacuum_cost")),
        }
    } else {
        Fix {
            summary: t!("check.table_bloat.fix.rewrite"),
            sql: Some(format!(
                "-- Exact numbers (needs the pgstattuple extension)\nSELECT * FROM pgstattuple('{}');\n-- Rewrite offline: blocks reads and writes until it finishes\n-- VACUUM (FULL, ANALYZE) {target};",
                target.replace('\'', "''")
            )),
            cost: Some(t!("check.table_bloat.fix.rewrite_cost")),
        }
    });
    words.verify = vec![t!("check.table_bloat.verify")];
    words
}

/// The range-partitioned tables whose last partition ends, or ended, within a week. sequence-capacity reports them on
/// engines table-bloat doesn't run on.
pub(crate) fn expiring_partitions(snapshot: &Snapshot, access: EngineAccess) -> Vec<ExpiringPartition> {
    if access.profile().partition_tail() != culprit_core::engines::PartitionTail::FromCatalog {
        return Vec::new();
    }
    let Some(now_epoch) = parse_epoch_seconds(snapshot.taken_at.as_str()) else {
        return Vec::new();
    };
    let mut by_parent: std::collections::BTreeMap<String, Vec<(String, String)>> = std::collections::BTreeMap::new();
    for t in &snapshot.tables {
        if let Some(parent) = t.partition_of.as_deref() {
            if let Some(bound) = t.storage.as_ref().and_then(|s| s.partition_bounds().into_iter().next()) {
                let parent_qual = if parent.contains('.') || t.schema.is_empty() {
                    parent.to_string()
                } else {
                    format!("{}.{parent}", t.schema)
                };
                let entry = by_parent.entry(parent_qual).or_default();
                if !entry.iter().any(|(name, _)| name == &t.name) {
                    entry.push((t.name.clone(), bound.to_string()));
                }
            }
        } else if let Some(storage) = t.storage.as_ref() {
            let parent = t.qualified();
            for bound in storage.partition_bounds() {
                let (expr, part_name) = bound
                    .rsplit_once("):")
                    .map(|(left, right)| (format!("{left})"), right.to_string()))
                    .unwrap_or_else(|| (bound.to_string(), t.name.clone()));
                let entry = by_parent.entry(parent.clone()).or_default();
                if !entry.iter().any(|(name, _)| name == &part_name) {
                    entry.push((part_name, expr));
                }
            }
        }
    }
    by_parent
        .into_iter()
        .filter_map(|(parent, parts)| {
            let mut parsed = Vec::with_capacity(parts.len());
            for (part_name, bound) in &parts {
                if bound.eq_ignore_ascii_case("default") || bound.to_ascii_uppercase().contains("MAXVALUE") {
                    return None;
                }
                let (literal, epoch) = parse_range_upper_bound(bound)?;
                parsed.push((part_name.as_str(), literal, epoch));
            }
            let (last_part, bound_literal, max_epoch) = parsed.into_iter().max_by(|a, b| a.2.total_cmp(&b.2))?;
            let days_remaining = (max_epoch - now_epoch) / 86_400.0;
            if !(-7.0..=7.0).contains(&days_remaining) {
                return None;
            }
            Some(ExpiringPartition {
                last_part: last_part.to_string(),
                parts: parts.len(),
                parent,
                bound_literal,
                days_remaining,
                severity: if days_remaining <= 2.0 { Severity::High } else { Severity::Medium },
            })
        })
        .collect()
}

/// An expiring partition, worded. Its finding is table-bloat's, whichever check reports it.
pub(crate) fn expiring_partition_finding(_: &Snapshot, e: ExpiringPartition) -> Finding {
    let words = expiring_partition_words(&e);
    let case = TableBloat::Expiring(e);
    let verdict = verdict(&case);
    kit::legacy("table-bloat", evidence(case), verdict, words)
}

fn expiring_partition_words(e: &ExpiringPartition) -> Words {
    let parent = &e.parent;
    let parent_short = parent.rsplit('.').next().unwrap_or(parent);
    let last_part = &e.last_part;
    let bound_literal = &e.bound_literal;
    let bound_date = bound_literal.get(..10).unwrap_or(bound_literal);
    let (parts, days_remaining) = (e.parts, e.days_remaining);
    let mut words = Words::default();
    if days_remaining > 0.0 {
        words.title = t!(
            "check.table_bloat.partition.title.ends",
            parent = parent_short,
            part = last_part,
            date = bound_date,
            days = format::days(days_remaining)
        );
        words.impact_label = t!("check.table_bloat.partition.impact.ends", days = format::days(days_remaining));
    } else {
        words.title =
            t!("check.table_bloat.partition.title.ended", parent = parent_short, part = last_part, date = bound_date);
        words.impact_label = t!("check.table_bloat.partition.impact.ended", date = bound_date);
    }
    words.summary =
        t!("check.table_bloat.partition.summary", parent = parent, n = parts, part = last_part, bound = bound_literal);
    words.metric_labels =
        vec![t!("check.table_bloat.partition.metric.partitions"), t!("check.table_bloat.partition.metric.days")];
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.partition.fix", parent = parent, bound = bound_literal),
        sql: None,
        cost: Some(t!("check.table_bloat.partition.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.partition.verify", parent = parent)];
    words
}

fn parse_range_upper_bound(bound: &str) -> Option<(String, f64)> {
    let upper = bound.to_ascii_uppercase();
    let after = if upper.starts_with("FOR VALUES FROM") {
        let to_pos = upper.find(" TO (")?;
        bound.get(to_pos + 5..)?.trim_start()
    } else {
        let less_pos = upper.find("VALUES LESS THAN")?;
        let rest = bound.get(less_pos + "VALUES LESS THAN".len()..)?.trim_start();
        rest.strip_prefix('(')?.trim_start()
    };
    let literal = after.strip_prefix('\'')?.split('\'').next()?.trim();
    if literal.is_empty() {
        return None;
    }
    let epoch = if literal.contains(['T', ' ']) {
        parse_epoch_seconds(literal)?
    } else if literal.len() == 10 {
        parse_epoch_seconds(&format!("{literal}T00:00:00Z"))?
    } else {
        return None;
    };
    Some((literal.to_string(), epoch))
}
fn is_time_series_column(snapshot: &Snapshot, schema: &str, table: &str, col_name: &str) -> bool {
    if col_name.is_empty() || !col_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    if snapshot.columns.iter().any(|c| {
        c.schema == schema
            && c.table == table
            && c.name.eq_ignore_ascii_case(col_name)
            && (c.data_type.to_ascii_lowercase().contains("timestamp") || c.data_type.eq_ignore_ascii_case("date"))
    }) {
        return true;
    }
    matches!(
        col_name.to_ascii_lowercase().as_str(),
        "created_at" | "inserted_at" | "occurred_at" | "logged_at" | "recorded_at" | "event_time" | "timestamp"
    )
}

fn default_partitions(snapshot: &Snapshot) -> Vec<DefaultPartition<'_>> {
    snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let parent = t.partition_of.as_deref()?;
            let is_default = t.storage.as_ref().is_some_and(|s| s.is_default_partition());
            if !is_default {
                return None;
            }
            let rows = t.rows.or_else(|| t.storage.as_ref().and_then(|s| s.planner_rows)).unwrap_or(0.0);
            let size = table_heap_bytes(t).unwrap_or(0.0);
            if rows < 100_000.0 && size < 100.0 * MB {
                return None;
            }
            let severity = if rows >= 1_000_000.0 || size >= GB { Severity::Medium } else { Severity::Low };
            Some(DefaultPartition { table: t, parent, rows, size, severity })
        })
        .collect()
}

fn default_partition_words(d: &DefaultPartition<'_>) -> Words {
    let DefaultPartition { table: t, parent, rows, size, .. } = *d;
    let mut words = Words::default();
    let (count, bytes) = (format::count(rows), format::bytes(size));
    words.title = if size > 0.0 {
        t!("check.table_bloat.default.title_size", name = &t.name, rows = &count, size = &bytes)
    } else {
        t!("check.table_bloat.default.title", name = &t.name, rows = &count)
    };
    words.impact_label = if size > 0.0 {
        t!("check.table_bloat.default.impact_size", size = &bytes)
    } else {
        t!("check.table_bloat.default.impact_rows", rows = &count)
    };
    words.summary = if size > 0.0 {
        t!("check.table_bloat.default.summary_size", name = &t.name, parent = parent, rows = &count, size = &bytes)
    } else {
        t!("check.table_bloat.default.summary", name = &t.name, parent = parent, rows = &count)
    };
    if rows > 0.0 {
        words.metric_labels.push(t!("check.table_bloat.default.metric.rows"));
    }
    if size > 0.0 {
        words.metric_labels.push(t!("common.metric.size"));
    }
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.default.fix", parent = parent, name = &t.name),
        sql: None,
        cost: Some(t!("check.table_bloat.default.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.default.verify", name = &t.name)];
    words
}

fn brin_opportunities(snapshot: &Snapshot, access: EngineAccess) -> Vec<BrinCandidate<'_>> {
    if access.id() != culprit_core::engine_ids::POSTGRES {
        return Vec::new();
    }
    let mut out = Vec::new();
    for t in &snapshot.tables {
        let rows = t.rows.or_else(|| t.storage.as_ref().and_then(|s| s.planner_rows)).unwrap_or(0.0);
        let size = table_heap_bytes(t).unwrap_or(0.0);
        if !rows.is_finite() || !size.is_finite() || rows < 5_000_000.0 || size < 500.0 * MB {
            continue;
        }
        let table_qual = t.qualified();
        // Skip partitioned parent tables (where CREATE INDEX CONCURRENTLY is invalid in PostgreSQL).
        if snapshot.tables.iter().any(|child| child.partition_of.as_deref() == Some(table_qual.as_str()))
            || t.storage.as_ref().is_some_and(|s| !s.partition_bounds().is_empty() && t.partition_of.is_none())
        {
            continue;
        }
        let inserts = t.inserts.unwrap_or(0.0);
        let updates = t.updates.unwrap_or(0.0);
        let deletes = t.deletes.unwrap_or(0.0);
        if !inserts.is_finite()
            || !updates.is_finite()
            || !deletes.is_finite()
            || inserts < 0.0
            || updates < 0.0
            || deletes < 0.0
        {
            continue;
        }
        let total_writes = inserts + updates + deletes;
        if !total_writes.is_finite() || total_writes < 100_000.0 || (updates + deletes) / total_writes > 0.02 {
            continue;
        }
        if t.dead_rows.unwrap_or(0.0) / rows > 0.02 {
            continue;
        }
        for idx in &snapshot.indexes {
            if idx.schema != t.schema || idx.table != t.name {
                continue;
            }
            // Skip unique/PK/disabled/partial/covering/custom-opclass/partitioned or unused indexes (which unused-index handles).
            if idx.is_unique
                || idx.is_primary_key
                || idx.is_disabled
                || idx.filter.is_some()
                || !idx.include.is_empty()
                || idx.opclasses.is_some()
                || idx.partition_of.is_some()
                || idx.reads == Some(0.0)
                || idx.columns.len() != 1
                || (!idx.kind.is_empty() && !idx.kind.eq_ignore_ascii_case("btree"))
            {
                continue;
            }
            let Some(idx_bytes) = idx.size_bytes.filter(|b| b.is_finite() && *b >= 100.0 * MB) else {
                continue;
            };
            let col_name = culprit_core::strip_direction(&idx.columns[0]);
            if !is_time_series_column(snapshot, &t.schema, &t.name, col_name) {
                continue;
            }
            let has_brin = snapshot.indexes.iter().any(|other| {
                other.schema == t.schema
                    && other.table == t.name
                    && other.kind.eq_ignore_ascii_case("brin")
                    && other.key_names().first().is_some_and(|k| k.eq_ignore_ascii_case(col_name))
            });
            if has_brin {
                continue;
            }
            out.push(BrinCandidate {
                table: t,
                index: idx,
                column: col_name,
                rows,
                size,
                index_bytes: idx_bytes,
                inserts,
                changes: updates + deletes,
                severity: if idx_bytes >= GB { Severity::Medium } else { Severity::Low },
            });
        }
    }
    out
}

fn brin_words(
    b: &BrinCandidate<'_>,
    qualified: impl Fn(&str, &str) -> String,
    quote: impl Fn(&str) -> String,
) -> Words {
    let BrinCandidate { table: t, index: idx, column: col_name, rows, size, index_bytes, inserts, changes, .. } = *b;
    let mut words = Words::default();
    let index_size = format::bytes(index_bytes);
    words.title = t!("check.table_bloat.brin.title", index = &idx.name, table = &t.name, size = &index_size);
    words.impact_label = t!("check.table_bloat.brin.impact", size = &index_size);
    words.summary = t!(
        "check.table_bloat.brin.summary",
        table = &t.name,
        rows = format::count(rows),
        size = format::bytes(size),
        share = format::percent(inserts / (inserts + changes)),
        inserts = format::count(inserts),
        changes = format::count(changes),
        index = &idx.name,
        index_size = &index_size,
        column = col_name
    );
    words.metric_labels = vec![
        t!("check.table_bloat.brin.metric.index_size"),
        t!("check.table_bloat.brin.metric.rows"),
        t!("check.table_bloat.brin.metric.inserts"),
    ];
    let target = qualified(&t.schema, &t.name);
    let brin_name = quote(&format!("ix_{}_{}_brin", t.name, col_name));
    let quoted_col = quote(col_name);
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.brin.fix", column = col_name, index = &idx.name),
        sql: Some(format!("CREATE INDEX CONCURRENTLY {brin_name} ON {target} USING brin ({quoted_col});")),
        cost: Some(t!("check.table_bloat.brin.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.brin.verify", brin = brin_name.trim_matches('"'), index = &idx.name)];
    words
}

pub struct TableBloatDiagnosis<'a>(kit::Bound<Vec<TableBloat<'a>>>);

impl<'a> TableBloatDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::POSTGRES)?;
        kit::Bound::from_snapshot(snapshot, decide(snapshot, access)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("table-bloat", Category::Maintenance, kit::POSTGRES);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .tables
            .iter()
            .any(|table| table.storage.as_ref().is_some_and(|storage| storage.bloat_bytes.is_some()))
    })];
    declaration
});

impl<'a> Diagnosis for TableBloatDiagnosis<'a> {
    type Case<'s> = TableBloat<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<TableBloat<'a>>>> {
        Ok(self.0.read(scan)?.iter().cloned().map(evidence).collect())
    }

    fn verdict(&self, case: &TableBloat<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &TableBloat<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]), |ident| wording.quote_identifier(ident))
    }
}

culprit_check_kit::diagnose!(TableBloatDiagnosis<'_>);

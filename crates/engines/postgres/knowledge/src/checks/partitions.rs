//! PostgreSQL range and append-only catalog decisions.

use culprit_model::{
    Severity,
    catalog::{ColumnInfo, IndexStat, TableStat},
    finding::Confidence,
    format, t,
};

use super::{Verdict, Words};

const MIB: f64 = 1024.0 * 1024.0;

#[derive(Clone)]
pub struct DefaultPartition<'a> {
    pub table: &'a TableStat,
    pub parent: &'a str,
    pub rows: f64,
    pub heap_bytes: f64,
    pub verdict: Verdict,
}

pub fn default_partition(table: &TableStat, heap_bytes: Option<f64>) -> Option<DefaultPartition<'_>> {
    let parent = table.partition_of.as_deref()?;
    let storage = table.storage.as_ref()?;
    if !storage.parsed_options().partition_bounds().any(|bound| bound.eq_ignore_ascii_case("default")) {
        return None;
    }
    let rows = table.rows.or(storage.planner_rows).unwrap_or(0.0);
    let heap_bytes = heap_bytes.unwrap_or(0.0);
    if rows < 100_000.0 && heap_bytes < 100.0 * MIB {
        return None;
    }
    let severity = if rows >= 1_000_000.0 || heap_bytes >= 1024.0 * MIB { Severity::Medium } else { Severity::Low };
    Some(DefaultPartition { table, parent, rows, heap_bytes, verdict: Verdict::improve(severity, Confidence::High) })
}

impl DefaultPartition<'_> {
    pub fn words(&self) -> Words {
        let name = &self.table.name;
        let count = format::count(self.rows);
        if self.heap_bytes > 0.0 {
            let size = format::bytes(self.heap_bytes);
            Words {
                title: t!("check.table_bloat.default.title_size", name = name, rows = &count, size = &size),
                summary: t!(
                    "check.table_bloat.default.summary_size",
                    name = name,
                    parent = self.parent,
                    rows = &count,
                    size = &size
                ),
            }
        } else {
            Words {
                title: t!("check.table_bloat.default.title", name = name, rows = &count),
                summary: t!("check.table_bloat.default.summary", name = name, parent = self.parent, rows = &count),
            }
        }
    }
}

pub struct ExpiringPartition<'a> {
    pub last_part: &'a str,
    pub parts: usize,
    pub bound_literal: String,
    pub days_remaining: f64,
    pub verdict: Verdict,
}

/// The caller supplies one complete parent inventory in catalog order.
pub fn partition_tail<'a>(parts: &'a [(String, String)], taken_at: &str) -> Option<ExpiringPartition<'a>> {
    let now = format::epoch_seconds(taken_at)?;
    let mut bounds = Vec::with_capacity(parts.len());
    for (name, bound) in parts {
        if bound.eq_ignore_ascii_case("default") || bound.to_ascii_uppercase().contains("MAXVALUE") {
            return None;
        }
        let (literal, at) = parse_range_upper_bound(bound)?;
        bounds.push((name, literal, at));
    }
    let (last_part, bound_literal, end) = bounds.into_iter().max_by(|a, b| a.2.total_cmp(&b.2))?;
    let days_remaining = (end - now) / 86_400.0;
    if !(-7.0..=7.0).contains(&days_remaining) {
        return None;
    }
    let severity = if days_remaining <= 2.0 { Severity::High } else { Severity::Medium };
    Some(ExpiringPartition {
        last_part,
        parts: parts.len(),
        bound_literal,
        days_remaining,
        verdict: Verdict::improve(severity, Confidence::High),
    })
}

impl ExpiringPartition<'_> {
    pub fn words(&self, parent: &str, parent_short: &str) -> Words {
        let date = self.bound_literal.get(..10).unwrap_or(&self.bound_literal);
        let title = if self.days_remaining > 0.0 {
            t!(
                "check.table_bloat.partition.title.ends",
                parent = parent_short,
                part = self.last_part,
                date = date,
                days = format::days(self.days_remaining)
            )
        } else {
            t!("check.table_bloat.partition.title.ended", parent = parent_short, part = self.last_part, date = date)
        };
        Words {
            title,
            summary: t!(
                "check.table_bloat.partition.summary",
                parent = parent,
                n = self.parts,
                part = self.last_part,
                bound = &self.bound_literal
            ),
        }
    }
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
        format::epoch_seconds(literal)?
    } else if literal.len() == 10 {
        format::epoch_seconds(&format!("{literal}T00:00:00Z"))?
    } else {
        return None;
    };
    Some((literal.to_string(), epoch))
}

pub struct BrinCandidate<'a> {
    pub table: &'a TableStat,
    pub index: &'a IndexStat,
    pub column: &'a str,
    pub rows: f64,
    pub heap_bytes: f64,
    pub index_bytes: f64,
    pub inserts: f64,
    pub changes: f64,
    pub verdict: Verdict,
}

/// The caller supplies the qualified catalog for one database.
pub fn brin_candidate<'a>(
    table: &'a TableStat,
    index: &'a IndexStat,
    columns: &[ColumnInfo],
    indexes: &[IndexStat],
    parent: bool,
    heap_bytes: Option<f64>,
) -> Option<BrinCandidate<'a>> {
    let rows = table.rows.or_else(|| table.storage.as_ref()?.planner_rows)?;
    let size = heap_bytes?;
    if parent || !rows.is_finite() || !size.is_finite() || rows < 5_000_000.0 || size < 500.0 * MIB {
        return None;
    }
    let inserts = table.inserts.unwrap_or(0.0);
    let updates = table.updates.unwrap_or(0.0);
    let deletes = table.deletes.unwrap_or(0.0);
    let changes = updates + deletes;
    let writes = inserts + changes;
    if ![inserts, updates, deletes, writes].into_iter().all(|n| n.is_finite() && n >= 0.0)
        || writes < 100_000.0
        || changes / writes > 0.02
        || table.dead_rows.unwrap_or(0.0) / rows > 0.02
    {
        return None;
    }
    if index.schema != table.schema
        || index.table != table.name
        || index.is_unique
        || index.is_primary_key
        || index.is_disabled
        || index.filter.is_some()
        || !index.include.is_empty()
        || index.opclasses.is_some()
        || index.partition_of.is_some()
        || index.reads == Some(0.0)
        || index.columns.len() != 1
        || (!index.kind.is_empty() && !index.kind.eq_ignore_ascii_case("btree"))
    {
        return None;
    }
    let bytes = index.size_bytes.filter(|bytes| bytes.is_finite() && *bytes >= 100.0 * MIB)?;
    let column = culprit_model::dialect::grammar::strip_direction(&index.columns[0]);
    if !is_time_series_column(columns, &table.schema, &table.name, column)
        || indexes.iter().any(|other| {
            other.schema == table.schema
                && other.table == table.name
                && other.kind.eq_ignore_ascii_case("brin")
                && other.key_names().first().is_some_and(|key| key.eq_ignore_ascii_case(column))
        })
    {
        return None;
    }
    let severity = if bytes >= 1024.0 * MIB { Severity::Medium } else { Severity::Low };
    Some(BrinCandidate {
        table,
        index,
        column,
        rows,
        heap_bytes: size,
        index_bytes: bytes,
        inserts,
        changes,
        verdict: Verdict::improve(severity, Confidence::Medium),
    })
}

impl BrinCandidate<'_> {
    pub fn words(&self) -> Words {
        let size = format::bytes(self.index_bytes);
        Words {
            title: t!("check.table_bloat.brin.title", index = &self.index.name, table = &self.table.name, size = &size),
            summary: t!(
                "check.table_bloat.brin.summary",
                table = &self.table.name,
                rows = format::count(self.rows),
                size = format::bytes(self.heap_bytes),
                share = format::percent(self.inserts / (self.inserts + self.changes)),
                inserts = format::count(self.inserts),
                changes = format::count(self.changes),
                index = &self.index.name,
                index_size = &size,
                column = self.column
            ),
        }
    }
}

fn is_time_series_column(columns: &[ColumnInfo], schema: &str, table: &str, col_name: &str) -> bool {
    if col_name.is_empty() || !col_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    if columns.iter().any(|c| {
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

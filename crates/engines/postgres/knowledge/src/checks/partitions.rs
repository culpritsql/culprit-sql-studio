//! PostgreSQL range and append-only catalog decisions.

use culprit_model::{Severity, catalog::TableStat, format, t};

use culprit_check_kit::Words;

const MIB: f64 = 1024.0 * 1024.0;

#[derive(Clone)]
pub struct DefaultPartition<'a> {
    pub table: &'a TableStat,
    pub parent: &'a str,
    pub rows: f64,
    pub heap_bytes: f64,
    pub severity: Severity,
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
    Some(DefaultPartition { table, parent, rows, heap_bytes, severity })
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
                ..Default::default()
            }
        } else {
            Words {
                title: t!("check.table_bloat.default.title", name = name, rows = &count),
                summary: t!("check.table_bloat.default.summary", name = name, parent = self.parent, rows = &count),
                ..Default::default()
            }
        }
    }
}

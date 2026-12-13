//! A replacement candidate needs observed writes and dead rows. A conventional
//! timestamp key is a hint only where its catalog declaration was not captured.
use super::{BrinCandidate, GB, MB, table_heap_bytes};
use culprit_model::{
    Severity,
    catalog::{ColumnInfo, IndexStat, TableStat},
    snapshot::SnapshotBaseFields,
};

const MIN_ROWS: f64 = 5_000_000.0;
const MIN_TABLE_BYTES: f64 = 500.0 * MB;
const MIN_INDEX_BYTES: f64 = 100.0 * MB;
const MIN_WRITES: f64 = 100_000.0;
const MAX_CHANGE_SHARE: f64 = 0.02;
const MAX_DEAD_SHARE: f64 = 0.02;

#[derive(Clone, Copy)]
pub(super) enum TemporalKey<'a> {
    Observed(&'a ColumnInfo),
    Inferred(&'a str),
}

impl<'a> TemporalKey<'a> {
    pub(super) fn name(self) -> &'a str {
        match self {
            Self::Observed(column) => &column.name,
            Self::Inferred(name) => name,
        }
    }

    fn from_catalog(name: &'a str, table: &TableStat, columns: &'a [ColumnInfo]) -> Option<Self> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let mut matches = columns
            .iter()
            .filter(|column| column.schema == table.schema && column.table == table.name && column.name == name);
        if let Some(column) = matches.next() {
            let time = column.data_type.to_ascii_lowercase().contains("timestamp")
                || column.data_type.eq_ignore_ascii_case("date");
            return (matches.next().is_none() && time).then_some(Self::Observed(column));
        }
        matches!(
            name.to_ascii_lowercase().as_str(),
            "created_at" | "inserted_at" | "occurred_at" | "logged_at" | "recorded_at" | "event_time" | "timestamp"
        )
        .then_some(Self::Inferred(name))
    }
}

struct AppendActivity {
    inserts: f64,
    changes: f64,
}

fn append_activity(table: &TableStat, rows: f64) -> Option<AppendActivity> {
    let (inserts, updates, deletes, dead) = (table.inserts?, table.updates?, table.deletes?, table.dead_rows?);
    let changes = updates + deletes;
    let writes = inserts + changes;
    if ![inserts, updates, deletes, dead, writes].into_iter().all(|value| value.is_finite() && value >= 0.0)
        || writes < MIN_WRITES
        || changes / writes > MAX_CHANGE_SHARE
        || dead / rows > MAX_DEAD_SHARE
    {
        return None;
    }
    Some(AppendActivity { inserts, changes })
}

fn partition_parent(table: &TableStat, catalog: &[TableStat]) -> bool {
    let qualified = table.qualified();
    catalog.iter().any(|child| child.partition_of.as_deref() == Some(qualified.as_str()))
        || table.storage.as_ref().is_some_and(|storage| {
            storage.parsed_options().partition_bounds().next().is_some() && table.partition_of.is_none()
        })
}

fn candidate_index(table: &TableStat, index: &IndexStat) -> Option<f64> {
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
    index.size_bytes.filter(|bytes| bytes.is_finite() && *bytes >= MIN_INDEX_BYTES)
}

fn already_covered(table: &TableStat, column: &str, indexes: &[IndexStat]) -> bool {
    indexes.iter().any(|index| {
        index.schema == table.schema
            && index.table == table.name
            && index.kind.eq_ignore_ascii_case("brin")
            && index.key_names().first().is_some_and(|name| *name == column)
    })
}

pub(super) fn opportunities(snapshot: &SnapshotBaseFields) -> Vec<BrinCandidate<'_>> {
    let mut candidates = Vec::new();
    for table in &snapshot.tables {
        let Some(rows) = table.rows.or_else(|| table.storage.as_ref()?.planner_rows) else { continue };
        let Some(size) = table_heap_bytes(table) else { continue };
        if !rows.is_finite() || !size.is_finite() || rows < MIN_ROWS || size < MIN_TABLE_BYTES {
            continue;
        }
        let Some(activity) = append_activity(table, rows) else { continue };
        if partition_parent(table, &snapshot.tables) {
            continue;
        }
        for index in &snapshot.indexes {
            let Some(index_bytes) = candidate_index(table, index) else { continue };
            let name = culprit_model::dialect::grammar::strip_direction(&index.columns[0]);
            let Some(column) = TemporalKey::from_catalog(name, table, &snapshot.columns) else { continue };
            if already_covered(table, name, &snapshot.indexes) {
                continue;
            }
            candidates.push(BrinCandidate {
                table,
                index,
                column,
                rows,
                size,
                index_bytes,
                inserts: activity.inserts,
                changes: activity.changes,
                severity: if index_bytes >= GB { Severity::Medium } else { Severity::Low },
            });
        }
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_append_limits_are_inclusive_and_invalid_counts_never_support_replacement() {
        let mut table = crate::catalog_scan::project_table(&Default::default(), |_| None);
        table.inserts = Some(98_000.0);
        table.updates = Some(2_000.0);
        table.deletes = Some(0.0);
        table.dead_rows = Some(100_000.0);
        let activity = append_activity(&table, MIN_ROWS).unwrap();
        assert_eq!((activity.inserts, activity.changes), (98_000.0, 2_000.0));
        table.updates = Some(2_001.0);
        assert!(append_activity(&table, MIN_ROWS).is_none());
        table.updates = Some(2_000.0);
        for dead_rows in [None, Some(-1.0), Some(f64::NAN), Some(100_001.0)] {
            table.dead_rows = dead_rows;
            assert!(append_activity(&table, MIN_ROWS).is_none());
        }
        table.dead_rows = Some(0.0);
        table.inserts = Some(f64::MAX);
        table.updates = Some(f64::MAX);
        assert!(append_activity(&table, MIN_ROWS).is_none());
    }
}

//! Identity and observations used when comparing a catalog to another point in time or another environment.
use std::collections::BTreeMap;

use culprit_model::catalog::{ForeignKey, Setting, TableOptions, TableStat};

use crate::indexes::catalog::SearchIndex;

use crate::table_catalog::{TableKey, folded_key as key};

/// An empty suffix preserves the trigger identity but supplies no evidence of a changed event.
pub(super) fn trigger_events_changed(before: &str, after: &str) -> bool {
    !before.is_empty() && !after.is_empty() && !before.eq_ignore_ascii_case(after)
}

pub(super) fn trigger_event_label(events: &str) -> &str {
    if events.is_empty() { "—" } else { events }
}

/// Match settings in the caller's display order. Native measurement exclusions and
/// setting names share the same case-insensitive identity in history and drift.
pub(super) fn changed_settings<'a>(
    settings: impl IntoIterator<Item = &'a Setting>,
    counterparts: impl IntoIterator<Item = &'a Setting>,
    measurements: &[&str],
) -> impl Iterator<Item = (&'a Setting, &'a Setting)> {
    let mut by_name = BTreeMap::new();
    for other in counterparts {
        by_name.entry(other.name.to_ascii_lowercase()).or_insert(other);
    }
    settings.into_iter().filter_map(move |setting| {
        if measurements.iter().any(|name| name.eq_ignore_ascii_case(&setting.name)) {
            return None;
        }
        let other = *by_name.get(&setting.name.to_ascii_lowercase())?;
        (!setting.value.trim().eq_ignore_ascii_case(other.value.trim())).then_some((setting, other))
    })
}

#[derive(Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(super) struct ForeignKeyDefinition {
    table: TableKey,
    columns: Vec<String>,
    target: TableKey,
    target_columns: Vec<String>,
}

impl From<&ForeignKey> for ForeignKeyDefinition {
    fn from(fk: &ForeignKey) -> Self {
        let names = |columns: &[String]| columns.iter().map(|name| name.to_ascii_lowercase()).collect();
        Self {
            table: key(&fk.schema, &fk.table),
            columns: names(&fk.columns),
            target: key(&fk.ref_schema, &fk.ref_table),
            target_columns: names(&fk.ref_columns),
        }
    }
}

pub(super) struct Table<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub rows: Option<f64>,
    pub seq_scans: Option<f64>,
    pub index_scans: Option<f64>,
    pub inserts: Option<f64>,
    pub updates: Option<f64>,
    pub deletes: Option<f64>,
    pub last_analyze: Option<&'a str>,
    pub options: TableOptions<'a>,
}

impl Table<'_> {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

/// A table's native storage can supply options. Its indexes retain their
/// admitted key layout and ordinal for target-specific creation advice.
pub struct Catalog<'a> {
    pub(super) tables: Vec<Table<'a>>,
    pub(super) indexes: Vec<SearchIndex<'a>>,
}

impl<'a> Catalog<'a> {
    pub fn new<S: 'a>(
        tables: impl Iterator<Item = &'a TableStat<S>>,
        options: impl Fn(&'a S) -> TableOptions<'a>,
        indexes: impl Iterator<Item = SearchIndex<'a>>,
    ) -> Self {
        let tables = tables
            .map(|table| Table {
                schema: &table.schema,
                name: &table.name,
                rows: table.rows,
                seq_scans: table.seq_scans,
                index_scans: table.index_scans,
                inserts: table.inserts,
                updates: table.updates,
                deletes: table.deletes,
                last_analyze: table.last_analyze.as_deref(),
                options: table.storage.as_ref().map(&options).unwrap_or_default(),
            })
            .collect();
        Self { tables, indexes: indexes.collect() }
    }

    pub(super) fn keyed_tables(&self) -> impl Iterator<Item = (TableKey, &Table<'a>)> {
        self.tables.iter().map(|row| (key(row.schema, row.name), row))
    }

    pub(super) fn table_names(&self) -> BTreeMap<TableKey, String> {
        self.keyed_tables().map(|(key, row)| (key, row.qualified())).collect()
    }
}

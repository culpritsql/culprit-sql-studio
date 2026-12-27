//! Identity and observations used when comparing a catalog to another point in time or another environment.
use std::{collections::BTreeMap, ops::Deref};

use culprit_model::{
    SourceOutcome, SourceState,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting, TableOptions, TableStat, TableStorage},
    coverage::{source_outcome, sources},
    i18n::Message,
    message,
};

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
}

impl Table<'_> {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

/// The lists of a catalog that are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum List {
    Tables,
    Columns,
    Indexes,
    ForeignKeys,
    Constraints,
    Triggers,
    Settings,
}

impl List {
    /// The sources that can hold this list, the closest first: one engine reads its whole catalog as one source.
    fn sources(self) -> &'static [&'static str] {
        match self {
            Self::Tables => &[sources::TABLES, sources::CATALOG],
            Self::Columns => &[sources::COLUMNS, sources::CATALOG],
            Self::Indexes => &[sources::INDEXES, sources::CATALOG],
            Self::ForeignKeys => &[sources::FOREIGN_KEYS, sources::CATALOG],
            Self::Constraints => &[sources::CONSTRAINTS, sources::CATALOG],
            Self::Triggers => &[sources::TRIGGERS, sources::TABLES, sources::CATALOG],
            Self::Settings => &[sources::SETTINGS],
        }
    }

    pub fn id(self) -> &'static str {
        self.sources()[0]
    }

    pub fn name(self) -> Message {
        match self {
            Self::Tables => message!("view.list.tables"),
            Self::Columns => message!("view.list.columns"),
            Self::Indexes => message!("view.list.indexes"),
            Self::ForeignKeys => message!("view.list.foreign_keys"),
            Self::Constraints => message!("view.list.constraints"),
            Self::Triggers => message!("view.list.triggers"),
            Self::Settings => message!("view.list.settings"),
        }
    }

    /// Whether two scans that read a part of this list read the same part. A login that may not see everything sees the
    /// same rows each time. These two are partial only when they were cut at a limit, and there a new row pushes another
    /// one out. The columns can be cut too, but only between two tables, and they are compared table by table.
    fn is_the_same_part_each_time(self) -> bool {
        !matches!(self, Self::ForeignKeys | Self::Constraints)
    }

    fn outcome(self, outcomes: &[SourceOutcome]) -> Option<SourceState> {
        self.sources().iter().find_map(|name| source_outcome(outcomes, name)).map(|source| source.state)
    }

    fn extent(self, outcomes: &[SourceOutcome], empty: bool) -> Extent {
        match self.outcome(outcomes) {
            Some(SourceState::Collected | SourceState::Empty) => Extent::Full,
            _ if empty => Extent::Unread,
            _ => Extent::Partial,
        }
    }
}

/// How much of a list a scan read.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Extent {
    Unread,
    Partial,
    Full,
}

/// Whether the scan read every table and index, so an index that isn't in its list didn't exist.
pub fn read_every_index(outcomes: &[SourceOutcome]) -> bool {
    [List::Tables, List::Indexes].iter().all(|list| list.extent(outcomes, true) == Extent::Full)
}

/// A list from one scan with how much of it was read. Only [`Gaps::compare`] hands out two of them side by side.
pub(super) struct Listed<Rows> {
    rows: Rows,
    list: List,
    extent: Extent,
    failed: bool,
}

impl<T, Rows: Deref<Target = [T]>> Listed<Rows> {
    fn new(list: List, rows: Rows, outcomes: &[SourceOutcome]) -> Self {
        let extent = list.extent(outcomes, rows.is_empty());
        Self { failed: list.outcome(outcomes) == Some(SourceState::Unavailable), rows, list, extent }
    }

    /// The rows that were read, for what they say themselves. A row that isn't here may exist.
    pub fn read(&self) -> &[T] {
        &self.rows
    }

    pub fn is_unread(&self) -> bool {
        self.extent == Extent::Unread
    }

    pub fn is_full(&self) -> bool {
        self.extent == Extent::Full
    }
}

/// Two copies of one list. An object that only one of them has came or went only if the other one would have it.
pub(super) struct Compared<'a, T> {
    pub before: &'a [T],
    pub after: &'a [T],
    pub came: bool,
    pub went: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    Before,
    After,
}

/// The lists that couldn't be compared in full.
#[derive(Default)]
pub(super) struct Gaps {
    /// With the side that read less.
    one: Vec<(List, Side)>,
    neither: Vec<List>,
}

impl Gaps {
    /// Two lists that were read in part are compared, but only two that have the same part show what came or went.
    pub fn compare<'a, T, Rows: Deref<Target = [T]>>(
        &mut self,
        before: &'a Listed<Rows>,
        after: &'a Listed<Rows>,
    ) -> Option<Compared<'a, T>> {
        let same_part = before.is_full() || before.list.is_the_same_part_each_time();
        match before.extent.cmp(&after.extent) {
            std::cmp::Ordering::Less => self.tell(before.list, Side::Before),
            // A list without an outcome on either side is one that the engine doesn't have.
            std::cmp::Ordering::Equal if before.is_unread() && !(before.failed || after.failed) => {}
            std::cmp::Ordering::Equal if before.is_unread() || !same_part => self.neither.push(before.list),
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Greater => self.tell(after.list, Side::After),
        }
        let same = same_part && before.extent == after.extent;
        (!before.is_unread() && !after.is_unread()).then(|| Compared {
            before: &before.rows,
            after: &after.rows,
            came: same || before.extent > after.extent,
            went: same || after.extent > before.extent,
        })
    }

    pub fn tell(&mut self, list: List, side: Side) {
        if !self.one.iter().any(|(told, _)| *told == list) {
            self.one.push((list, side));
        }
    }

    pub fn on(&self, side: Side) -> impl Iterator<Item = List> {
        let one = self.one.iter().filter(move |(_, less)| *less == side).map(|(list, _)| *list);
        one.chain(self.neither.iter().copied())
    }

    /// The gaps that one of two scans in a row brought. A list that the scan before didn't read either isn't news.
    pub fn news(&self) -> impl Iterator<Item = (List, Side)> {
        self.one.iter().copied()
    }
}

pub(super) struct Trigger<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub events: &'a str,
}

/// The rest of a scan's catalog, with the outcomes that say how much of each list was read.
pub struct CatalogRows<'a> {
    pub columns: &'a [ColumnInfo],
    pub foreign_keys: &'a [ForeignKey],
    pub constraints: &'a [ConstraintIssue],
    pub settings: &'a [Setting],
    pub sources: &'a [SourceOutcome],
}

/// Its indexes retain their admitted key layout and ordinal for target-specific creation advice.
pub struct Catalog<'a> {
    pub(super) tables: Listed<Vec<Table<'a>>>,
    pub(super) columns: Listed<&'a [ColumnInfo]>,
    pub(super) indexes: Listed<Vec<SearchIndex<'a>>>,
    pub(super) foreign_keys: Listed<&'a [ForeignKey]>,
    pub(super) constraints: Listed<&'a [ConstraintIssue]>,
    pub(super) triggers: Listed<Vec<Trigger<'a>>>,
    pub(super) settings: Listed<&'a [Setting]>,
}

impl<'a> Catalog<'a> {
    pub fn new(
        tables: impl Iterator<Item = &'a TableStat>,
        indexes: impl Iterator<Item = SearchIndex<'a>>,
        rows: CatalogRows<'a>,
    ) -> Self {
        let mut triggers = Vec::new();
        let tables = tables
            .map(|table| {
                let options: TableOptions<'a> =
                    table.storage.as_ref().map(TableStorage::parsed_options).unwrap_or_default();
                triggers.extend(options.triggers().map(|(name, events)| Trigger {
                    schema: &table.schema,
                    table: &table.name,
                    name,
                    events,
                }));
                Table {
                    schema: &table.schema,
                    name: &table.name,
                    rows: table.rows,
                    seq_scans: table.seq_scans,
                    index_scans: table.index_scans,
                    inserts: table.inserts,
                    updates: table.updates,
                    deletes: table.deletes,
                    last_analyze: table.last_analyze.as_deref(),
                }
            })
            .collect();
        let outcomes = rows.sources;
        Self {
            tables: Listed::new(List::Tables, tables, outcomes),
            columns: Listed::new(List::Columns, rows.columns, outcomes),
            indexes: Listed::new(List::Indexes, indexes.collect(), outcomes),
            foreign_keys: Listed::new(List::ForeignKeys, rows.foreign_keys, outcomes),
            constraints: Listed::new(List::Constraints, rows.constraints, outcomes),
            triggers: Listed::new(List::Triggers, triggers, outcomes),
            settings: Listed::new(List::Settings, rows.settings, outcomes),
        }
    }
}

pub(super) type CatalogTables<'a> = BTreeMap<TableKey, &'a Table<'a>>;

pub(super) fn keyed<'a>(tables: &'a [Table<'a>]) -> CatalogTables<'a> {
    tables.iter().map(|row| (key(row.schema, row.name), row)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::SourceId;

    #[test]
    fn every_index_was_read_only_when_the_tables_were_too() {
        let read = |tables, indexes| {
            let outcomes = [(sources::TABLES, tables), (sources::INDEXES, indexes)]
                .map(|(name, state)| SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason: None });
            read_every_index(&outcomes)
        };
        assert!(read(SourceState::Collected, SourceState::Collected));
        assert!(read(SourceState::Collected, SourceState::Empty));
        assert!(!read(SourceState::Unavailable, SourceState::Collected));
        assert!(!read(SourceState::Collected, SourceState::Partial));
        assert!(!read_every_index(&[]));
    }
}

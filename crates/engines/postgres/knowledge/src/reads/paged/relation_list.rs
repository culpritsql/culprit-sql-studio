//! The tables or the indexes of a database. `ListInParts` says what to ask for next and when the list ends.
use super::{PageStatement, native};
use crate::catalog_scan::{ListPart, OfTables, SizeRead, all_rows, index_query, table_names_query, table_query};
use culprit_model::{Result, coverage::SourcePart, error_detail::CollectionStop};
use culprit_protocol::{
    list_parts::{Ask, ListInParts, ListLimits, ListedTable, Took},
    text_query::{ArrayParameter, Row},
};
use std::{cmp::Ordering, fmt, time::Duration};

/// The names cost little and aren't saved, so a capture with fewer rows can still say how many tables there are.
const MOST_TABLES: usize = culprit_model::limits::MAX_CAPTURE_ROWS as usize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Tables,
    Indexes,
}

/// A table and the name that it had. Its number survives a rename, so the number alone says which one it is.
#[derive(Clone, Debug)]
struct Table {
    oid: u32,
    name: String,
}
impl Table {
    fn of(row: &Row, oid: &str) -> Result<Self> {
        let oid = native::text(row, oid)?.parse().map_err(|_| native::invalid())?;
        Ok(Self { oid, name: format!("{}.{}", native::text(row, "schema_name")?, native::text(row, "table_name")?) })
    }
}
impl PartialEq for Table {
    fn eq(&self, other: &Self) -> bool {
        self.oid == other.oid
    }
}
impl Eq for Table {}
impl PartialOrd for Table {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Table {
    fn cmp(&self, other: &Self) -> Ordering {
        self.oid.cmp(&other.oid)
    }
}
impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.oid.fmt(f)
    }
}
impl ListedTable for Table {
    fn has_name_of(&self, now: &Self) -> bool {
        self.name == now.name
    }
}

pub(super) struct RelationList {
    kind: Kind,
    version: u32,
    /// How many rows a capture saves.
    limit: usize,
    within: Duration,
    parts: ListInParts<Table>,
    /// Those that have come of the tables that there are.
    tables: Vec<Table>,
    /// How many rows the open statement has delivered, and how many the server has for it.
    rows: usize,
    all_rows: Option<u64>,
}

/// The rows of these tables, or their names. Each statement has the same limit, whatever the list has already.
fn query(kind: Kind, version: u32, ask: Ask<'_, Table>, limit: usize, within: Duration) -> PageStatement {
    let (of, parameter) = match ask {
        Ask::Tables => {
            let limit = MOST_TABLES + 1;
            let sql = table_names_query(version, kind == Kind::Indexes, limit);
            return PageStatement { sql, limit, parameter: None, pause: Duration::ZERO };
        }
        Ask::Every => (OfTables::Every, None),
        Ask::Between(first, last) => (OfTables::Between(first.oid, last.oid), None),
        Ask::New(tables) => {
            let numbers = tables.iter().map(|table| table.oid.into()).collect();
            (OfTables::These, Some(ArrayParameter::Signed(numbers)))
        }
    };
    let limit = limit + 1;
    let part = Some(ListPart { of, rows: limit, within });
    let sql = match kind {
        Kind::Tables => table_query(version, SizeRead::CatalogEstimate, part),
        Kind::Indexes => index_query(version, false, part),
    };
    PageStatement { sql, limit, parameter, pause: Duration::ZERO }
}

/// Every statement that such a list can send.
pub(super) fn declared(kind: Kind, version: u32, limits: ListLimits) -> [String; 4] {
    let table = Table { oid: 1, name: String::new() };
    [Ask::Tables, Ask::Every, Ask::Between(&table, &table), Ask::New(&[])]
        .map(|ask| query(kind, version, ask, limits.rows, limits.statement).sql)
}

impl RelationList {
    pub(super) fn new(kind: Kind, version: u32, limits: ListLimits) -> Self {
        Self {
            kind,
            version,
            limit: limits.rows,
            within: limits.statement,
            parts: ListInParts::new(limits),
            tables: Vec::new(),
            rows: 0,
            all_rows: None,
        }
    }

    /// None once the list has ended.
    pub(super) fn statement(&self) -> Option<PageStatement> {
        let statement = query(self.kind, self.version, self.parts.ask()?, self.limit, self.within);
        Some(PageStatement { pause: self.parts.pause(), ..statement })
    }

    pub(super) fn part(&self) -> Option<SourcePart> {
        self.parts.part().cloned()
    }

    /// Those of these rows that the capture has a place for.
    pub(super) fn rows<'a>(&mut self, rows: &'a [Row]) -> Result<&'a [Row]> {
        if let Some(Ask::Tables) = self.parts.ask() {
            for row in rows {
                self.tables.push(Table::of(row, "table_oid")?);
            }
            return Ok(&[]);
        }
        self.rows += rows.len();
        if self.all_rows.is_none() {
            self.all_rows = rows.first().map(all_rows).transpose()?;
        }
        let number = if self.kind == Kind::Tables { "relation_id" } else { "table_oid" };
        for (place, row) in rows.iter().enumerate() {
            let table = Table::of(row, number)?;
            self.parts.row_of(&table);
            if !self.parts.takes(&table) {
                return Ok(&rows[..place]);
            }
        }
        Ok(rows)
    }

    /// The server has sent all rows of the statement. If they aren't all that it has, it stopped looking them up in time.
    pub(super) fn complete(&mut self, took: Took) {
        if let Some(Ask::Tables) = self.parts.ask() {
            let has_more = self.tables.len() > MOST_TABLES;
            self.parts.tables(std::mem::take(&mut self.tables), has_more, took);
        } else if self.rows <= self.limit && self.all_rows.is_some_and(|all| (self.rows as u64) < all) {
            self.parts.cut(CollectionStop::TimedOut);
        } else {
            self.parts.complete(took);
        }
        (self.rows, self.all_rows) = (0, None);
    }
}

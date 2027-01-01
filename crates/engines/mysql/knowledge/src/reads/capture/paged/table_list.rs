//! The tables or the indexes of a schema, or on MariaDB its next numbers. `ListInParts` says what to ask for next and when
//! the list ends.
use super::{
    MysqlSnapshotRow, Statement,
    joined::{Ends, JoinedRows},
    unopened::{Unopened, found_locked},
};
use crate::{
    catalog::{HeldTables, Kind, OfTables, TABLE_NAMES},
    reads::{
        Flavor, native,
        session::{Rec, Value, ended_at_time_limit},
    },
};
use culprit_model::{Error, Result, coverage::SourcePart, error_detail::CollectionStop};
use culprit_protocol::list_parts::{Ask, ListInParts, ListLimits, Took};
use std::collections::BTreeSet;

/// What the rows of the open statement say about its tables. The server can have found one of them locked.
#[derive(Default)]
struct Told {
    /// Those with at least one row.
    listed: BTreeSet<String>,
    /// How many of them have a row that says they couldn't be opened.
    unopened: u64,
    /// Those that seem to have no primary key. It can also be that only the view of the indexes couldn't open them.
    without_key: Vec<String>,
}

pub(super) struct TableList {
    kind: Kind,
    /// The server says only in its warnings that it left out a table.
    only_warns: bool,
    parts: ListInParts<String>,
    /// How many rows a capture saves.
    limit: usize,
    /// The names that have come of the tables that there are.
    names: Vec<String>,
    /// How many rows the open statement has delivered.
    rows: usize,
    has_rows: bool,
    joined: JoinedRows,
    told: Told,
    unopened: Unopened,
}

/// The schema of a server.
#[derive(Clone, Copy)]
pub(super) struct Schema<'a> {
    pub(super) flavor: Flavor,
    pub(super) version: &'a str,
    pub(super) name: &'a str,
    pub(super) held: HeldTables,
}

/// The names of all tables and views of a schema, in one answer.
pub(super) fn names_of_tables(schema: &str, row_limit: usize) -> Statement {
    let sql = format!("/* culprit */ {TABLE_NAMES} LIMIT {row_limit}");
    Statement { sql, parameters: vec![Value::from(schema)], row_limit, pause: Default::default() }
}

/// The rows of these tables, or their names. Each statement has the same limit, whatever the list has already.
fn query(kind: Kind, ask: Ask<'_, String>, schema: Schema<'_>, limit: usize) -> Statement {
    let of = match ask {
        // All names come at once.
        Ask::Tables { limit: row_limit, .. } => return names_of_tables(schema.name, row_limit),
        Ask::Every => OfTables::Every,
        Ask::Between(first, last) => OfTables::Between(first, last),
        Ask::New(tables) => OfTables::These(tables),
    };
    let row_limit = kind.native_rows(limit + 1);
    let every = kind.query(schema.flavor, schema.version, row_limit, schema.held);
    let (sql, parameters) = of.part_of(&every, schema.name);
    Statement { sql, parameters, row_limit, pause: Default::default() }
}

/// Every statement that such a list can send.
pub(super) fn declared(kind: Kind, flavor: Flavor, version: &str, limit: usize, held: HeldTables) -> Vec<String> {
    let schema = Schema { flavor, version, name: "", held };
    Ask::of_each_kind(&String::new()).map(|ask| query(kind, ask, schema, limit).sql).into()
}

impl TableList {
    pub(super) fn new(kind: Kind, only_warns: bool, limits: ListLimits) -> Self {
        Self {
            kind,
            only_warns,
            parts: ListInParts::new(limits),
            limit: limits.rows,
            names: Vec::new(),
            rows: 0,
            has_rows: false,
            joined: JoinedRows::default(),
            told: Told::default(),
            unopened: Unopened::default(),
        }
    }

    /// Whether it has anything about the tables, apart from their names.
    pub(super) fn has_rows(&self) -> bool {
        self.has_rows
    }

    pub(super) fn has_ended(&self) -> bool {
        self.parts.ask().is_none()
    }

    pub(super) fn part(&self) -> Option<SourcePart> {
        self.unopened.part(self.parts.part().cloned())
    }

    pub(super) fn statement(&self, schema: Schema<'_>) -> Result<Statement> {
        let ask = self.parts.ask().ok_or_else(native::invalid)?;
        Ok(Statement { pause: self.parts.pause(), ..query(self.kind, ask, schema, self.limit) })
    }

    /// Whether a table that the server couldn't open still has a row. The indexes of such a table are only missing.
    fn names_unopened(&self) -> bool {
        self.kind != Kind::Indexes
    }

    /// The statement ended at its own limit of rows.
    fn is_cut(&self) -> bool {
        self.rows >= self.kind.native_rows(self.limit + 1)
    }

    /// The saved row of each table or index that these rows complete.
    pub(super) fn rows(&mut self, mut rows: Vec<Rec>, last: bool, database: &str) -> Result<Vec<MysqlSnapshotRow>> {
        self.rows += rows.len();
        if let Some(Ask::Tables { .. }) = self.parts.ask() {
            for row in &rows {
                self.names.push(native::text(row, "name")?);
            }
            return Ok(Vec::new());
        }
        for row in &rows {
            let table = native::catalog::table_of(self.kind, row, database)?;
            self.parts.row_of(&table);
            if !self.names_unopened() {
                self.told.listed.insert(table);
            }
        }
        if self.names_unopened() {
            self.without_unopened(&mut rows, database)?;
        }
        let objects = if self.kind.joins_rows() {
            let ends = match last {
                false => Ends::Later,
                true if self.is_cut() => Ends::Cut,
                true => Ends::Complete,
            };
            self.joined.objects(rows, ends)?
        } else {
            rows.into_iter().map(|row| vec![row]).collect()
        };
        let mut saved = Vec::with_capacity(objects.len());
        for rows in objects {
            let table = native::catalog::table_of(self.kind, rows.first().ok_or_else(native::invalid)?, database)?;
            if !self.parts.takes(&table) {
                break;
            }
            let row = native::catalog::retained(self.kind, &rows, database)?;
            saved.push(MysqlSnapshotRow::Catalog(self.kind, row));
        }
        self.has_rows |= !saved.is_empty();
        Ok(saved)
    }

    /// Take out the rows that only name a table, and remember which tables seem to have no primary key.
    fn without_unopened(&mut self, rows: &mut Vec<Rec>, database: &str) -> Result<()> {
        let mut opened = Vec::with_capacity(rows.len());
        for row in rows.drain(..) {
            if let Some(table) = native::catalog::unopened(self.kind, &row, database)? {
                self.told.unopened += 1;
                self.unopened.name([table]);
                continue;
            }
            if self.kind == Kind::Tables && row.native_text("has_pk")?.as_deref() == Some("0") {
                self.told.without_key.push(native::text(&row, "name")?);
            }
            opened.push(row);
        }
        *rows = opened;
        Ok(())
    }

    /// Whether a table of the statement can be missing in its rows.
    pub(super) fn may_lack_tables(&self) -> bool {
        let asks_for_rows = !matches!(self.parts.ask(), Some(Ask::Tables { .. }));
        asks_for_rows && (self.rows == 0 || !self.suspects().is_empty())
    }

    /// The tables of the statement that lack something, although its rows don't say that they couldn't be opened.
    fn suspects(&self) -> Vec<String> {
        if !self.only_warns {
            return Vec::new();
        }
        if self.names_unopened() {
            return self.told.without_key.clone();
        }
        let asked = self.parts.asked_for().iter();
        let asked = asked.filter(|table| !self.is_cut() || Some(*table) < self.told.listed.last());
        asked.filter(|table| !self.told.listed.contains(*table)).cloned().collect()
    }

    /// The server has sent all rows of the statement, and these warnings about it if it was asked for them.
    pub(super) fn complete(&mut self, took: Took, warnings: &[u32]) {
        if let Some(Ask::Tables { .. }) = self.parts.ask() {
            self.rows = 0;
            return self.parts.tables(std::mem::take(&mut self.names), took);
        }
        let (locked, suspects) = (found_locked(warnings), self.suspects());
        match self.kind {
            // Both views of the statement open each table. One that only the view of the indexes found locked has a row that
            // denies its key.
            Kind::Tables if locked > 2 * self.told.unopened => self.unopened.name(suspects),
            _ if self.names_unopened() => {}
            _ => self.unopened.some_of(locked, suspects),
        }
        if self.is_cut() {
            self.parts.cut(CollectionStop::RowLimit);
        } else {
            self.has_rows = true;
            self.parts.complete(took);
        }
        (self.rows, self.told) = (0, Told::default());
    }

    /// If the server ended the statement at its time limit, the list keeps what it has. An error stays one if it has
    /// nothing, or doesn't know which tables there still are.
    pub(super) fn stop(&mut self, error: Error) -> Result<()> {
        let asks_for_rows = !matches!(self.parts.ask(), Some(Ask::Tables { .. }));
        if !(asks_for_rows && ended_at_time_limit(&error) && (self.has_rows || self.rows > 0)) {
            return Err(error);
        }
        (self.joined, self.told) = Default::default();
        self.parts.cut(CollectionStop::TimedOut);
        Ok(())
    }
}

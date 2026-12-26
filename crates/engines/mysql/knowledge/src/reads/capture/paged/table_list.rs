//! The tables or the indexes of a schema. `ListInParts` says what to ask for next and when the list ends.
use super::{
    MysqlSnapshotRow, Statement,
    joined::{Ends, JoinedRows},
};
use crate::{
    catalog::{Kind, OfTables, TABLE_NAMES},
    reads::{
        Flavor, native,
        session::{Rec, Value, ended_at_time_limit},
    },
};
use culprit_model::{Error, Result, coverage::SourcePart, error_detail::CollectionStop};
use culprit_protocol::list_parts::{Ask, ListInParts, ListLimits, Took};

/// The names cost little and aren't saved, so a capture with fewer rows can still say how many tables there are.
const MOST_TABLES: usize = culprit_model::limits::MAX_CAPTURE_ROWS as usize;

pub(super) struct TableList {
    kind: Kind,
    parts: ListInParts<String>,
    /// How many rows a capture saves.
    limit: usize,
    /// The names that have come of the tables that there are.
    names: Vec<String>,
    /// How many rows the open statement has delivered.
    rows: usize,
    has_rows: bool,
    joined: JoinedRows,
}

/// The schema of a server.
#[derive(Clone, Copy)]
pub(super) struct Schema<'a> {
    pub(super) flavor: Flavor,
    pub(super) version: &'a str,
    pub(super) name: &'a str,
}

/// The rows of these tables, or their names. Each statement has the same limit, whatever the list has already.
fn query(kind: Kind, ask: Ask<'_, String>, schema: Schema<'_>, limit: usize) -> Statement {
    let of = match ask {
        Ask::Tables => {
            let row_limit = MOST_TABLES + 1;
            let sql = format!("/* culprit */ {TABLE_NAMES} LIMIT {row_limit}");
            let parameters = vec![Value::from(schema.name)];
            return Statement { sql, parameters, row_limit, pause: Default::default() };
        }
        Ask::Every => OfTables::Every,
        Ask::Between(first, last) => OfTables::Between(first, last),
        Ask::New(tables) => OfTables::These(tables),
    };
    let row_limit = kind.native_rows(limit + 1);
    let every = kind.query(schema.flavor, schema.version, row_limit);
    let (sql, parameters) = of.part_of(&every, schema.name);
    Statement { sql, parameters, row_limit, pause: Default::default() }
}

/// Every statement that such a list can send.
pub(super) fn declared(kind: Kind, flavor: Flavor, version: &str, limit: usize) -> [String; 4] {
    let (schema, table) = (Schema { flavor, version, name: "" }, String::new());
    [Ask::Tables, Ask::Every, Ask::Between(&table, &table), Ask::New(&[])]
        .map(|ask| query(kind, ask, schema, limit).sql)
}

impl TableList {
    pub(super) fn new(kind: Kind, limits: ListLimits) -> Self {
        Self {
            kind,
            parts: ListInParts::new(limits),
            limit: limits.rows,
            names: Vec::new(),
            rows: 0,
            has_rows: false,
            joined: JoinedRows::default(),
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
        self.parts.part().cloned()
    }

    pub(super) fn statement(&self, schema: Schema<'_>) -> Result<Statement> {
        let ask = self.parts.ask().ok_or_else(native::invalid)?;
        Ok(Statement { pause: self.parts.pause(), ..query(self.kind, ask, schema, self.limit) })
    }

    /// The table that a row of the server is about.
    fn table_of(&self, row: &Rec) -> Result<String> {
        native::text(row, if self.kind == Kind::Tables { "name" } else { "table_name" })
    }

    /// The statement ended at its own limit of rows.
    fn is_cut(&self) -> bool {
        self.rows >= self.kind.native_rows(self.limit + 1)
    }

    /// The saved row of each table or index that these rows complete.
    pub(super) fn rows(&mut self, rows: Vec<Rec>, last: bool, database: &str) -> Result<Vec<MysqlSnapshotRow>> {
        self.rows += rows.len();
        if let Some(Ask::Tables) = self.parts.ask() {
            for row in &rows {
                self.names.push(native::text(row, "name")?);
            }
            return Ok(Vec::new());
        }
        for row in &rows {
            self.parts.row_of(&self.table_of(row)?);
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
            let table = self.table_of(rows.first().ok_or_else(native::invalid)?)?;
            if !self.parts.takes(&table) {
                break;
            }
            let row = native::catalog::retained(self.kind, &rows, database)?;
            saved.push(MysqlSnapshotRow::Catalog(self.kind, row));
        }
        self.has_rows |= !saved.is_empty();
        Ok(saved)
    }

    /// The server has sent all rows of the statement.
    pub(super) fn complete(&mut self, took: Took) {
        if let Some(Ask::Tables) = self.parts.ask() {
            self.parts.tables(std::mem::take(&mut self.names), self.rows > MOST_TABLES, took);
        } else if self.is_cut() {
            self.parts.cut(CollectionStop::RowLimit);
        } else {
            self.has_rows = true;
            self.parts.complete(took);
        }
        self.rows = 0;
    }

    /// If the server ended the statement at its time limit, the list keeps what it has. An error stays one if it has
    /// nothing, or doesn't know which tables there still are.
    pub(super) fn stop(&mut self, error: Error) -> Result<()> {
        let asks_for_rows = !matches!(self.parts.ask(), Some(Ask::Tables));
        if !(asks_for_rows && ended_at_time_limit(&error) && (self.has_rows || self.rows > 0)) {
            return Err(error);
        }
        self.joined = JoinedRows::default();
        self.parts.cut(CollectionStop::TimedOut);
        Ok(())
    }
}

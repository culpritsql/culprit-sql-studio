//! A catalog in the order of the objects that its rows belong to. `ListInParts` says what to ask for next and when the
//! list ends.
use crate::{
    capture_room::CaptureRoom,
    catalog::sql::{CatalogWindow, OBJECT_TYPES, object_numbers},
    row::{NativeRow, code, invalid_data},
    session::{StreamQuery, StreamTime},
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::{
    Result,
    coverage::{ListedTables, SourcePart},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    list_parts::{Ask, ListInParts, ListLimits, NEW_PART, SlowStatement, Took},
};
use std::time::Duration;

/// The setup of the session, whose database it is, and at the end whether it still is the same one.
const AUTHORITY_AND_RECHECK: u32 = 11;
/// Each statement is charged once for its admission and once for itself.
const QUERIES_OF_A_STATEMENT: u32 = 2;
pub(crate) const MAX_QUERIES: u32 = AUTHORITY_AND_RECHECK + 110 * QUERIES_OF_A_STATEMENT;

/// So many tables go into one statement. On a calm server the rows of 500 came in 0.05 to 0.3 s, but with more work than its
/// processors can do SQL Server 2019 needed 0.6 to 1 s for them.
const PART: usize = 200;

/// Its number, which survives a rename.
type Object = i32;

/// Which objects a catalog is about, and the column of its rows with the number of the one that a row belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectsOf {
    pub(in crate::catalog::reads) types: &'static str,
    number: &'static str,
    /// So many of them go into one statement.
    part: usize,
}

const TABLES: &str = "'U'";
const TABLES_AND_VIEWS: &str = "'U','V'";

impl ObjectsOf {
    pub const TABLES: Self = Self { types: TABLES, number: "object_id", part: PART };
    pub const TABLES_AND_VIEWS: Self = Self { types: TABLES_AND_VIEWS, ..Self::TABLES };
    /// A row has a number of its own.
    pub const PARENT_TABLES: Self = Self { number: "parent_id", ..Self::TABLES };
    pub const PARENT_TABLES_AND_VIEWS: Self = Self { types: TABLES_AND_VIEWS, ..Self::PARENT_TABLES };
    /// The objects are the rows.
    pub const EVERY_TYPE: Self = Self { types: OBJECT_TYPES, ..Self::TABLES };

    /// For a view that the server reads as a whole for each statement, whatever it asks for.
    pub(in crate::catalog::reads) const fn in_parts_of(self, part: usize) -> Self {
        Self { part, ..self }
    }

    /// The number of the object that a row belongs to.
    pub(super) fn of(self, row: &NativeRow) -> Result<Object> {
        code(row, self.number)
    }
}

pub(super) struct ObjectList {
    owner: ObjectsOf,
    parts: ListInParts<Object>,
    /// Those that have come of the ones that there are.
    objects: Vec<Object>,
    /// The one that the row that arrived last belongs to.
    at: Option<Object>,
    room: CaptureRoom,
    /// How many rows a statement about the objects may send. The last one shows that there are more than a capture saves.
    limit: usize,
}

impl ObjectList {
    /// The read has already sent `asked` statements about the layout.
    pub(super) fn new(owner: ObjectsOf, asked: u32, budget: &CollectionBudget) -> Self {
        let rows = kept_rows(budget);
        let setup = AUTHORITY_AND_RECHECK + asked;
        let limits = ListLimits {
            statement: Duration::from_millis(budget.statement_timeout_ms.into()),
            read: Duration::from_millis(budget.total_timeout_ms.into()),
            statements: budget.max_queries.saturating_sub(setup) / QUERIES_OF_A_STATEMENT,
            part: owner.part,
            rows,
            slow_statement: SlowStatement::LosesTheList,
        };
        Self {
            owner,
            parts: ListInParts::new(limits),
            objects: Vec::new(),
            at: None,
            room: CaptureRoom::new(rows, budget),
            limit: rows + 1,
        }
    }

    pub(super) fn statement(&self, about: impl FnOnce(CatalogWindow) -> String) -> Result<StreamQuery> {
        let (sql, limit, numbers) = match self.parts.ask().ok_or_else(invalid_data)? {
            Ask::Tables { after, limit } => {
                (object_numbers(self.owner.types), limit, vec![after.copied().unwrap_or(i32::MIN)])
            }
            Ask::Every => (about(CatalogWindow::Between), self.limit, vec![i32::MIN, i32::MAX]),
            Ask::Between(first, last) => (about(CatalogWindow::Between), self.limit, vec![*first, *last]),
            Ask::New(objects) => {
                let bound = objects.iter().chain(std::iter::repeat(objects.last().ok_or_else(invalid_data)?));
                (about(CatalogWindow::These), self.limit, bound.take(NEW_PART).copied().collect())
            }
        };
        let mut parameters = limit_parameter(limit)?;
        parameters.extend(numbers.into_iter().map(|number| SqlParameter::Integer(number.into())));
        Ok(StreamQuery { sql, parameters, row_limit: limit })
    }

    /// Asked for each row that arrives. False for the numbers of the objects that there are, which nobody saves.
    pub(super) fn is_catalog_row(&mut self, row: &NativeRow) -> Result<bool> {
        if let Some(Ask::Tables { .. }) = self.parts.ask() {
            self.objects.push(code(row, "object_id")?);
            return Ok(false);
        }
        let object = self.owner.of(row)?;
        self.parts.row_of(&object);
        self.at = Some(object);
        Ok(true)
    }

    /// Whether the capture keeps the row that arrived last, which has `bytes` without what the file adds to it.
    pub(super) fn keep(&mut self, bytes: usize) -> Result<bool> {
        let object = self.at.as_ref().ok_or_else(invalid_data)?;
        if !self.parts.takes(object) {
            return Ok(false);
        }
        let kept = self.room.keep(bytes)?;
        if !kept {
            self.parts.has_no_room_for(object, CollectionStop::ByteLimit);
        }
        Ok(kept)
    }

    /// The server has sent all rows of the statement. Says how long it rests before the next one, and None if the list has
    /// ended.
    pub(super) fn complete(&mut self, time: StreamTime) -> Option<Duration> {
        let took = Took { statement: time.statement, read: time.capture };
        if let Some(Ask::Tables { .. }) = self.parts.ask() {
            self.parts.tables(std::mem::take(&mut self.objects), took);
        } else {
            self.parts.complete(took);
        }
        self.parts.ask().map(|_| self.parts.pause())
    }

    pub(super) fn part(&self) -> Option<SourcePart> {
        let part = self.parts.part().cloned()?;
        let is_a_row_itself = self.owner.types == OBJECT_TYPES;
        Some(match part {
            // Most objects are no tables.
            SourcePart::Tables(ListedTables::First { of, .. }) if is_a_row_itself => {
                SourcePart::FirstRows { of: Some(of) }
            }
            part => part,
        })
    }
}

/// The rows that a capture has a place for on its pages.
pub(super) fn kept_rows(budget: &CollectionBudget) -> usize {
    budget.max_snapshot_rows.min(budget.max_pages.saturating_mul(budget.page_rows)) as usize
}

#[cfg(test)]
mod tests;

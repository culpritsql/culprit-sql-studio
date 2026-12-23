//! Seek by SQL Server catalog identity, in pages that fit the time of one statement. A capture that reaches one of its
//! limits ends with the rows it has. One more row than it may keep is asked for, to see whether there are more.
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, integer, invalid_data, signed_integer},
    session::StreamQuery,
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
use std::time::Duration;

/// A page that runs into its time limit ends the session, so nobody can ask for it again in smaller pieces. The first
/// one is therefore small, and each later one follows from the time that the one before took.
const FIRST_PAGE_ROWS: usize = 50;
const SMALLEST_PAGE_ROWS: usize = 10;
const LARGEST_PAGE_ROWS: usize = 1_000;
/// Fast pages of 50, 200, 800 and then 1,000 rows reach the limit of 10,000 objects.
const MAX_PAGES: u32 = 12;
const AUTHORITY_AND_RECHECK: u32 = 10;
/// Each page is charged once for admission and once for the seek.
#[cfg(any(test, feature = "native-reads"))]
pub(crate) const MAX_QUERIES: u32 = AUTHORITY_AND_RECHECK + 2 * MAX_PAGES;
/// The source is read once more after the last page.
const RECHECK_RESERVE: Duration = Duration::from_secs(1);
/// What the file adds to a row: the record around it, the capture's identity and the digests.
const EXPORT_BYTES: usize = 1_024;

/// Object IDs can be negative, so a page starts at the lowest one and not at 0.
enum Seek {
    Objects { from: i64 },
    Members { column: &'static str, after: (i64, i64) },
}

pub(super) struct CatalogCursor {
    seek: Option<Seek>,
    /// What the capture may still keep.
    rows_left: usize,
    bytes_left: usize,
    /// How many rows this statement asks for, and how many it has sent.
    limit: usize,
    received: usize,
    pages_left: u32,
    statement_limit: Duration,
    /// More rows may exist than the limits and the time allowed.
    cut_short: bool,
}

impl CatalogCursor {
    pub(super) fn new(read: CatalogRead, budget: &CollectionBudget) -> Self {
        let members = |column| Seek::Members { column, after: (i64::from(i32::MIN), 0) };
        let seek = match read {
            CatalogRead::Tables => Some(Seek::Objects { from: i64::from(i32::MIN) }),
            CatalogRead::Indexes => Some(members("index_id")),
            CatalogRead::Columns => Some(members("column_id")),
            CatalogRead::Statistics => Some(members("stats_id")),
            _ => None,
        };
        let rows_left = kept_rows(budget) as usize;
        let limit = if seek.is_some() { FIRST_PAGE_ROWS.min(rows_left + 1) } else { rows_left + 1 };
        let pages = budget.max_queries.saturating_sub(AUTHORITY_AND_RECHECK) / 2;
        Self {
            seek,
            rows_left,
            bytes_left: budget.total_bytes as usize,
            limit,
            received: 0,
            pages_left: pages.clamp(1, MAX_PAGES) - 1,
            statement_limit: Duration::from_millis(budget.statement_timeout_ms.into()),
            cut_short: false,
        }
    }

    pub(super) fn statement(&self, sql: String) -> Result<StreamQuery> {
        let mut parameters = limit_parameter(self.limit)?;
        match self.seek {
            Some(Seek::Objects { from }) => parameters.push(SqlParameter::Integer(from)),
            Some(Seek::Members { after, .. }) => {
                parameters.extend([SqlParameter::Integer(after.0), SqlParameter::Integer(after.1)]);
            }
            None => {}
        }
        Ok(StreamQuery { sql, parameters, row_limit: self.limit })
    }

    /// Asked for each row that arrives. A row without room belongs to the next capture, and so do the ones after it.
    pub(super) fn has_room(&mut self) -> bool {
        self.cut_short |= self.rows_left == 0;
        !self.cut_short
    }

    /// Whether the capture keeps this row, which has `bytes` without what the file adds to it.
    pub(super) fn keep(&mut self, row: &NativeRow, bytes: usize) -> Result<bool> {
        if self.received == self.limit {
            return Err(invalid_data());
        }
        self.received += 1;
        let Some(bytes_left) = self.bytes_left.checked_sub(bytes + EXPORT_BYTES) else {
            self.cut_short = true;
            return Ok(false);
        };
        match &mut self.seek {
            Some(Seek::Objects { from }) => {
                let object = signed_integer(row, "object_id")?;
                if object < *from {
                    return Err(invalid_data());
                }
                *from = object + 1;
            }
            Some(Seek::Members { column, after }) => {
                let key = (signed_integer(row, "object_id")?, integer(row, column)?);
                if key <= *after {
                    return Err(invalid_data());
                }
                *after = key;
            }
            None => {}
        }
        self.bytes_left = bytes_left;
        self.rows_left -= 1;
        Ok(true)
    }

    pub(super) fn is_cut_short(&self) -> bool {
        self.cut_short
    }

    /// Whether another page follows. `took` is the time of this page, and `left` what the whole capture still has.
    pub(super) fn advance(&mut self, took: Duration, left: Duration) -> bool {
        let past_the_last_id = matches!(self.seek, Some(Seek::Objects { from }) if from > i64::from(i32::MAX));
        if self.cut_short || self.received < self.limit || past_the_last_id {
            return false;
        }
        let next = next_page(self.limit, took, self.statement_limit);
        let (Some(next), true) = (next, self.pages_left > 0 && left >= self.statement_limit + RECHECK_RESERVE) else {
            self.cut_short = true;
            return false;
        };
        self.pages_left -= 1;
        self.limit = next.min(self.rows_left + 1);
        self.received = 0;
        true
    }

}

/// The rows that fit into the pages of the file. Each statement can end with a page that isn't full, and one that has
/// nothing left to send ends with an empty page.
fn kept_rows(budget: &CollectionBudget) -> u32 {
    let full_pages = budget.max_pages.saturating_sub(MAX_PAGES + 1).max(1);
    budget.max_snapshot_rows.min(full_pages.saturating_mul(budget.page_rows))
}

/// A page aims at a quarter of the time that a statement has. Above half of it, the next one is half as large. If even
/// the smallest one took that long, another could run into the limit, and what was read so far would never be confirmed.
fn next_page(rows: usize, took: Duration, statement_limit: Duration) -> Option<usize> {
    if took * 2 > statement_limit {
        return (rows > SMALLEST_PAGE_ROWS).then(|| (rows / 2).max(SMALLEST_PAGE_ROWS));
    }
    let growth = (statement_limit.as_secs_f64() / 4.0 / took.as_secs_f64().max(f64::EPSILON)).clamp(1.0, 4.0);
    Some(((rows as f64 * growth) as usize).min(LARGEST_PAGE_ROWS).max(rows))
}

#[cfg(test)]
mod tests;

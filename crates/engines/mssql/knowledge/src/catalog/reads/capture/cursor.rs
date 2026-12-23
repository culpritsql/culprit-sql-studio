//! Seek by SQL Server catalog identity, in pages that fit the time of one statement. The row limit includes one overflow
//! witness across the entire capture, independent of transport batch sizes.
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

/// Object IDs can be negative, so a page starts at the lowest one and not at 0.
enum Seek {
    Objects { from: i64 },
    Members { column: &'static str, after: (i64, i64) },
}

pub(super) struct CatalogCursor {
    seek: Option<Seek>,
    remaining: usize,
    limit: usize,
    received: usize,
    pages_left: u32,
    statement_limit: Duration,
    /// More rows may exist than the pages and the time allowed.
    cut_short: bool,
}

impl CatalogCursor {
    pub(super) fn new(read: CatalogRead, budget: &CollectionBudget) -> Self {
        let remaining = budget.max_snapshot_rows as usize + 1;
        let members = |column| Seek::Members { column, after: (i64::from(i32::MIN), 0) };
        let seek = match read {
            CatalogRead::Tables => Some(Seek::Objects { from: i64::from(i32::MIN) }),
            CatalogRead::Indexes => Some(members("index_id")),
            CatalogRead::Columns => Some(members("column_id")),
            CatalogRead::Statistics => Some(members("stats_id")),
            _ => None,
        };
        let limit = if seek.is_some() { remaining.min(FIRST_PAGE_ROWS) } else { remaining };
        let pages = budget.max_queries.saturating_sub(AUTHORITY_AND_RECHECK) / 2;
        let pages_left = pages.clamp(1, MAX_PAGES) - 1;
        let statement_limit = Duration::from_millis(budget.statement_timeout_ms.into());
        Self { seek, remaining, limit, received: 0, pages_left, statement_limit, cut_short: false }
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

    pub(super) fn observe(&mut self, rows: &[NativeRow]) -> Result<()> {
        if rows.len() > self.limit - self.received {
            return Err(invalid_data());
        }
        for row in rows {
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
        }
        self.received += rows.len();
        Ok(())
    }

    /// Whether another page follows. `took` is the time of this page, and `left` what the whole capture still has.
    pub(super) fn advance(&mut self, took: Duration, left: Duration) -> bool {
        let past_the_last_id = matches!(self.seek, Some(Seek::Objects { from }) if from > i64::from(i32::MAX));
        if self.received < self.limit || self.remaining == self.limit || past_the_last_id {
            return false;
        }
        let next = next_page(self.limit, took, self.statement_limit);
        let (Some(next), true) = (next, self.pages_left > 0 && left >= self.statement_limit + RECHECK_RESERVE) else {
            self.cut_short = true;
            return false;
        };
        self.pages_left -= 1;
        self.remaining -= self.received;
        self.limit = next.min(self.remaining);
        self.received = 0;
        true
    }

    pub(super) fn read_everything(&self) -> bool {
        !self.cut_short
    }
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

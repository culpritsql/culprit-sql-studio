//! Seek by SQL Server catalog identity, in pages that fit the time of one statement. A capture that reaches one of its
//! limits ends with the rows it has. One more row than it may keep is asked for, to see whether there are more.
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, invalid_data, narrow, optional_integer, signed_integer},
    session::StreamQuery,
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::{Result, coverage::CatalogPart};
use culprit_protocol::{CollectionBudget, CollectionStop};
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

/// A catalog in the order of its object IDs, and of the IDs of what belongs to an object.
struct Seek {
    members: &'static [&'static str],
    /// The last row that a capture has.
    after: Option<Vec<i32>>,
}

impl Seek {
    /// Object IDs can be negative, so a catalog starts at the lowest one and not at 0.
    fn parameters(&self) -> Vec<i64> {
        let lowest = i64::from(i32::MIN);
        match &self.after {
            // With one row for each object, the statement names the first one that it wants.
            Some(row) if self.members.is_empty() => vec![i64::from(row[0]) + 1],
            Some(row) => row.iter().copied().map(i64::from).collect(),
            None => std::iter::once(lowest).chain(self.members.iter().map(|_| 0)).collect(),
        }
    }

    fn move_to(&mut self, row: &NativeRow) -> Result<()> {
        let mut ids = vec![narrow(signed_integer(row, "object_id")?)?];
        for member in self.members {
            // The only member without an ID is the boundary of a partition function that has none.
            ids.push(narrow(optional_integer(row, member)?.unwrap_or(0))?);
        }
        if self.after.as_ref().is_some_and(|after| ids <= *after) {
            return Err(invalid_data());
        }
        self.after = Some(ids);
        Ok(())
    }

    fn is_past_the_last_id(&self) -> bool {
        self.members.is_empty() && self.after.as_deref() == Some(&[i32::MAX])
    }
}

pub(super) struct CatalogCursor {
    /// Absent for the operation counters, which the server doesn't sort.
    seek: Option<Seek>,
    /// The last row of the capture that this one goes on from.
    began_after: Option<Vec<i32>>,
    /// What the capture may still keep.
    rows_left: usize,
    bytes_left: usize,
    kept_nothing: bool,
    /// How many rows this statement asks for, and how many it has sent.
    limit: usize,
    received: usize,
    pages_left: u32,
    statement_limit: Duration,
    /// More rows may exist than the limits and the time allowed.
    cut_short: bool,
}

impl CatalogCursor {
    pub(super) fn new(read: CatalogRead, after: Option<Vec<i32>>, budget: &CollectionBudget) -> Result<Self> {
        let members: Option<&[&str]> = match read {
            CatalogRead::Indexes => Some(&["index_id"]),
            CatalogRead::Columns => Some(&["column_id"]),
            CatalogRead::Statistics => Some(&["stats_id"]),
            CatalogRead::Partitions => Some(&["index_id", "boundary_id"]),
            CatalogRead::Tables
            | CatalogRead::ForeignKeys
            | CatalogRead::CheckConstraints
            | CatalogRead::Objects
            | CatalogRead::Triggers => Some(&[]),
            CatalogRead::IndexOperations => None,
        };
        if after.as_ref().is_some_and(|row| members.is_none_or(|members| row.len() != 1 + members.len())) {
            return Err(invalid_data());
        }
        let paged =
            matches!(read, CatalogRead::Tables | CatalogRead::Indexes | CatalogRead::Columns | CatalogRead::Statistics);
        let rows_left = kept_rows(budget) as usize;
        let limit = if paged { FIRST_PAGE_ROWS.min(rows_left + 1) } else { rows_left + 1 };
        let pages = budget.max_queries.saturating_sub(AUTHORITY_AND_RECHECK) / 2;
        Ok(Self {
            seek: members.map(|members| Seek { members, after: after.clone() }),
            began_after: after,
            rows_left,
            bytes_left: budget.total_bytes as usize,
            kept_nothing: true,
            limit,
            received: 0,
            pages_left: pages.clamp(1, MAX_PAGES) - 1,
            statement_limit: Duration::from_millis(budget.statement_timeout_ms.into()),
            cut_short: false,
        })
    }

    pub(super) fn statement(&self, sql: String) -> Result<StreamQuery> {
        let mut parameters = limit_parameter(self.limit)?;
        parameters.extend(self.seek.iter().flat_map(Seek::parameters).map(SqlParameter::Integer));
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
            if self.kept_nothing {
                return Err(CollectionStop::ByteLimit.error());
            }
            self.cut_short = true;
            return Ok(false);
        };
        if let Some(seek) = &mut self.seek {
            seek.move_to(row)?;
        }
        self.kept_nothing = false;
        self.bytes_left = bytes_left;
        self.rows_left -= 1;
        Ok(true)
    }

    pub(super) fn is_cut_short(&self) -> bool {
        self.cut_short
    }

    /// Which part of the catalog the capture has, unless it has all of it.
    pub(super) fn part(&self) -> Option<CatalogPart> {
        let last = &self.seek.as_ref()?.after;
        (self.cut_short || self.began_after.is_some())
            .then(|| CatalogPart { after: self.began_after.clone(), through: last.clone().filter(|_| self.cut_short) })
    }

    /// Whether another page follows. `took` is the time of this page, and `left` what the whole capture still has.
    pub(super) fn advance(&mut self, took: Duration, left: Duration) -> bool {
        let past_the_last_id = self.seek.as_ref().is_some_and(Seek::is_past_the_last_id);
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

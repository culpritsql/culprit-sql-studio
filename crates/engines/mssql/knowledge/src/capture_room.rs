//! What a capture may still keep. One that reaches a limit ends with the rows it has.
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::time::Duration;

/// What the file adds to a row: the record around it, the capture's identity and the digests.
pub(crate) const EXPORT_BYTES: usize = 1_024;
/// The source is read once more after the last statement.
const RECHECK_RESERVE: Duration = Duration::from_secs(1);

/// Whether a capture that has only `left` of its time may ask for another part, and still learn at its end whether all of
/// them come from one server. One that has little time keeps half of it for that.
pub(crate) fn leaves_time(budget: &CollectionBudget, left: Duration) -> bool {
    let [statement, total] =
        [budget.statement_timeout_ms, budget.total_timeout_ms].map(|ms| Duration::from_millis(ms.into()));
    left >= (statement + RECHECK_RESERVE).min(total / 2)
}

pub struct CaptureRoom {
    rows_left: usize,
    bytes_left: usize,
    kept_nothing: bool,
    statement_limit: Duration,
    cut_short: bool,
}

impl CaptureRoom {
    pub fn new(rows: usize, budget: &CollectionBudget) -> Self {
        Self {
            rows_left: rows,
            bytes_left: budget.total_bytes as usize,
            kept_nothing: true,
            statement_limit: Duration::from_millis(budget.statement_timeout_ms.into()),
            cut_short: false,
        }
    }

    pub fn rows_left(&self) -> usize {
        self.rows_left
    }

    pub fn statement_limit(&self) -> Duration {
        self.statement_limit
    }

    /// Asked for each row that arrives. After a row without room, none of the later ones has any.
    pub fn has_row(&mut self) -> bool {
        self.cut_short |= self.rows_left == 0;
        !self.cut_short
    }

    /// Whether the capture keeps a row, which has `bytes` without what the file adds to it.
    pub fn keep(&mut self, bytes: usize) -> Result<bool> {
        let Some(bytes_left) = self.bytes_left.checked_sub(bytes + EXPORT_BYTES) else {
            if self.kept_nothing {
                return Err(CollectionStop::ByteLimit.error());
            }
            self.cut_short = true;
            return Ok(false);
        };
        self.kept_nothing = false;
        self.bytes_left = bytes_left;
        self.rows_left -= 1;
        Ok(true)
    }

    /// The same for a row that also needs room on a page.
    pub fn keep_on_page(&mut self, pages: &mut PageRoom, bytes: usize) -> Result<bool> {
        if !self.has_row() {
            return Ok(false);
        }
        if !pages.has_room(bytes) {
            self.end();
            return Ok(false);
        }
        self.keep(bytes)
    }

    /// Whether another statement may run into its limit when the capture has only `left`.
    pub fn has_time(&self, left: Duration) -> bool {
        left >= self.statement_limit + RECHECK_RESERVE
    }

    /// More rows may exist, but the capture ends here.
    pub fn end(&mut self) {
        self.cut_short = true;
    }

    pub fn is_cut_short(&self) -> bool {
        self.cut_short
    }
}

/// The pages of the file that a capture may still fill. Each batch of the server begins a new one.
pub struct PageRoom {
    /// One of them is for the end of a capture that has nothing more to send.
    pages_left: u32,
    rows_left: u32,
    bytes_left: usize,
    page_rows: u32,
    page_bytes: usize,
}

impl PageRoom {
    pub fn new(budget: &CollectionBudget) -> Self {
        Self {
            pages_left: budget.max_pages.max(2) - 1,
            rows_left: 0,
            bytes_left: 0,
            page_rows: budget.page_rows,
            page_bytes: budget.page_bytes as usize,
        }
    }

    pub fn begin_batch(&mut self) {
        self.rows_left = 0;
    }

    /// Whether a row of `bytes` still finds a page, which it then takes a part of.
    pub fn has_room(&mut self, bytes: usize) -> bool {
        let bytes = bytes + EXPORT_BYTES;
        if self.rows_left == 0 || self.bytes_left < bytes {
            if self.pages_left == 0 || self.page_bytes < bytes {
                return false;
            }
            self.pages_left -= 1;
            (self.rows_left, self.bytes_left) = (self.page_rows, self.page_bytes);
        }
        self.rows_left -= 1;
        self.bytes_left -= bytes;
        true
    }
}

#[cfg(test)]
mod tests;

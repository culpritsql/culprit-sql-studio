//! What a capture may still keep. One that reaches a limit ends with the rows it has.
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::time::Duration;

/// What the file adds to a row: the record around it, the capture's identity and the digests.
pub(crate) const EXPORT_BYTES: usize = 1_024;
/// The source is read once more after the last statement.
const RECHECK_RESERVE: Duration = Duration::from_secs(1);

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

#[cfg(test)]
mod tests;

//! SQL Server row accounting over the shared bounded delivery channel.
use super::{ReadError, ReadResult};
use crate::value::Rec;
use culprit_driver_stream::{RetentionControl, RowOutput};
use culprit_protocol::{CollectionStop, ReadBudget};
use std::collections::VecDeque;
use tokio::sync::mpsc;
pub(crate) type ReadBatch = culprit_read::ReadBatch<Rec>;

/// A batch may return several results. Each has its own row limit, and all share the same response budget.
pub(super) struct AnswerLimits {
    rows: VecDeque<usize>,
    remaining: usize,
    page: ReadBudget,
}

impl AnswerLimits {
    pub fn of_statement(rows: usize, bytes: u32) -> Self {
        Self::of_batch(&[rows], bytes)
    }

    pub fn of_batch(rows: &[usize], bytes: u32) -> Self {
        let total = rows.iter().copied().fold(0usize, usize::saturating_add);
        Self { rows: rows.iter().copied().collect(), remaining: 0, page: ReadBudget::new(total, bytes as usize) }
    }

    pub fn begin_result(&mut self) -> ReadResult<()> {
        self.remaining = self.rows.pop_front().ok_or(ReadError::Stopped(CollectionStop::InvalidPage))?;
        Ok(())
    }

    pub fn row_started(&mut self) -> ReadResult<()> {
        self.remaining = self.remaining.checked_sub(1).ok_or(ReadError::Stopped(CollectionStop::RowLimit))?;
        self.page.row_started().map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))
    }

    pub fn charge_values(&mut self, bytes: usize) -> ReadResult<()> {
        self.page.charge_values(bytes).map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))
    }
}

pub(super) struct Output {
    rows: RowOutput<Rec>,
    pushed: usize,
    /// Before which row each result began.
    results: Vec<usize>,
}

/// The results that one statement or batch sent, in their order. A stream has delivered its rows already, so it has none.
#[derive(Debug, Default)]
pub(crate) struct Results(Vec<Vec<Rec>>);
impl Results {
    /// Of a statement, which has one result at most.
    pub fn of_statement(self) -> Vec<Rec> {
        self.0.into_iter().next().unwrap_or_default()
    }
    /// Of a batch with this many questions. A result that is missing isn't an empty one.
    pub fn of_batch(self, expected: usize) -> ReadResult<Vec<Vec<Rec>>> {
        if self.0.len() == expected { Ok(self.0) } else { Err(ReadError::Stopped(CollectionStop::InvalidPage)) }
    }
}

impl Output {
    pub fn buffered() -> Self {
        Self::of(RowOutput::buffered())
    }
    fn of(rows: RowOutput<Rec>) -> Self {
        Self { rows, pushed: 0, results: vec![] }
    }
    pub fn streaming(max_rows: usize, max_bytes: usize) -> (Self, mpsc::Receiver<ReadBatch>) {
        let (output, receiver) = RowOutput::streaming(max_rows, max_bytes);
        (Self::of(output), receiver)
    }
    pub fn result_begins(&mut self) {
        self.results.push(self.pushed);
    }
    pub async fn push(&mut self, row: Rec, bytes: usize) -> ReadResult<()> {
        self.pushed += 1;
        self.rows.push(row, bytes).await.map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))
    }
    pub fn discarding(&self) -> bool {
        self.rows.discarding()
    }
    pub fn retention_control(&self) -> RetentionControl {
        self.rows.retention_control()
    }
    pub async fn finish(self) -> Results {
        let mut rows = self.rows.finish().await;
        if rows.len() != self.pushed {
            return Results::default();
        }
        let mut results = self.results.iter().rev().map(|&began| rows.split_off(began)).collect::<Vec<_>>();
        results.reverse();
        Results(results)
    }
}

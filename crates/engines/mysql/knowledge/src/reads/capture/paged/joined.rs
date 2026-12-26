//! The server lists an index with one row for each of its columns, in their order. A capture saves one row for the index.
use crate::reads::{native, session::Rec};
use culprit_model::Result;

/// Whether more rows of the statement follow, and if not, whether it had all of its list.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ends {
    Later,
    Complete,
    /// At its limit of rows, which can lie between two columns of an index.
    Cut,
}

/// The rows of the index whose last column hasn't come yet. They can be spread over two batches.
#[derive(Default)]
pub(super) struct JoinedRows {
    index: Vec<Rec>,
}

fn name(row: &Rec) -> Result<[String; 2]> {
    Ok([native::text(row, "table_name")?, native::text(row, "index_name")?])
}

impl JoinedRows {
    /// The rows of each index that is complete now.
    pub(super) fn objects(&mut self, rows: Vec<Rec>, ends: Ends) -> Result<Vec<Vec<Rec>>> {
        let mut complete = Vec::new();
        for row in rows {
            if let Some(first) = self.index.first()
                && name(first)? != name(&row)?
            {
                complete.push(std::mem::take(&mut self.index));
            }
            self.index.push(row);
        }
        if ends != Ends::Later {
            let last = std::mem::take(&mut self.index);
            complete.extend((ends == Ends::Complete && !last.is_empty()).then_some(last));
        }
        Ok(complete)
    }
}

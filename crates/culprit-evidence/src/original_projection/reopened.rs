//! One capture of a report, as the owner of an answer gets it.
use super::{OriginalProjection, invalid, references::ReferenceIndex};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, RetainedRecord, own_explanations::ReopenedCapture, own_followups::FollowupHost,
};

/// Finds a row by its receipt. The index borrows its captures for longer than a report borrows the index.
trait Receipts {
    fn position(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<usize>>;
}

impl<'a, Row: RetainedRecord + 'a> Receipts for ReferenceIndex<'a, Row> {
    fn position(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<usize>> {
        Ok(self.resolve(reference)?.map(|(_, position)| position))
    }
}

pub struct ReopenedOriginal<'r, Row: RetainedRecord> {
    original: &'r OriginalProjection<'r, Row>,
    receipts: &'r (dyn Receipts + 'r),
}

impl<Row: RetainedRecord> Clone for ReopenedOriginal<'_, Row> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Row: RetainedRecord> Copy for ReopenedOriginal<'_, Row> {}

impl<'a, Row: RetainedRecord + 'a> ReferenceIndex<'a, Row> {
    pub fn reopen<'r>(&'r self, original: &'r OriginalProjection<'a, Row>) -> ReopenedOriginal<'r, Row> {
        ReopenedOriginal { original, receipts: self }
    }

    /// Every capture that the report can use, in its order.
    pub fn reopened(&self) -> Vec<ReopenedOriginal<'_, Row>> {
        self.usable().into_iter().map(|original| self.reopen(original)).collect()
    }
}

impl<'r, Row: RetainedRecord> ReopenedOriginal<'r, Row> {
    pub fn projection(self) -> &'r OriginalProjection<'r, Row> {
        self.original
    }

    /// Where the row with this receipt is, or `None` if it can't be read anymore. A receipt from another capture is
    /// refused, even if the report has that capture too.
    pub fn position(self, reference: &DiagnosticEvidenceRef) -> Result<Option<usize>> {
        if !reference.is_valid() || !reference.belongs_to(self.original.original()) {
            return Err(locate_error!(invalid()));
        }
        self.receipts.position(reference)
    }

    pub fn record(self, reference: &DiagnosticEvidenceRef) -> Result<Option<&'r Row>> {
        Ok(self.position(reference)?.map(|position| &self.original.records()[position].row().record))
    }
}

impl<'r, Host, Row> ReopenedCapture<'r, Host> for ReopenedOriginal<'r, Row>
where
    Host: FollowupHost<Record = Row, Capture = Row::Source>,
    Row: RetainedRecord,
{
    fn source(self) -> &'r Row::Source {
        self.original.source()
    }

    fn is_complete(self) -> bool {
        self.original.is_read_complete()
    }

    fn record(self, reference: &DiagnosticEvidenceRef) -> Result<Option<&'r Row>> {
        Self::record(self, reference)
    }

    fn rows(self) -> Result<Vec<(DiagnosticEvidenceRef, &'r Row)>> {
        let rows = self.original.records().iter().enumerate();
        rows.map(|(position, row)| Ok((self.original.reference(position)?, &row.row().record))).collect()
    }
}

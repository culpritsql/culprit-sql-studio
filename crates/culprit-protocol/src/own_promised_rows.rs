//! The rows that a follow-up read promised. What it recorded about itself says which ones, and only its engine can read
//! that.
use crate::own_rows::HostSource;

/// Counts the promised rows of one capture, page after page.
pub trait PromisedRows<Source: HostSource>: Send + Sync {
    /// Rows that no read promises are passed over.
    fn record(&mut self, row: &Source::Row);

    /// Whether every row that the capture promised came, and none of them twice. True for one that promises nothing.
    fn are_complete(&self, source: &Source) -> bool;
}

/// An engine whose follow-up reads promise rows.
pub trait OwnPromises<Source: HostSource> {
    fn promised_rows() -> Box<dyn PromisedRows<Source>>;
}

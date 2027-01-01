//! What a read of a file has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
use crate::{own_scans::FileAnalysis, selected::SelectedRow, session::FileSession};
use culprit_model::Result;
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};
use std::convert::Infallible;

pub trait FileRead: Sized + 'static {
    const RECIPE: Recipe<Self>;
    /// A [`SharedRow`] fills a dataset that every engine has. A row of a dataset that only SQLite has is a
    /// [`ReadRow`](culprit_protocol::declared_reads::ReadRow).
    type Row;
    /// What the checks do with its rows. If none reads them yet, it says which one has to.
    const READ_BY: ScanUse<FileAnalysis>;
    /// `None` if the file has no such source.
    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<Self::Row>>>;
    /// Fills an empty file, so that the read finds at least two rows there, or the only one that a file can have. The
    /// tests read it. Each text of a customer has [`CUSTOMER_VALUE`](culprit_protocol::declared_reads::test_support) in it.
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str;
    /// A part of what this read, and no other one, makes of its example: some fields of a saved row, and one of their values
    /// is in the example itself. So a test fails when the read asks, decodes or saves something else.
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value;
}

/// What a read asks and how much it may answer.
pub struct Recipe<Read> {
    pub id: ReadId<Read>,
    /// Goes up when the statements or the meaning of a row change.
    pub version: u32,
    pub purpose: RecipePurpose,
    pub repeats: Repeats,
    /// SQLite has no servers on which a read could be approved, only files of every size.
    pub approval: Approval<Infallible>,
    /// Here that is a file which nobody may write to.
    pub on_standby: OnStandby,
    /// Its rows and its coverage have this name. Saved reports hold it.
    pub source: &'static str,
    /// The most rows that a capture publishes.
    pub max_rows: u32,
    /// Every statement that it can send. The file's clock dates the rows before and after them.
    pub sql: &'static [&'static str],
}

/// A row of a dataset that every engine has.
pub trait SharedRow {
    fn is_valid(&self) -> bool;
    /// The form that every engine gives such a row. One row can have several values that are saved one by one.
    fn publish(self) -> impl IntoIterator<Item = SelectedRow>;
}

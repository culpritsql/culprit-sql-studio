//! What a read of PostgreSQL has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{
    family::declared::{Product, Recipe},
    instance::Metadata,
    own_scans::DatabaseAnalysis,
};
use culprit_model::{
    GrammarProfile, Result,
    releases::{Release, Releases},
};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RetainedPointFamily, declared_reads::ReadRow, saved_scan::ScanUse,
    source_read::ReadPolicy, text_query::Row,
};

use super::{OwnPageRow, PostgresDataset, page::Page};

const fn release(name: &'static str, major: &'static [u32]) -> Release {
    Release { name, numbers: major }
}

/// The releases that the statements are written for, the oldest first. A later one gets those of the last.
pub const RELEASES: &[Release] = &[
    release("14", &[14]),
    release("15", &[15]),
    release("16", &[16]),
    release("17", &[17]),
    release("18", &[18]),
    release("19", &[19]),
];

/// The counters are complete since version 1.9 of `pg_stat_statements`, which came with 14.
pub(crate) const SINCE_14: Releases = Releases::Since(release("14", &[14]));
/// Two readings of a standby's conflicts can only be compared if the server says how it fetches its statistics. 15 was the
/// first to say it.
pub(crate) const SINCE_15: Releases = Releases::Since(release("15", &[15]));
/// `pg_stat_get_backend_subxact` came with 16.
pub(crate) const SINCE_16: Releases = Releases::Since(release("16", &[16]));
/// `pg_stat_subscription_stats` says since 18 which conflicts stopped the worker of a subscription.
pub(crate) const SINCE_18: Releases = Releases::Since(release("18", &[18]));

/// What the server says for this release, without a minor one.
pub fn version_of(release: &Release) -> u32 {
    release.numbers[0] * 10_000
}

/// The statements of a read depend on the version of the server.
pub type Declared = crate::family::declared::Declared<u32>;

pub const PRODUCT: Product<u32> = Product { name: "PostgreSQL", releases: RELEASES, example: version_of };

/// Refuse a server that the approval doesn't cover. A read that a person starts has no approval and goes to every server.
pub(super) fn check_release(approved: Option<Releases>, version: u32) -> Result<()> {
    PRODUCT.admit(approved, &[version / 10_000])
}

/// A capture gives up early, so a slow server keeps its capacity for its own work.
pub(crate) const TELEMETRY: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 5_000, ..CollectionBudget::ordinary_read() };
/// A short list that a schedule reads. On PostgreSQL 14 to 18 none of them took more than 0.3 s in all.
pub(crate) const SHORT_LIST: CollectionBudget = CollectionBudget { max_queries: 8, ..TELEMETRY };
/// The session's own setup, and two database and member bounds.
pub(super) const CONTEXT_QUERIES: u32 = 5;
/// The tables or the indexes of a database, in parts if there are many. A database with more than this keeps the first
/// ones by number, and the capture says how many tables there are.
///
/// On PostgreSQL 15 to 18, 2,000 tables with 6,000 indexes cost up to 0.15 s of CPU for the tables and 0.2 s for the
/// indexes.
pub(crate) const CATALOG: CollectionBudget = CollectionBudget {
    page_rows: 250,
    page_bytes: 4 * 1024 * 1024,
    total_bytes: 128 * 1024 * 1024,
    max_queries: CONTEXT_QUERIES + 110,
    statement_timeout_ms: 1_000,
    total_timeout_ms: 15_000,
    ..CollectionBudget::upper_limits()
};
/// What a read may spend that only a person starts.
pub(crate) const PAGES: CollectionBudget = CollectionBudget::upper_limits();

/// One read of PostgreSQL, whatever its form.
pub trait DeclaredRecipe: Sized + 'static {
    const RECIPE: Recipe<Self>;
    /// What the checks do with its rows. If none reads them yet, it says which one has to.
    const READ_BY: ScanUse<DatabaseAnalysis>;
    /// What a server of this version answered, two rows at least if the read can have them. Each text of a customer has
    /// [`CUSTOMER_VALUE`](culprit_protocol::declared_reads::test_support) in it.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, standby: bool) -> Answers;
    /// A part of what this read, and no other one, makes of its recording: some fields of a saved row or of its capture, and
    /// one of their values is in the recording itself. So a test fails when the read asks, decodes or saves something else.
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value;
}

/// One statement that answers with a list which only PostgreSQL has. Its rows and its captures have the name of its one source.
pub trait ListRead: DeclaredRecipe {
    type Row: ReadRow;
    /// The rows that stay if there are too many come first.
    fn sql(server: &Metadata, limit: usize) -> String;
    fn decode(row: &Row, server: &Metadata, grammar: &GrammarProfile) -> Result<Self::Row>;
}

/// A read that the pager brings in a way of its own. Its rows are in the form that every engine has, or are facts that its
/// row in the table names.
pub trait PagedRead: DeclaredRecipe {
    const DATASET: DatasetFields<PostgresDataset>;
    const PAGE: Page;
}

/// What a read with a capture of its own fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fills {
    /// The polls of the sessions, and the questions about one of them.
    Activity,
    Dataset(DatasetFields<PostgresDataset>),
}

/// A read that follows one request or brings several sources at once.
pub trait OwnRead: DeclaredRecipe {
    const FILLS: Fills;
    fn statements(limit: &CollectionBudget, version: &u32) -> Result<Vec<String>>;
}

/// A question about a case that only PostgreSQL is asked.
pub trait QuestionRead: DeclaredRecipe {
    const POLICY: ReadPolicy;
    /// Which history its points belong to. `None` if nobody reads them over time.
    const HISTORY: Option<RetainedPointFamily>;
    fn statements(limit: &CollectionBudget, version: &u32) -> Result<Vec<String>>;
}

/// A list with its place in the table. Only the table can write this.
pub trait Listed: ListRead {
    fn page_row(row: Self::Row) -> OwnPageRow;
}

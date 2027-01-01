//! What a read of YugabyteDB has to say about itself. Nothing here has a default, so a read that forgets one doesn't compile.
use super::paged::Pages;
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{
    family::declared::Recipe,
    own_scans::NodeAnalysis,
    paged_capture::PageRow,
    probe::{BACKEND_PID_SQL, Identity, Probe, identity_sql, instruments_sql, probe_sql},
};
use culprit_model::{Result, error::SourceRefusal};
use culprit_protocol::{
    CollectionBudget,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, NoticeRead, Row, query_one},
};

/// What a read may spend that only a person or an operator starts.
pub(crate) const PAGES: CollectionBudget = CollectionBudget::upper_limits();
/// A read that the collector starts by itself gives up early, so a slow node keeps its capacity for its own work.
pub(crate) const TELEMETRY: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 5_000, ..CollectionBudget::ordinary_read() };

/// One read of YugabyteDB, whatever its form.
pub trait DeclaredRecipe: Sized + 'static {
    const RECIPE: Recipe<Self>;
    /// What the checks do with its rows. If none reads them yet, it says which one has to.
    const READ_BY: ScanUse<NodeAnalysis>;
    /// What a node answered, two rows at least if the read can have them. More than one answer if the version or the rights
    /// of the login change the statements. Each text of a customer has
    /// [`CUSTOMER_VALUE`](culprit_protocol::declared_reads::test_support) in it.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers>;
    /// A part of what this read, and no other one, makes of a recording: some fields of a saved row or of its capture, and
    /// one of their values is in the recording itself. So a test fails when the read asks, decodes or saves something else.
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value;
}

/// One statement that answers with a list.
pub trait ListRead: DeclaredRecipe {
    /// A row of a dataset that only YugabyteDB has is a [`ReadRow`](culprit_protocol::declared_reads::ReadRow).
    type Row: Into<PageRow>;
    const WHOSE: Whose;
    const WITHOUT_ROWS: WithoutRows;
    /// How many rows the whole list has, if each row says it. A list that was cut short then says how many are missing.
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>>;
    /// The rows that stay if there are too many come first.
    fn sql(asked: &Asked<'_>) -> Result<String>;
    fn parameter() -> Option<ArrayParameter>;
    fn decode(row: &Row, asked: &Asked<'_>) -> Result<Self::Row>;
}

/// What a list may ask, and who answers.
pub struct Asked<'a> {
    pub server: &'a Identity,
    pub(super) node: &'a str,
    pub budget: &'a CollectionBudget,
    /// The most rows that the statement may bring.
    pub rows: usize,
}

impl Asked<'_> {
    /// A list that is about one node never gets to [`UNNAMED`](crate::own_node::UNNAMED).
    pub fn node(&self) -> &str {
        self.node
    }
}

/// Whose rows a list has, and so what its capture says about the node that answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Each node has its own. Without its name and its start they are nobody's.
    Node,
    /// The database has them, and each node counts something in them for itself. So the capture also names the other nodes.
    CountedByNode,
    /// The database has them, with something that the node knows about them, such as an estimate. Any node has that.
    KnownToNode,
    /// Every node has them, each with a value of its own.
    SetOnNode,
    /// The database has them, whichever node lists them.
    Database,
}

impl Whose {
    pub(super) const fn needs_the_name(self) -> bool {
        matches!(self, Self::Node | Self::CountedByNode | Self::SetOnNode)
    }
}

/// What it means that a list has no rows.
#[derive(Clone, Copy)]
pub enum WithoutRows {
    /// The server has none.
    NoneThere,
    /// The server can be set up so that it keeps none. An empty list proves nothing until this was asked.
    MaybeNotKept(Kept),
}

/// Whether the server keeps what a list would have.
#[derive(Clone, Copy)]
pub struct Kept {
    pub sql: &'static str,
    /// What the one row of the answer says.
    pub says_none: fn(&Row) -> bool,
    pub refusal: fn() -> SourceRefusal,
}

impl Kept {
    pub(super) async fn keeps_none(&self, reader: &mut impl NoticeRead) -> Result<bool> {
        Ok(query_one(reader, self.sql).await?.is_some_and(|row| (self.says_none)(&row)))
    }
}

/// How a read gets its rows.
#[derive(Clone, Copy)]
pub enum Form {
    /// A poll, which can have a second question.
    Activity,
    /// About one request that somebody looks at.
    MaintenanceProgress,
    /// About one node in trouble.
    NodeWork,
    /// Several sources in one capture.
    Operational,
    Pages(Pages),
}

/// A read with its form. Every [`ListRead`] has one, and the others have a capture of their own.
pub trait FormedRead: DeclaredRecipe {
    const FORM: Form;
    /// Everything that it can send beside the questions about the server and the session.
    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>>;
}

/// Each capture identifies the server and its own connection before and after it reads. A poll and a list do it more cheaply.
pub(super) fn every_statement<Read: FormedRead>(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
    let mut statements = match Read::FORM {
        Form::Activity | Form::Pages(Pages::List(_)) => vec![identity_sql(server.own_node())],
        Form::Pages(Pages::Counters | Pages::Definitions) => vec![identity_sql(server.own_node()), instruments_sql()],
        _ => vec![probe_sql(), server.own_node().sql(), BACKEND_PID_SQL.into()],
    };
    statements.extend(Read::statements(limit, server)?);
    Ok(statements)
}

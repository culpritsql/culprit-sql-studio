//! What the pager has to know about a read: its statement, its rows and whom it asks.
use super::{
    declaration::Listed,
    native::{memory::Access, metadata::Metadata},
    paged::relation_list::Kind,
};
use crate::{family::rights::ALL_STATS, instance::MetadataCatalogs, paged_capture::PageRow};
use culprit_model::{GrammarProfile, Profile, Result, error::DeclaredRight, releases::Releases};
use culprit_protocol::{
    CollectionBudget,
    scan_sources::same_id,
    text_query::{ArrayParameter, Row},
};

/// How the pager brings the rows of one read.
pub struct Page {
    /// Saved captures hold it as the name of their source.
    pub capture: &'static str,
    /// What the read has to know about its server before it can ask.
    pub catalogs: MetadataCatalogs,
    pub names_its_server: NamesItsServer,
    /// Nobody measured this read, but another one of the same view. An operator can approve it for the releases of that one.
    /// `None` if the read can only have an approval of its own.
    pub measured_like: Option<Releases>,
    /// The rows belong to the server that answered, and not to the database wherever it runs.
    pub is_of_its_server: bool,
    /// Without the right to see every session the answer would lack something and not say so.
    pub needs_full_visibility: bool,
    /// What this server has of the read's sources.
    pub sources: fn(&Metadata) -> Vec<String>,
    /// Several reads share a view, so the name of a source alone doesn't say that a row is of this read. `None` if it isn't.
    pub source_of: fn(&PageRow) -> Option<&str>,
    /// Whether the read can see all of a source on a primary, or on a standby.
    pub is_whole: fn(source: &str, standby: bool) -> bool,
    /// Whether the end of the read still has the server of its beginning.
    pub same_server: fn(&Metadata, &Metadata) -> bool,
    /// One server for each text that the statement can take on this version.
    pub servers: fn(Metadata) -> Vec<(Metadata, Access)>,
    pub form: Form,
}

/// When a read names the server that answered.
pub enum NamesItsServer {
    /// With an approval and without one. So both send the same statements, and what was measured before the approval holds
    /// after it.
    Always,
    /// Without an approval only if the server passes this. An approval needs it too.
    If(fn(&Metadata) -> Result<()>),
    /// Only with an approval.
    Approved,
    /// The read is about the whole server.
    IsItself,
}

/// How many statements a read needs, and how its rows come.
pub enum Form {
    Once(Once),
    /// The counters of the statements. Many of them share a record, and a survey comes first on a server that can have more
    /// than the read lists.
    StatementCounters,
    /// In parts, if the database has many of them.
    Relations(Kind, Decode),
    /// The list first, and then the values in steps.
    Sequences,
}

/// One statement whose rows are the records.
pub struct Once {
    pub sql: fn(&Asked<'_>) -> Result<String>,
    pub parameter: Option<fn() -> ArrayParameter>,
    pub decode: Decode,
}

pub struct Asked<'a> {
    pub server: &'a Metadata,
    pub budget: &'a CollectionBudget,
    /// Whether the login may see the parts of the server's memory.
    pub memory: Access,
    pub profile: &'static Profile,
    /// The most rows that the statement may bring.
    pub limit: usize,
}

pub type Decode = fn(&Row, &Answering<'_>) -> Result<PageRow>;

pub struct Answering<'a> {
    pub server: &'a Metadata,
    pub grammar: &'a GrammarProfile,
    /// Whether the read has named its server. A row then has to be one of that server.
    pub is_named: bool,
}

/// The same text for every server of this version.
pub(super) fn one_text(server: Metadata) -> Vec<(Metadata, Access)> {
    vec![(server, Access::Unsupported)]
}

pub(super) fn on_primary_and_standby(server: Metadata) -> Vec<(Metadata, Access)> {
    let standby = Metadata { standby: true, ..server.clone() };
    [server, standby].map(|server| (server, Access::Unsupported)).into()
}

/// The source of a list that always has the same one.
pub(super) fn only(source: &str) -> Vec<String> {
    vec![source.to_owned()]
}

/// The server doesn't refuse a login without this right. It leaves out what other logins do.
pub(super) const fn needs_all_stats(rights: &[DeclaredRight]) -> bool {
    let mut at = 0;
    while at < rights.len() {
        if same_id(rights[at].right, ALL_STATS[0].right) {
            return true;
        }
        at += 1;
    }
    false
}

impl Page {
    /// A list that only PostgreSQL has. Its file says the rest.
    #[allow(dead_code, reason = "The table can have no list of PostgreSQL's own")]
    pub(super) const fn list<R: Listed>() -> Self {
        Self {
            capture: R::RECIPE.sources[0],
            catalogs: MetadataCatalogs::Activity,
            names_its_server: NamesItsServer::Always,
            measured_like: None,
            is_of_its_server: false,
            needs_full_visibility: needs_all_stats(R::RECIPE.rights),
            sources: |_| only(R::RECIPE.sources[0]),
            source_of: |row| match row {
                PageRow::Own(row) if row.as_row().as_any().is::<R::Row>() => Some(R::RECIPE.sources[0]),
                _ => None,
            },
            is_whole: |_, _| true,
            same_server: Metadata::same_source,
            servers: one_text,
            form: Form::Once(Once {
                sql: |asked| Ok(R::sql(asked.server, asked.limit)),
                parameter: None,
                decode: |row, answering| {
                    let row = R::decode(row, answering.server, answering.grammar)?;
                    Ok(PageRow::Own(R::page_row(row)))
                },
            }),
        }
    }
}

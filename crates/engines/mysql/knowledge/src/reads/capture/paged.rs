//! Every paged native source is selected and decoded from the same declaration.
use super::{profile::CaptureHost, recipes::rights};
use crate::{
    catalog::HeldTables,
    digest_history::DigestList,
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow},
    reads::{
        Flavor,
        native::{
            self,
            metadata::{ConnectionContext, Metadata},
            operational::Way,
        },
        session::{QUERIES_WITH_VALUES, QueryRead, Rec, SESSION_SETUP_QUERIES, Value, statement_limit},
        variables::VariableSet,
    },
};
use culprit_check_kit::statement_changes::listed_within;
use culprit_model::{ErrorCode, Result, SourceFailure, coverage::HiddenRows, error::DeclaredRight};
use culprit_protocol::{
    CollectionBudget, SnapshotScope,
    list_parts::{ListLimits, SlowStatement},
};
use std::{sync::Arc, time::Duration};

mod context;
pub(super) mod digest_texts;
mod digests;
mod folded_tables;
mod joined;
use digests::DigestRead;
pub use digests::EarlierDigests;
pub(super) mod statements;
mod streams;
mod table_list;
mod unopened;
use streams::NativeStreams;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recipe {
    Settings,
    Statements,
    Definitions,
    Replication,
    Catalog(native::catalog::Kind),
    Operational(native::operational::Kind),
}
impl MysqlSnapshotKind {
    /// An installed dataset can use several ordered queries, each with its own completion evidence.
    fn recipes(self) -> std::sync::Arc<[Recipe]> {
        use native::{catalog::Kind as Catalog, operational::Kind};
        match self {
            Self::Settings => [Recipe::Settings].into(),
            Self::StatementCounters => [Recipe::Statements].into(),
            Self::StatementDefinitions => [Recipe::Definitions].into(),
            Self::Replication => [Recipe::Replication].into(),
            Self::Catalog(Catalog::Statistics) => {
                [Recipe::Catalog(Catalog::Statistics), Recipe::Catalog(Catalog::Histograms)].into()
            }
            Self::Catalog(kind) => [Recipe::Catalog(kind)].into(),
            Self::Cleanup => [Recipe::Operational(Kind::Transactions)].into(),
            Self::Operational => native::operational::ALL.iter().copied().map(Recipe::Operational).collect(),
        }
    }

    /// Every source that the read asks, whether or not a server has it.
    pub(crate) fn sources(self) -> Vec<&'static str> {
        self.recipes().iter().map(|recipe| recipe.source()).collect()
    }
}

impl MysqlPagedHeader {
    pub fn kind(&self) -> MysqlSnapshotKind {
        self.kind
    }

    pub fn database(&self) -> &culprit_model::DatabaseIdentity {
        &self.database
    }

    pub fn observed_from(&self) -> &str {
        &self.observed_from
    }

    pub fn execution(&self) -> Option<&culprit_protocol::NativeReadContext> {
        self.execution.as_deref()
    }

    pub fn settings(&self) -> Option<&MysqlSettingsFrame> {
        self.settings.as_ref()
    }

    /// Digests and channels are those of the server that answered, if it says which one it is. The others are of the whole
    /// database, or name their server themselves.
    pub fn partition(&self) -> culprit_protocol::SourcePartition {
        use MysqlSnapshotKind::{
            Catalog, Cleanup, Operational, Replication, Settings, StatementCounters, StatementDefinitions,
        };
        use culprit_protocol::SourcePartition;
        match (self.kind, self.execution()) {
            (Replication | StatementCounters | StatementDefinitions, Some(execution)) => execution.partition.clone(),
            (Settings | Catalog(_) | Operational | Cleanup, _) | (_, None) => SourcePartition::Target,
        }
    }

    pub fn capture_source(&self) -> Result<String> {
        let source = self.sources().next().ok_or_else(native::invalid)?;
        Ok(crate::incidents::telemetry_source(source))
    }

    pub fn sources(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.recipes.iter().map(|recipe| recipe.source())
    }

    /// The page header and driver share the original selection. Some different datasets use the same native view.
    pub fn accepts(&self, source: &str, row: &MysqlSnapshotRow) -> bool {
        self.database.engine == crate::ID
            && self
                .recipes
                .iter()
                .any(|recipe| recipe.source() == source && recipe.accepts(row, &self.database.database))
    }
}

impl Recipe {
    fn accepts(self, row: &MysqlSnapshotRow, database: &str) -> bool {
        match (self, row) {
            (Self::Settings, MysqlSnapshotRow::Setting(_)) | (Self::Replication, MysqlSnapshotRow::Replication(_)) => {
                true
            }
            (Self::Operational(kind), MysqlSnapshotRow::Operational(set)) => kind.owns(set, Some(database)),
            (Self::Statements, MysqlSnapshotRow::StatementCounters(block)) => {
                block.samples.iter().all(|sample| crate::digest_history::matches_schema(&sample.identity, database))
            }
            (Self::Statements, MysqlSnapshotRow::StatementPopulation(_)) => true,
            (Self::Statements, MysqlSnapshotRow::ShownStatements(digests)) => {
                digests.iter().all(|digest| crate::digest_history::matches_schema(&digest.identity, database))
            }
            (Self::Definitions, MysqlSnapshotRow::StatementDefinition(definition)) => {
                crate::digest_history::matches_schema(&definition.identity, database)
            }
            (Self::Catalog(kind), MysqlSnapshotRow::Catalog(observed, row)) => {
                kind == *observed && kind.owns(row.catalog(), database)
            }
            _ => false,
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Settings => VariableSet::Configuration.source(),
            Self::Replication => native::replication::SOURCE,
            Self::Statements | Self::Definitions => native::statements::SOURCE,
            Self::Catalog(kind) => kind.source(),
            Self::Operational(kind) => kind.source(),
        }
    }
    /// How many digests a read lists. Up to a hundred statements of the counters share a record.
    fn places(self, budget: &CollectionBudget) -> u32 {
        if self == Self::Statements { listed_within(budget) } else { budget.max_snapshot_rows }
    }
    /// How many rows of a list that doesn't choose its digests are kept.
    fn most_rows(self, budget: &CollectionBudget) -> usize {
        let all = budget.max_snapshot_rows as usize;
        if let Self::Operational(kind) = self { kind.most_rows().min(all) } else { all }
    }
    /// The most rows that the server sends for it. One more than is kept shows that there are more.
    fn row_limit(self, budget: &CollectionBudget) -> usize {
        let saved = self.most_rows(budget) + 1;
        if let Self::Catalog(kind) = self { kind.native_rows(saved) } else { saved }
    }
    fn list_in_parts(self, flavor: Flavor) -> Option<native::catalog::Kind> {
        if let Self::Catalog(kind) = self { kind.is_read_in_parts(flavor).then_some(kind) } else { None }
    }
    /// The ways in which a server like this can be asked for it.
    fn ways(self, flavor: Flavor, version: &str) -> Vec<Way> {
        if let Self::Operational(kind) = self { kind.ways(flavor, version) } else { vec![Way::Usual] }
    }
    /// A login that may not see who holds a table gets another statement.
    fn leaves_out_held(self, flavor: Flavor, version: &str) -> bool {
        matches!(self, Self::Catalog(kind) if kind.leaves_out_held(flavor, version))
    }
    fn reads_digests(self) -> bool {
        matches!(self, Self::Statements | Self::Definitions)
    }
    fn query(
        self,
        flavor: Flavor,
        version: &str,
        digests: Option<(&native::statements::Layout, &DigestList, u32)>,
        held: HeldTables,
        way: Way,
        budget: &CollectionBudget,
    ) -> Result<String> {
        match self {
            Self::Settings => native::settings::query(flavor),
            Self::Replication => Ok(native::replication::query(flavor, version).into()),
            Self::Catalog(kind) => Ok(kind.query(flavor, version, self.row_limit(budget), held)),
            Self::Operational(kind) => Ok(kind.query(flavor, version, self.row_limit(budget), way)),
            Self::Statements => {
                let (layout, list, limit) = digests.ok_or_else(native::invalid)?;
                layout.counters_query(list, limit)
            }
            Self::Definitions => {
                let (layout, list, limit) = digests.ok_or_else(native::invalid)?;
                layout.definitions_query(list, limit, budget.max_sql_bytes as usize)
            }
        }
    }
    fn decode(
        self,
        row: &Rec,
        meta: &Metadata,
        budget: &CollectionBudget,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<MysqlSnapshotRow> {
        let database = &meta.connection.database_name;
        let flavor = meta.connection.flavor;
        match self {
            // An index has several rows, see `NativeStreams::objects`.
            Self::Catalog(_) => Err(native::invalid()),
            Self::Replication => native::replication::channel(row, flavor).map(MysqlSnapshotRow::Replication),
            // The answer depends on how it was asked, see `Source::operational`.
            Self::Operational(_) => Err(native::invalid()),
            // These rows share a record, see `DigestRead::counters`.
            Self::Statements => Err(native::invalid()),
            Self::Definitions => native::statements::definition(row, database, budget.max_sql_bytes as usize, grammar)
                .map(MysqlSnapshotRow::StatementDefinition),
            Self::Settings => native::settings::decode(row, flavor).map(MysqlSnapshotRow::Setting),
        }
    }

    /// What a login needs for this one source.
    fn rights(self) -> &'static [DeclaredRight] {
        match self {
            Self::Operational(kind) => kind.rights(),
            Self::Settings => rights::OPEN,
            Self::Statements | Self::Definitions => rights::INSTRUMENTS,
            Self::Replication => rights::REPLICATION,
            Self::Catalog(native::catalog::Kind::Triggers) => rights::TRIGGERS,
            Self::Catalog(native::catalog::Kind::Objects) => rights::ROUTINES,
            Self::Catalog(native::catalog::Kind::ForeignKeys) => rights::FOREIGN_KEYS,
            Self::Catalog(_) => rights::TABLES,
        }
    }

    fn accepts_partial(self, code: ErrorCode) -> bool {
        matches!(self, Self::Operational(_) | Self::Catalog(native::catalog::Kind::Histograms))
            && code == ErrorCode::PermissionDenied
    }

    /// How long the read takes depends on how many objects there are. The digests need several statements about one moment,
    /// so without one of them they say nothing.
    fn can_be_too_slow(self) -> bool {
        matches!(self, Self::Catalog(_) | Self::Operational(_))
    }

    /// MySQL has kept column histograms since 8.0. A read that asks for them reads the other sources without them.
    fn exists_on(self, flavor: Flavor, version: &str) -> bool {
        !matches!(self, Self::Catalog(native::catalog::Kind::Histograms))
            || flavor != Flavor::Mysql
            || culprit_model::version_at_least(version, [8, 0, 0])
    }

    /// The database in the lists that this source reads.
    fn database(self, connection: &ConnectionContext) -> Result<&str> {
        use native::{catalog::Kind as Catalog, operational::Kind};
        let names = connection.names();
        match self {
            Self::Statements | Self::Definitions => names.of_statements(),
            Self::Operational(Kind::Tables) | Self::Catalog(Catalog::Histograms) => names.listed(),
            Self::Catalog(Catalog::Objects) => names.of_programs(),
            Self::Catalog(_) | Self::Operational(_) | Self::Settings | Self::Replication => Ok(names.database),
        }
    }

    /// The column with the names of tables, if a server that ignores their case has them in lower case here.
    fn column_of_folded_tables(self) -> Option<&'static str> {
        match self {
            Self::Operational(native::operational::Kind::Tables) => Some("name"),
            Self::Catalog(native::catalog::Kind::Histograms) => Some("table_name"),
            _ => None,
        }
    }

    fn scope(self, meta: &Metadata) -> SnapshotScope {
        let source = self.source().into();
        if !self.exists_on(meta.connection.flavor, &meta.connection.version) {
            SnapshotScope::NotApplicable { source }
        } else if matches!(self, Self::Operational(kind) if kind.requires_instrumentation() && !meta.connection.performance_schema)
        {
            SnapshotScope::Unavailable { source, failure: ErrorCode::Unsupported.into() }
        } else if let Err(unknown) = self.database(&meta.connection) {
            SnapshotScope::Unavailable { source, failure: SourceFailure::of(&unknown, self.rights()) }
        } else {
            let platforms = meta.connection.flavor.platforms();
            let hidden = HiddenRows::of(self.rights(), platforms, |right| meta.grants.held(right));
            SnapshotScope::complete(source).without_hidden(hidden)
        }
    }
}

pub struct Statement {
    pub sql: String,
    pub parameters: Vec<Value>,
    pub row_limit: usize,
    /// How long the server rests before it.
    pub pause: Duration,
}

/// Observations, layout and budget stay together for the entire paged read. The driver owns the stream.
pub struct PagedRead {
    kind: MysqlSnapshotKind,
    declared: std::sync::Arc<[Recipe]>,
    metadata: Option<Metadata>,
    /// Only a read of the catalog asks for them.
    generation: Option<u64>,
    streams: Option<NativeStreams>,
    layout: Option<native::statements::Layout>,
    digests: Option<DigestRead>,
    /// Only a read of the statement counters looks at it.
    earlier: Option<Arc<EarlierDigests>>,
    budget: CollectionBudget,
}

/// The session's setup, and at both ends which server answers. A list that left too little for the last one would lose
/// everything that it has read.
const CONTEXT_QUERIES: u32 =
    SESSION_SETUP_QUERIES + native::metadata::IDENTITY_QUERIES + native::metadata::CLOSING_IDENTITY_QUERIES;
/// A part of a list, and on MariaDB the question which of its tables the server couldn't open.
const LIST_QUERIES: u32 = QUERIES_WITH_VALUES + 1;

/// The tables or the indexes of a schema, in parts if there are many. A database with more than this keeps the first ones
/// by name, and the capture says how many there are.
///
/// On MySQL 8.0 and 8.4 and MariaDB 10.6 to 11.8, each list of 2,000 tables with 8,000 columns of indexes took up to 0.1 s
/// of CPU. With 20,000 tables MySQL needed 0.3 to 1.4 s. MariaDB opens each table for its part of the list and needed 4 to
/// 8 s, in parts of at most 0.54 s.
const CATALOG_LIMIT: CollectionBudget = CollectionBudget {
    page_rows: 250,
    page_bytes: 4 * 1024 * 1024,
    total_bytes: 128 * 1024 * 1024,
    max_queries: CONTEXT_QUERIES + 110 * LIST_QUERIES,
    statement_timeout_ms: 1000,
    total_timeout_ms: 15_000,
    ..CollectionBudget::upper_limits()
};

/// For what is no long list: the counters of a server, its channels, and the statements that ran most.
const ORDINARY_LIMIT: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1000, total_timeout_ms: 5_000, ..CollectionBudget::ordinary_read() };

fn list_limits(budget: &CollectionBudget) -> ListLimits {
    ListLimits {
        statement: statement_limit(budget),
        read: Duration::from_millis(budget.total_timeout_ms.into()),
        statements: budget.max_queries.saturating_sub(CONTEXT_QUERIES) / LIST_QUERIES,
        rows: budget.max_snapshot_rows as usize,
        slow_statement: SlowStatement::EndsTheList,
    }
}

pub(super) fn catalog_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&CATALOG_LIMIT)
}

/// On MySQL, one statement answers for all columns, so it may run as long as the collector lets a statement run.
pub(super) fn sequences_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&CollectionBudget { statement_timeout_ms: 1500, ..CATALOG_LIMIT })
}

pub(super) fn ordinary_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&ORDINARY_LIMIT)
}

impl PagedRead {
    pub fn new(kind: MysqlSnapshotKind, budget: &CollectionBudget) -> Self {
        Self {
            kind,
            declared: kind.recipes(),
            metadata: None,
            generation: None,
            streams: None,
            layout: None,
            digests: None,
            earlier: None,
            budget: budget.clone(),
        }
    }

    /// The last complete read of the same provider.
    pub fn after(mut self, earlier: Option<Arc<EarlierDigests>>) -> Self {
        self.earlier = earlier;
        self
    }

    /// What the next read of the counters compares itself with. The caller asks once this read is complete and its server
    /// is still the same.
    pub fn remembered(&mut self) -> Option<Arc<EarlierDigests>> {
        self.digests.take()?.remembered(self.metadata.take()?).map(Arc::new)
    }

    fn metadata(&self) -> Result<&Metadata> {
        self.metadata.as_ref().ok_or_else(native::invalid)
    }

    pub async fn describe(&mut self, reader: &mut impl QueryRead, host: &impl CaptureHost) -> Result<MysqlPagedHeader> {
        if self.metadata.is_some() {
            return Err(native::invalid());
        }
        host.check_profile()?;
        let opening = reader.connection_generation();
        let profile = host.profile();
        let meta = self.read_metadata(reader, host.target()).await?;
        if meta.connection.database.engine != crate::ID
            || meta.connection.database.database != meta.connection.database_name
        {
            return Err(native::invalid());
        }
        self.require_a_known_name(&meta.connection)?;
        let execution = self.bind_owner(&meta, profile, opening, reader.connection_generation())?;
        if let Some(&recipe) = self.declared.iter().find(|recipe| recipe.reads_digests()) {
            meta.connection.require_performance_schema()?;
            let layout = self.read_layout(reader).await?;
            layout.require()?;
            self.digests = Some(self.open_digests(reader, recipe, &meta, &layout).await?);
            self.layout = Some(layout);
        }
        host.check_profile()?;
        let header = MysqlPagedHeader {
            kind: self.kind,
            database: meta.connection.database.clone(),
            observed_from: meta.connection.at.clone(),
            recipes: self.declared.clone(),
            execution: execution.map(Box::new),
            settings: self.settings_frame(&meta),
        };
        self.metadata = Some(meta);
        Ok(header)
    }

    /// If nobody can tell which rows of a list are of this database, its source says so. If that's every source, the read
    /// has nothing else to say.
    fn require_a_known_name(&self, connection: &ConnectionContext) -> Result<()> {
        let mut unknown = Ok(());
        for recipe in self.declared.iter() {
            match recipe.database(connection) {
                Ok(_) => return Ok(()),
                Err(error) => unknown = Err(error),
            }
        }
        unknown
    }

    fn require_selected(&self, recipe: Recipe) -> Result<()> {
        self.declared.contains(&recipe).then_some(()).ok_or_else(native::invalid)
    }

    fn statement(&self, recipe: Recipe, held: HeldTables, way: Way) -> Result<Statement> {
        self.require_selected(recipe)?;
        let meta = self.metadata()?;
        let digests = self.layout.as_ref().zip(self.digests.as_ref());
        let digests = digests.map(|(layout, read)| (layout, read.list(), read.row_limit()));
        let sql = recipe.query(meta.connection.flavor, &meta.connection.version, digests, held, way, &self.budget)?;
        Ok(Statement {
            parameters: match recipe {
                Recipe::Catalog(_) => crate::catalog::schema_parameters(&sql, recipe.database(&meta.connection)?),
                Recipe::Statements | Recipe::Definitions => {
                    native::statements::parameters(recipe.database(&meta.connection)?)
                }
                Recipe::Operational(kind) if kind.database_scoped() => {
                    native::statements::parameters(recipe.database(&meta.connection)?)
                }
                Recipe::Operational(_) | Recipe::Settings | Recipe::Replication => vec![],
            },
            sql,
            row_limit: digests.map_or(recipe.row_limit(&self.budget), |(_, _, limit)| limit as usize),
            pause: Duration::ZERO,
        })
    }
}

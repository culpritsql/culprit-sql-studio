//! Every paged native source is selected and decoded from the same declaration.
use crate::{
    paged_capture::{MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow},
    reads::{
        Flavor,
        native::{
            self,
            metadata::{self, Metadata},
        },
        session::{QueryRead, Rec, Target, Value},
        variables::VariableSet,
    },
};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionBudget;

#[derive(Clone, Copy)]
pub enum Recipe {
    Settings,
    Statements,
    Definitions,
    Replication,
    Catalog(native::catalog::Kind),
    Operational(native::operational::Kind),
}
impl Recipe {
    fn for_kind(kind: MysqlSnapshotKind) -> Self {
        match kind {
            MysqlSnapshotKind::Settings => Self::Settings,
            MysqlSnapshotKind::StatementCounters => Self::Statements,
            MysqlSnapshotKind::StatementDefinitions => Self::Definitions,
            MysqlSnapshotKind::Replication => Self::Replication,
            MysqlSnapshotKind::Catalog(kind) => Self::Catalog(kind),
            MysqlSnapshotKind::Cleanup => Self::Operational(native::operational::Kind::Transactions),
            MysqlSnapshotKind::Operational => Self::Operational(native::operational::Kind::Status),
        }
    }

    pub fn snapshot_kind(self) -> MysqlSnapshotKind {
        match self {
            Self::Settings => MysqlSnapshotKind::Settings,
            Self::Statements => MysqlSnapshotKind::StatementCounters,
            Self::Definitions => MysqlSnapshotKind::StatementDefinitions,
            Self::Replication => MysqlSnapshotKind::Replication,
            Self::Catalog(kind) => MysqlSnapshotKind::Catalog(kind),
            Self::Operational(native::operational::Kind::Transactions) => MysqlSnapshotKind::Cleanup,
            Self::Operational(_) => MysqlSnapshotKind::Operational,
        }
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::Settings => VariableSet::Configuration.source(),
            Self::Replication => native::replication::SOURCE,
            Self::Statements | Self::Definitions => native::statements::SOURCE,
            Self::Catalog(kind) => kind.source(),
            Self::Operational(kind) => kind.source(),
        }
    }
    fn query(
        self,
        meta: &Metadata,
        layout: Option<&native::statements::Layout>,
        budget: &CollectionBudget,
    ) -> Result<String> {
        match self {
            Self::Settings => native::settings::query(meta.connection.flavor),
            Self::Replication => {
                Ok(native::replication::query(meta.connection.flavor, &meta.connection.version).into())
            }
            Self::Catalog(kind) => {
                Ok(kind.query(meta.connection.flavor, &meta.connection.version, budget.max_snapshot_rows as usize + 1))
            }
            Self::Operational(kind) => {
                Ok(kind.query(meta.connection.flavor, &meta.connection.version, budget.max_snapshot_rows as usize + 1))
            }
            Self::Statements | Self::Definitions => layout.ok_or_else(native::invalid)?.query(
                matches!(self, Self::Definitions),
                budget.max_snapshot_rows as usize + 1,
                budget.max_sql_bytes as usize,
            ),
        }
    }
    fn decode(
        self,
        row: &Rec,
        meta: &Metadata,
        layout: Option<&native::statements::Layout>,
        budget: &CollectionBudget,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<MysqlSnapshotRow> {
        let database = &meta.connection.database_name;
        let flavor = meta.connection.flavor;
        match self {
            Self::Catalog(kind) => {
                native::catalog::retained(kind, row, database).map(|row| MysqlSnapshotRow::Catalog(kind, row))
            }
            Self::Replication => native::replication::channel(row, flavor).map(MysqlSnapshotRow::Replication),
            Self::Operational(kind) => {
                kind.decode(row, database, flavor, meta.member.as_ref()).map(MysqlSnapshotRow::Operational)
            }
            Self::Statements => native::statements::counters(row, layout.ok_or_else(native::invalid)?, database)
                .map(Box::new)
                .map(MysqlSnapshotRow::StatementCounters),
            Self::Definitions => native::statements::definition(row, database, budget.max_sql_bytes as usize, grammar)
                .map(MysqlSnapshotRow::StatementDefinition),
            Self::Settings => native::settings::decode(row, flavor).map(MysqlSnapshotRow::Setting),
        }
    }

    pub fn accepts_partial(self, code: ErrorCode) -> bool {
        matches!(self, Self::Operational(_) | Self::Catalog(native::catalog::Kind::Histograms))
            && code == ErrorCode::PermissionDenied
    }

    pub fn complete_scope(self, meta: &Metadata) -> bool {
        !matches!(self, Self::Catalog(_)) || meta.database_wide
    }

    pub fn availability(self, meta: &Metadata) -> Availability {
        if matches!(self, Self::Catalog(native::catalog::Kind::Histograms))
            && meta.connection.flavor == Flavor::Mysql
            && !culprit_model::version_at_least(&meta.connection.version, [8, 0, 0])
        {
            Availability::NotApplicable
        } else if matches!(self, Self::Operational(kind) if kind.requires_instrumentation() && !meta.connection.performance_schema)
        {
            Availability::Unavailable(ErrorCode::Unsupported)
        } else {
            Availability::Available
        }
    }
}

pub enum Availability {
    Available,
    NotApplicable,
    Unavailable(ErrorCode),
}

pub struct Statement {
    pub sql: String,
    pub parameters: Vec<Value>,
    pub row_limit: usize,
}

pub struct Recheck {
    pub unchanged: bool,
    pub complete: bool,
}

/// Observations, layout and budget stay together for the entire paged read. The driver owns the stream.
pub struct PagedRead {
    declared: Vec<Recipe>,
    metadata: Option<Metadata>,
    layout: Option<native::statements::Layout>,
    budget: CollectionBudget,
}

impl PagedRead {
    pub fn new(kind: MysqlSnapshotKind, budget: &CollectionBudget) -> Self {
        let recipe = Recipe::for_kind(kind);
        let declared = if matches!(recipe, Recipe::Operational(native::operational::Kind::Status)) {
            native::operational::ALL.iter().copied().map(Recipe::Operational).collect()
        } else if matches!(recipe, Recipe::Catalog(native::catalog::Kind::Statistics)) {
            vec![recipe, Recipe::Catalog(native::catalog::Kind::Histograms)]
        } else {
            vec![recipe]
        };
        Self { declared, metadata: None, layout: None, budget: budget.clone() }
    }

    pub fn recipes(&self) -> &[Recipe] {
        &self.declared
    }

    pub fn metadata(&self) -> Result<&Metadata> {
        self.metadata.as_ref().ok_or_else(native::invalid)
    }

    pub fn binds_instance_owner(&self) -> bool {
        // Setup, native metadata at both ends and the data read. Digest captures also recheck
        // their Performance Schema layout. Smaller budgets can still return raw observations.
        const CHANNEL_QUERIES: u32 = 17;
        const DIGEST_QUERIES: u32 = 24;
        let required = match self.declared.as_slice() {
            [Recipe::Replication] => CHANNEL_QUERIES,
            [Recipe::Statements | Recipe::Definitions] => DIGEST_QUERIES,
            _ => return false,
        };
        self.budget.max_queries >= required
    }
    pub async fn read_metadata(
        &self,
        reader: &mut impl QueryRead,
        target: Target<'_>,
        acquired: bool,
    ) -> Result<Metadata> {
        if acquired {
            metadata::settings(reader, target).await
        } else if self
            .declared
            .iter()
            .any(|recipe| matches!(recipe, Recipe::Operational(native::operational::Kind::Status)))
        {
            metadata::operational(reader, target).await
        } else if self.binds_instance_owner() && self.metadata.as_ref().is_none_or(|before| before.member.is_some()) {
            metadata::instance_snapshot(reader, target, self.metadata.as_ref().and_then(|before| before.started_second))
                .await
        } else {
            metadata::read(reader, target).await
        }
    }

    pub async fn describe(
        &mut self,
        reader: &mut impl QueryRead,
        meta: Metadata,
        execution: Option<culprit_protocol::NativeReadContext>,
        acquired: bool,
    ) -> Result<MysqlPagedHeader> {
        if self.declared.iter().any(|recipe| matches!(recipe, Recipe::Statements | Recipe::Definitions)) {
            if !meta.connection.performance_schema {
                return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
            }
            let layout = native::statements::Layout::read(reader).await?;
            layout.require()?;
            self.layout = Some(layout);
        }
        let header = MysqlPagedHeader {
            kind: self.declared[0].snapshot_kind(),
            database: meta.connection.database.clone(),
            observed_from: meta.connection.at.clone(),
            sources: self.declared.iter().map(|recipe| recipe.source()).collect(),
            execution: execution.map(Box::new),
            settings: acquired.then(|| MysqlSettingsFrame {
                flavor: meta.connection.flavor,
                version: meta.connection.version.clone(),
            }),
        };
        self.metadata = Some(meta);
        Ok(header)
    }

    pub fn statement(&self, recipe: Recipe) -> Result<Statement> {
        let meta = self.metadata()?;
        let scoped = matches!(recipe, Recipe::Statements | Recipe::Definitions | Recipe::Catalog(_))
            || matches!(recipe, Recipe::Operational(kind) if kind.database_scoped());
        Ok(Statement {
            sql: recipe.query(meta, self.layout.as_ref(), &self.budget)?,
            parameters: if scoped { native::statements::parameters(&meta.connection.database_name) } else { vec![] },
            row_limit: self.budget.max_snapshot_rows as usize + 1,
        })
    }

    pub fn decode(
        &self,
        recipe: Recipe,
        row: &Rec,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<MysqlSnapshotRow> {
        recipe.decode(row, self.metadata()?, self.layout.as_ref(), &self.budget, grammar)
    }

    pub async fn recheck(&self, reader: &mut impl QueryRead, after: &Metadata) -> Result<Recheck> {
        let layout_after =
            if self.layout.is_some() { Some(native::statements::Layout::read(reader).await?) } else { None };
        let compatible_layout = self.layout.as_ref().zip(layout_after.as_ref()).is_none_or(|(a, b)| {
            a.columns == b.columns && a.cpu_enabled == b.cpu_enabled && a.digest_enabled == b.digest_enabled
        });
        let complete = self.layout.as_ref().is_none_or(|layout| layout.overflow_calls == 0)
            && layout_after.as_ref().is_none_or(|layout| layout.overflow_calls == 0);

        Ok(Recheck { unchanged: self.metadata()?.same_source(after) && compatible_layout, complete })
    }
}

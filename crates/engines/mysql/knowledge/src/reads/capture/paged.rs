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

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Recipe {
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

    /// A profiled settings read has a local execution witness, but the
    /// configuration remains database-scoped. Digests and channels belong
    /// to the exact observed member only when that owner was available.
    pub fn partition(&self) -> culprit_protocol::SourcePartition {
        use culprit_protocol::SourcePartition;
        match (self.kind, self.execution()) {
            (MysqlSnapshotKind::Settings, _) | (_, None) => SourcePartition::Target,
            (_, Some(execution)) => execution.partition.clone(),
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
            (Self::Settings, MysqlSnapshotRow::Setting(_))
            | (Self::Replication, MysqlSnapshotRow::Replication(_))
            | (Self::Operational(_), MysqlSnapshotRow::Operational(_)) => true,
            (Self::Statements, MysqlSnapshotRow::StatementCounters(sample)) => {
                crate::digest_history::matches_schema(&sample.identity, database)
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
    kind: MysqlSnapshotKind,
    declared: std::sync::Arc<[Recipe]>,
    metadata: Option<Metadata>,
    layout: Option<native::statements::Layout>,
    budget: CollectionBudget,
}

impl PagedRead {
    pub fn new(kind: MysqlSnapshotKind, budget: &CollectionBudget) -> Self {
        Self { kind, declared: kind.recipes(), metadata: None, layout: None, budget: budget.clone() }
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
        let required = match self.declared.as_ref() {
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
        if meta.connection.database.engine != crate::ID
            || meta.connection.database.database != meta.connection.database_name
        {
            return Err(native::invalid());
        }
        if self.declared.iter().any(|recipe| matches!(recipe, Recipe::Statements | Recipe::Definitions)) {
            if !meta.connection.performance_schema {
                return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
            }
            let layout = native::statements::Layout::read(reader).await?;
            layout.require()?;
            self.layout = Some(layout);
        }
        let header = MysqlPagedHeader {
            kind: self.kind,
            database: meta.connection.database.clone(),
            observed_from: meta.connection.at.clone(),
            recipes: self.declared.clone(),
            execution: execution.map(Box::new),
            settings: acquired.then(|| MysqlSettingsFrame {
                flavor: meta.connection.flavor,
                version: meta.connection.version.clone(),
            }),
        };
        self.metadata = Some(meta);
        Ok(header)
    }

    fn require_selected(&self, recipe: Recipe) -> Result<()> {
        self.declared.contains(&recipe).then_some(()).ok_or_else(native::invalid)
    }

    pub fn statement(&self, recipe: Recipe) -> Result<Statement> {
        self.require_selected(recipe)?;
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
        self.require_selected(recipe)?;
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

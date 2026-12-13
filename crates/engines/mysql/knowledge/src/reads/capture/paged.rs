//! Every paged native source is selected and decoded from the same declaration.
use crate::{
    paged_capture::{MysqlSnapshotKind, MysqlSnapshotRow},
    reads::{
        native::{self, metadata::Metadata},
        session::Rec,
        variables::VariableSet,
    },
};
use culprit_model::Result;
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
    pub fn for_kind(kind: MysqlSnapshotKind) -> Self {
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
    pub fn query(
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
    pub fn decode(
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
            Self::Catalog(kind) => native::catalog::retained(kind, row, database).map(MysqlSnapshotRow::Catalog),
            Self::Replication => native::replication::channel(row, flavor).map(MysqlSnapshotRow::Replication),
            Self::Operational(kind) => {
                kind.decode(row, database, flavor, meta.member.as_ref()).map(MysqlSnapshotRow::Operational)
            }
            Self::Statements => native::statements::counters(row, layout.ok_or_else(native::invalid)?, database)
                .map(MysqlSnapshotRow::StatementCounters),
            Self::Definitions => native::statements::definition(row, database, budget.max_sql_bytes as usize, grammar)
                .map(MysqlSnapshotRow::StatementDefinition),
            Self::Settings => native::settings::decode(row, flavor).map(MysqlSnapshotRow::Setting),
        }
    }
}

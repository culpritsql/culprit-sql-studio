//! Original rows and source qualification retained throughout a bounded YSQL catalog stream.
use crate::{
    catalog_scan::OriginalCatalogRow,
    family::{
        catalog::{CatalogRow, DefinitionIdentity},
        settings::SettingRow,
        statement_texts::KnownStatement,
        statements::CapturedStatement,
    },
};
use culprit_model::{
    DatabaseIdentity, Engine, NativePlanIdentity, native_counters::NativeCounterSample, plan::PayloadUnavailable,
};
use culprit_protocol::{
    CatalogDefinitionKind, DatasetFields, NativeReadContext, StatementCounterBlock, StatementPopulation,
};

mod evidence;
#[cfg(test)]
pub(crate) use evidence::measurements;
#[cfg(test)]
pub(crate) mod tests;

pub const PLAN_CACHE: &str = "yb_pg_stat_plans";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SchemaRead {
    Tables,
    Indexes,
    Catalog(CatalogDefinitionKind),
    Settings,
}
impl SchemaRead {
    pub fn source(self) -> &'static str {
        match self {
            Self::Tables => "pg_class",
            Self::Indexes => "pg_index",
            Self::Catalog(kind) => kind.source(),
            Self::Settings => "pg_settings",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PageRead {
    Statements,
    Definitions,
    Plans,
    Schema(SchemaRead),
}
impl PageRead {
    pub fn dataset<D>(self) -> DatasetFields<D> {
        match self {
            Self::Statements => DatasetFields::StatementCounters,
            Self::Definitions => DatasetFields::StatementDefinitions,
            Self::Plans => DatasetFields::RetainedPlans,
            Self::Schema(kind) => match kind {
                SchemaRead::Tables => DatasetFields::Tables,
                SchemaRead::Indexes => DatasetFields::Indexes,
                SchemaRead::Settings => DatasetFields::Settings,
                SchemaRead::Catalog(kind) => kind.into(),
            },
        }
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::Statements | Self::Definitions => crate::statements::SOURCE,
            Self::Plans => PLAN_CACHE,
            Self::Schema(kind) => kind.source(),
        }
    }
}
impl PageRead {
    /// What a read is called that belongs to one node.
    pub(crate) fn source_on(self, node: &str) -> String {
        format!("ysql-{}-{node}", self.source())
    }
}
pub struct PageHeader {
    pub(crate) read: PageRead,
    pub(crate) target: DatabaseIdentity,
    /// The node that answered, if the read says so.
    pub(crate) execution: Option<NativeReadContext>,
    pub(crate) node: String,
    pub(crate) database_oid: u32,
    pub(crate) version: String,
    pub(crate) observed_from: String,
    pub(crate) owner: Engine,
    pub(crate) max_sql_bytes: usize,
}
pub(crate) enum PlanBody {
    Observed(String),
    Unavailable(PayloadUnavailable),
}

pub struct RetainedPlanRow {
    pub(crate) identity: NativePlanIdentity,
    pub(crate) bytes: Option<u64>,
    pub(crate) body: PlanBody,
    pub(crate) counters: Vec<NativeCounterSample>,
    pub(crate) first_used: Option<String>,
    pub(crate) last_used: Option<String>,
}
pub enum PageRow {
    Setting(SettingRow),
    Catalog(CatalogDefinitionKind, CatalogRow),
    Relation(OriginalCatalogRow),
    StatementCounters(Box<StatementCounterBlock>),
    /// All statements of a node, if the read lists only some of them.
    StatementPopulation(Box<StatementPopulation>),
    /// The SQL of the statements that lead the read, as far as sessions have shown it.
    ShownStatements(Vec<KnownStatement>),
    StatementDefinition(CapturedStatement),
    RetainedPlan(RetainedPlanRow),
}

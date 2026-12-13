//! Original rows and source qualification retained throughout a bounded YSQL catalog stream.
use crate::{
    catalog_scan::OriginalCatalogRow,
    family::{
        catalog::{CatalogRow, DefinitionIdentity},
        settings::SettingRow,
        statements::StatementDefinition,
    },
};
use culprit_model::{
    DatabaseIdentity, NativePlanIdentity, NativeQueryIdentity, ResolvedEngine, native_counters::NativeCounterSample,
    plan::PayloadUnavailable,
};
use culprit_protocol::{CatalogDefinitionKind, SourcePartition, StatementCounterSample};

mod evidence;
pub use evidence::CatalogEvidence;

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
    pub fn source(self) -> &'static str {
        match self {
            Self::Statements | Self::Definitions => crate::statements::SOURCE,
            Self::Plans => PLAN_CACHE,
            Self::Schema(kind) => kind.source(),
        }
    }
}
pub struct PageHeader {
    pub read: PageRead,
    pub target: DatabaseIdentity,
    pub partition: SourcePartition,
    pub node: String,
    pub database_oid: u32,
    pub version: String,
    pub observed_from: String,
    pub owner: ResolvedEngine,
    pub max_sql_bytes: usize,
}
pub enum PlanBody {
    Observed(String),
    Unavailable(PayloadUnavailable),
}

pub struct RetainedPlanRow {
    pub identity: NativePlanIdentity,
    pub bytes: Option<u64>,
    pub body: PlanBody,
    pub counters: Vec<NativeCounterSample>,
    pub first_used: Option<String>,
    pub last_used: Option<String>,
}
pub enum PageRow {
    Setting(SettingRow),
    Catalog(CatalogDefinitionKind, CatalogRow),
    Relation(OriginalCatalogRow),
    StatementCounters(StatementCounterSample),
    StatementDefinition(NativeQueryIdentity, StatementDefinition),
    RetainedPlan(RetainedPlanRow),
}

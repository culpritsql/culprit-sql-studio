//! Original rows and source qualification retained throughout a bounded YSQL catalog stream.
use crate::{
    capture_dataset::YugabyteCaptureDataset,
    catalog_scan::OriginalCatalogRow,
    family::{
        catalog::CatalogRow, settings::SettingRow, statement_texts::KnownStatement, statements::CapturedStatement,
    },
    reads::{OwnRow, Read, paged::Pages},
};
use culprit_model::{
    DatabaseIdentity, Engine, NativePlanIdentity, native_counters::NativeCounterSample, plan::PayloadUnavailable,
};
use culprit_protocol::{
    CatalogDefinitionKind, CollectionBudget, DatasetFields, NativeReadContext, StatementCounterBlock,
    StatementPopulation,
};

mod evidence;
#[cfg(test)]
pub(crate) use evidence::measurements;
#[cfg(test)]
pub(crate) mod tests;

pub const PLAN_CACHE: &str = "yb_pg_stat_plans";

/// A read of the table whose rows come in pages.
#[derive(Clone, Copy)]
pub struct PageRead {
    pub(crate) read: &'static Read,
    pub(crate) dataset: DatasetFields<YugabyteCaptureDataset>,
    pub(crate) pages: Pages,
}

impl PageRead {
    /// The read of this type.
    #[cfg(any(test, feature = "native-test-support"))]
    pub fn of<Row: crate::reads::Listed>() -> Self {
        Row::READ.in_pages().expect("a read that has pages")
    }

    pub fn source(self) -> &'static str {
        self.read.declared.sources[0]
    }

    /// As much as the collector takes with it.
    pub fn budget(self) -> CollectionBudget {
        self.read.declared.bounded(&CollectionBudget::ordinary_read())
    }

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
    /// Of a dataset that only YugabyteDB has.
    Own(OwnRow),
}

impl From<SettingRow> for PageRow {
    fn from(row: SettingRow) -> Self {
        Self::Setting(row)
    }
}

impl From<OriginalCatalogRow> for PageRow {
    fn from(row: OriginalCatalogRow) -> Self {
        Self::Relation(row)
    }
}

impl From<RetainedPlanRow> for PageRow {
    fn from(row: RetainedPlanRow) -> Self {
        Self::RetainedPlan(row)
    }
}

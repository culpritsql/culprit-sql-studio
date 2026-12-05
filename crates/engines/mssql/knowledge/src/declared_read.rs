//! The registration and pure consumer of a bounded SQL Server read.

use culprit_model::{Coverage, Result, Source};
use culprit_mssql_portable::ID;
use culprit_protocol::{
    CapturedRead, CollectionBudget, CollectionDescription, Dataset, EngineTypes, Selection, TelemetryStream,
};

use crate::SqlServerVersion;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRoute {
    Scan,
    OptInScan,
    Selected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanPolicy {
    Always,
    OptIn,
    Never,
}

impl ScanPolicy {
    pub const fn allows(self, route: ReadRoute) -> bool {
        match route {
            ReadRoute::Scan => matches!(self, Self::Always),
            ReadRoute::OptInScan => !matches!(self, Self::Never),
            ReadRoute::Selected => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseRole {
    WritablePrimary,
}

pub struct CaptureRecipe<E: EngineTypes> {
    pub id: &'static str,
    pub version: u32,
    pub stream: TelemetryStream,
    pub database_role: DatabaseRole,
    pub editions: &'static [u32],
    pub budget: CollectionBudget,
    pub dataset: fn() -> Dataset<E>,
}

impl<E: EngineTypes<Target = ()>> CaptureRecipe<E> {
    /// This recipe addresses the selected database and takes no additional native target.
    pub fn selection(&self) -> Selection<E> {
        culprit_protocol::SelectionFields::Snapshot { dataset: (self.dataset)(), target: None }
    }
}

pub type ReadMeaning<E, Section> = fn(Option<&CapturedRead<E>>, &Coverage) -> Result<Option<Section>>;

pub struct DeclaredRead<E: EngineTypes, Section> {
    pub source: Source,
    pub query: &'static str,
    pub permissions: &'static [&'static str],
    pub scan: ScanPolicy,
    pub available: fn(SqlServerVersion, ReadRoute) -> bool,
    pub recipe: CaptureRecipe<E>,
    pub admit: fn(&CollectionDescription<E>) -> Result<()>,
    pub meaning: ReadMeaning<E, Section>,
    pub share: fn(Section) -> Section,
}

impl<E: EngineTypes, Section> DeclaredRead<E, Section> {
    pub fn source_id(&self) -> culprit_model::SourceId {
        culprit_model::SourceId::parse(self.source.name).expect("declared source ID")
    }

    pub fn available_on(&self, version: SqlServerVersion, route: ReadRoute) -> bool {
        self.scan.allows(route) && (self.available)(version, route)
    }
}

pub(crate) fn own(value: &impl culprit_model::EngineOwners<culprit_model::EngineId>) -> Result<()> {
    culprit_model::OwnerVisitor::walk(value, &mut |owner| *owner == ID)
        .map_err(|_| culprit_protocol::CollectionStop::InvalidPage.error())
}

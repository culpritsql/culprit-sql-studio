//! The registration and pure consumer of a bounded SQL Server read.

use culprit_model::{Coverage, GenericSection, Result, Source};
use culprit_mssql_portable::ID;
use culprit_protocol::{
    CapturedRead, CapturedReadFields, CollectionBudget, CollectionDescription, CollectionStop, Dataset, EngineTypes,
    NativeReadContext, Sample, Selection, StateSnapshotDescription, TelemetryStream,
};

use crate::{SqlServerVersion, publication::LocalPointKind};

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

/// One selected capture has both a private acquisition context and a public coverage view.
/// Only a validated writable-role bit can leave the acquisition context for publication.
pub struct SelectedRead<E: EngineTypes> {
    pub source: &'static str,
    pub context: fn(&CollectionDescription<E>) -> Result<NativeReadContext>,
    pub section: fn(&CapturedRead<E>) -> Result<GenericSection>,
    pub(crate) publication: LocalPointKind,
}

pub struct DeclaredRead<E: EngineTypes, Section> {
    pub source: Source,
    pub query: &'static str,
    pub permissions: &'static [&'static str],
    pub scan: ScanPolicy,
    pub available: fn(SqlServerVersion, ReadRoute) -> bool,
    pub recipe: CaptureRecipe<E>,
    pub selected: SelectedRead<E>,
    pub admit: fn(&CollectionDescription<E>) -> Result<()>,
    pub validate: fn(&CapturedRead<E>) -> Result<()>,
    pub meaning: ReadMeaning<E, Section>,
    pub share: fn(Section) -> Section,
}

impl<E: EngineTypes, Section> DeclaredRead<E, Section> {
    pub fn source_id(&self) -> culprit_model::SourceId {
        culprit_model::SourceId::parse(self.source.name).expect("declared source ID")
    }

    pub fn owns_retained_read(&self, key: &culprit_protocol::MeaningKey) -> Result<bool> {
        let source = key.source.as_str() == self.selected.source;
        let dataset = key.dataset == self.recipe.id;
        if !source && !dataset {
            return Ok(false);
        }
        if !source || !dataset || key.owner != ID || key.stream != self.recipe.stream {
            return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        }
        Ok(true)
    }

    pub fn public_context<'a, D>(
        &self,
        description: &CollectionDescription<E>,
        snapshot: &'a StateSnapshotDescription<D>,
    ) -> Result<crate::publication::LocalPoint<'a, D>> {
        let context = (self.selected.context)(description)?;
        if snapshot.observation_frame()? != description.observation {
            return Err(CollectionStop::InvalidPage.error());
        }
        let writable = context.database_writable.ok_or_else(|| CollectionStop::InvalidPage.error())?;
        Ok(self.selected.publication.with_snapshot(snapshot, writable))
    }

    /// Enforce the declared row budget before cloning the union's borrowed payloads.
    pub fn retain<'a>(
        &self,
        description: CollectionDescription<E>,
        samples: impl ExactSizeIterator<Item = Result<&'a Sample<E::Row>>>,
        read_complete: bool,
    ) -> Result<CapturedRead<E>>
    where
        E::Row: Clone + 'a,
    {
        if samples.len() > self.recipe.budget.max_snapshot_rows as usize {
            return Err(CollectionStop::InvalidPage.error());
        }
        let rows = samples.map(|row| row.cloned()).collect::<Result<_>>()?;
        let read = CapturedReadFields { description, rows, read_complete };
        (self.validate)(&read)?;
        Ok(read)
    }

    pub fn available_on(&self, version: SqlServerVersion, route: ReadRoute) -> bool {
        self.scan.allows(route) && (self.available)(version, route)
    }
}

pub(crate) fn own(value: &impl culprit_model::EngineOwners<culprit_model::EngineId>) -> Result<()> {
    culprit_model::OwnerVisitor::walk(value, &mut |owner| *owner == ID)
        .map_err(|_| culprit_protocol::CollectionStop::InvalidPage.error())
}

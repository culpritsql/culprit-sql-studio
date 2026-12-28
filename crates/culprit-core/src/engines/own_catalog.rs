//! Finds what an engine says about its own tables and indexes, and lends it what the scan keeps of them.

use crate::{IndexStat, NativeIndexFacts, NativeTableFacts, ResolvedSnapshot, SnapshotDraft, TableStat};
pub use culprit_check_kit::own_catalog::{OwnIndexCatalogJson, OwnTableCatalogJson};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{Kept, KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::{EngineId, Result, SourceOutcome, catalog::TableDdlSource, disclosure::SqlDisclosure};
use culprit_protocol::own_rows::Lends;
use std::{convert::Infallible, marker::PhantomData, sync::LazyLock};

pub(crate) trait EngineCatalog: Send + Sync {
    fn definition_of(&self, table: &TableStat, primary_key: Option<&IndexStat>) -> TableDdlSource;
    fn key_layout<'a>(&self, index: &'a IndexStat) -> KeyLayout<'a>;
    fn accepts_index(&self, table: Option<&TableStat>, index: &IndexStat) -> bool;
    fn project_index_json(
        &self,
        sources: &[SourceOutcome],
        index: &IndexStat,
        policy: SqlDisclosure,
    ) -> Result<OwnIndexCatalogJson>;
    fn project_table_json(
        &self,
        sources: &[SourceOutcome],
        table: &TableStat,
        policy: SqlDisclosure,
    ) -> Result<OwnTableCatalogJson>;
}

struct Host<Own>(PhantomData<fn() -> Own>);

type Entry = (EngineId, &'static dyn EngineCatalog);

static ENGINES: LazyLock<Vec<Entry>> =
    LazyLock::new(|| culprit_knowledge_roster::each_engine!(catalog, catalog_of_engine).into());

#[cfg(engine_answers = "every")]
fn catalog_of_engine<Own: OwnCatalog>(id: EngineId) -> Entry
where
    NativeTableFacts: Lends<Own::Table>,
    NativeIndexFacts: Lends<Own::Index>,
{
    (id, &Host::<Own>(PhantomData))
}

pub(crate) fn own_catalog(engine: &EngineId) -> &'static dyn EngineCatalog {
    culprit_model::record_native_lookup();
    ENGINES.iter().find(|(id, _)| id == engine).map_or(&Host::<WithoutCode>(PhantomData), |(_, catalog)| *catalog)
}

impl<Own: OwnCatalog> EngineCatalog for Host<Own>
where
    NativeTableFacts: Lends<Own::Table>,
    NativeIndexFacts: Lends<Own::Index>,
{
    fn definition_of(&self, table: &TableStat, primary_key: Option<&IndexStat>) -> TableDdlSource {
        Own::definition_of(kept_table::<Own>(table), primary_key.map(kept_index::<Own>))
    }

    fn key_layout<'a>(&self, index: &'a IndexStat) -> KeyLayout<'a> {
        Own::key_layout(kept_index::<Own>(index))
    }

    fn accepts_index(&self, table: Option<&TableStat>, index: &IndexStat) -> bool {
        Own::accepts_index(table.map(kept_table::<Own>), kept_index::<Own>(index))
    }

    fn project_index_json(
        &self,
        sources: &[SourceOutcome],
        index: &IndexStat,
        policy: SqlDisclosure,
    ) -> Result<OwnIndexCatalogJson> {
        Own::project_index_json(sources, kept_index::<Own>(index), policy)
    }

    fn project_table_json(
        &self,
        sources: &[SourceOutcome],
        table: &TableStat,
        policy: SqlDisclosure,
    ) -> Result<OwnTableCatalogJson> {
        Own::project_table_json(sources, kept_table::<Own>(table), policy)
    }
}

/// A single request for engine-specific fields from an admitted snapshot.
/// Row positions refer to the original scan, even if publication hides a row's identity.
pub struct NativeCatalog<'a> {
    snapshot: &'a SnapshotDraft,
    owner: &'static dyn EngineCatalog,
    policy: SqlDisclosure,
}

impl<'a> ResolvedSnapshot<'a> {
    pub fn native_catalog(&self, policy: SqlDisclosure) -> NativeCatalog<'a> {
        let engine = self.engine();
        NativeCatalog { snapshot: self.wire(), owner: own_catalog(&engine.id()), policy: policy.for_owner(engine) }
    }
}

impl NativeCatalog<'_> {
    pub fn table(&self, position: usize) -> Result<OwnTableCatalogJson> {
        let table = self.snapshot.tables.get(position).ok_or_else(super::inputs::invalid_source)?;
        self.owner.project_table_json(&self.snapshot.sources, table, self.policy)
    }

    pub fn index(&self, position: usize) -> Result<OwnIndexCatalogJson> {
        let index = self.snapshot.indexes.get(position).ok_or_else(super::inputs::invalid_source)?;
        self.owner.project_index_json(&self.snapshot.sources, index, self.policy)
    }
}

fn kept_table<Own: OwnCatalog>(table: &TableStat) -> KeptTable<'_, Own>
where
    NativeTableFacts: Lends<Own::Table>,
{
    Kept { row: &table.base, own: table.native.as_ref().and_then(Lends::lend) }
}

fn kept_index<Own: OwnCatalog>(index: &IndexStat) -> KeptIndex<'_, Own>
where
    NativeIndexFacts: Lends<Own::Index>,
{
    Kept { row: &index.base, own: index.native.as_ref().and_then(Lends::lend) }
}

/// An engine that Culprit has no code for. Its catalog is read as every catalog can be.
struct WithoutCode;

impl OwnCatalog for WithoutCode {
    type Table = Infallible;
    type Index = Infallible;

    fn definition_of(_: KeptTable<'_, Self>, _: Option<KeptIndex<'_, Self>>) -> TableDdlSource {
        TableDdlSource::catalog()
    }

    fn key_layout(_: KeptIndex<'_, Self>) -> KeyLayout<'_> {
        KeyLayout::Ordered
    }

    fn accepts_index(_: Option<KeptTable<'_, Self>>, _: KeptIndex<'_, Self>) -> bool {
        true
    }
}

/// An engine that knows nothing about a table that not every engine knows.
impl Lends<Infallible> for NativeTableFacts {
    fn lend(&self) -> Option<&Infallible> {
        None
    }
}

impl Lends<Infallible> for NativeIndexFacts {
    fn lend(&self) -> Option<&Infallible> {
        None
    }
}

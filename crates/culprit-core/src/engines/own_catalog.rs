//! Finds what an engine says about its own tables and indexes, and lends it what the scan keeps of them.

use crate::{IndexStat, NativeIndexFacts, NativeTableFacts, ResolvedSnapshot, SnapshotDraft, TableStat};
pub use culprit_check_kit::own_catalog::{OwnIndexCatalogJson, OwnTableCatalogJson};
use culprit_check_kit::{
    index_definition::KeyLayout,
    own_catalog::{Kept, KeptIndex, KeptTable, OwnCatalog},
};
use culprit_model::{Engine, EngineId, Result, SourceOutcome, catalog::TableDdlSource, disclosure::SqlDisclosure};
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

pub fn project_table_json(
    snapshot: &SnapshotDraft,
    owner: Engine,
    table: &TableStat,
    policy: SqlDisclosure,
) -> Result<OwnTableCatalogJson> {
    if snapshot.server.engine != owner.id() {
        return Ok(OwnTableCatalogJson::default());
    }
    own_catalog(&owner.id()).project_table_json(&snapshot.sources, table, policy.for_owner(owner))
}

pub fn project_index_json(
    snapshot: &SnapshotDraft,
    owner: Engine,
    index: &IndexStat,
    policy: SqlDisclosure,
) -> Result<OwnIndexCatalogJson> {
    if snapshot.server.engine != owner.id() {
        return Ok(OwnIndexCatalogJson::default());
    }
    own_catalog(&owner.id()).project_index_json(&snapshot.sources, index, policy.for_owner(owner))
}

impl ResolvedSnapshot<'_> {
    pub fn project_table_json(&self, table: &TableStat, policy: SqlDisclosure) -> Result<OwnTableCatalogJson> {
        project_table_json(self.wire(), self.engine(), table, policy)
    }

    pub fn project_index_json(&self, index: &IndexStat, policy: SqlDisclosure) -> Result<OwnIndexCatalogJson> {
        project_index_json(self.wire(), self.engine(), index, policy)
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

//! Source-selected PostgreSQL page declarations and their original observations.
use crate::{
    family::{catalog::DefinitionIdentity, statement_texts::KnownStatement, statements::CapturedStatement},
    reads::{OwnPageRow, PageRead, PostgresDataset},
    replication::ReplicationPoint,
};
use culprit_model::{
    Engine, MeasurementScope, NativeQueryIdentity, catalog::NativeCatalogCounters, native_counters::NativeCounterSet,
};
use culprit_protocol::{
    CatalogDefinitionKind, CollectionStop, CollectionTarget, DatasetFields, NativeReadContext,
    PagedSnapshotDescription, ShownStatements, SnapshotRecord, SourcePartition, StatementCounterBlock,
    StatementPopulation, settings::SettingObservation,
};
pub const POSTGRES_CLEANUP_SOURCE: &str = "postgres-cleanup";
pub const POSTGRES_STATEMENT_COUNTERS_SOURCE: &str = "postgres-statement-counters";
pub(crate) const STATEMENTS: &str = "pg_stat_statements";
pub(crate) const TABLES: &str = "pg_stat_user_tables";
pub(crate) const INDEXES: &str = "pg_index";

pub struct PageHeader {
    pub(crate) read: PageRead,
    pub(crate) target: CollectionTarget,
    pub(crate) partition: SourcePartition,
    pub(crate) execution: Option<NativeReadContext>,
    pub(crate) settings: Option<crate::settings::cohort::PostgresSettingsContext>,
    pub(crate) standby: bool,
    pub(crate) database_oid: String,
    pub(crate) postmaster_started_at: String,
    pub(crate) observed_from: String,
    pub(crate) sources: Vec<String>,
    pub(crate) owner: Engine,
    pub(crate) max_sql_bytes: usize,
    pub(crate) version: u32,
}

impl PageHeader {
    pub fn snapshot<D: From<PostgresDataset>>(&self) -> PagedSnapshotDescription<DatasetFields<D>> {
        PagedSnapshotDescription {
            dataset: self.read.dataset(),
            observed_from: self.observed_from.clone(),
            sources: self.sources.clone(),
        }
    }

    pub fn target(&self) -> &CollectionTarget {
        &self.target
    }

    pub fn partition(&self) -> &SourcePartition {
        &self.partition
    }

    pub fn source(&self) -> &'static str {
        self.read.name()
    }

    pub fn acquisition(
        &self,
    ) -> Option<(&NativeReadContext, Option<&crate::settings::cohort::PostgresSettingsContext>)> {
        Some((self.execution.as_ref()?, self.settings.as_ref()))
    }

    /// Several catalog reads share a view, so a source name alone does not establish a row's dataset.
    pub fn qualify(&self, row: PageRow) -> culprit_model::Result<SnapshotRecord<PageRow>> {
        let page = self.read.page();
        let source = (page.source_of)(&row).ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if !self.sources.iter().any(|declared| declared == source) || !self.belongs_to_capture(&row) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = source.to_owned();
        let complete_scope = (page.is_whole)(&source, self.standby);
        Ok(SnapshotRecord { source, record: row, complete_scope })
    }

    fn owns_statement(&self, identity: &NativeQueryIdentity) -> bool {
        identity.qualifiers.get("dbid") == Some(&self.database_oid)
            && identity.qualifiers.get("postmaster_started_at") == Some(&self.postmaster_started_at)
    }

    fn owns_catalog_row(&self, identity: &culprit_model::NativeIdentity) -> bool {
        identity.qualifiers.get("database_oid") == Some(&self.database_oid)
    }

    fn belongs_to_capture(&self, row: &PageRow) -> bool {
        match row {
            PageRow::StatementPopulation(all) => all.scope == MeasurementScope::Database,
            PageRow::StatementCounters(block) => block.samples.iter().all(|sample| {
                sample.member.is_none()
                    && sample.scope == MeasurementScope::Database
                    && self.owns_statement(&sample.identity)
            }),
            PageRow::ShownStatements(known) => known.iter().all(|known| self.owns_statement(known.identity())),
            PageRow::StatementDefinition(original) => self.owns_statement(original.identity()),
            PageRow::Catalog(kind, evidence) => {
                let catalog = evidence.catalog();
                catalog.object_type == kind.object_type() && self.owns_catalog_row(&catalog.identity)
            }
            PageRow::Index(index) => {
                index.catalog.object_type == INDEXES && self.owns_catalog_row(&index.catalog.identity)
            }
            PageRow::Sequence(sequence) => {
                sequence.catalog.object_type == crate::catalog_scan::SEQUENCE_OBJECT
                    && self.owns_catalog_row(&sequence.catalog.identity)
            }
            PageRow::Table(table) => self.owns_catalog_row(&table.identity),
            PageRow::Counters(source, counters) => {
                crate::operational::belongs_to(source, counters, &self.database_oid, &self.postmaster_started_at)
            }
            PageRow::Setting(_) | PageRow::Replication(_) | PageRow::Own(_) => true,
        }
    }

    pub fn statement(
        &self,
        original: CapturedStatement,
        source: &impl culprit_protocol::query_definitions::DefinitionSource,
    ) -> culprit_model::Result<culprit_protocol::query_definitions::QueryDefinition> {
        if self.read != PageRead::StatementDefinitions || !self.owns_statement(original.identity()) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let mut definition = original.bind(source, self.max_sql_bytes, self.owner.grammar())?;
        crate::recorded_statement::record_tables_in_id(&mut definition.context, self.version);
        Ok(definition)
    }

    /// The SQL that goes with the counters of this read.
    pub fn shown(
        &self,
        known: Vec<KnownStatement>,
        source: &impl culprit_protocol::query_definitions::DefinitionSource,
    ) -> culprit_model::Result<ShownStatements> {
        if self.read != PageRead::StatementCounters || !known.iter().all(|known| self.owns_statement(known.identity()))
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        let bind = |known: KnownStatement| {
            let mut definition = known.bind(source)?;
            crate::recorded_statement::record_tables_in_id(&mut definition.context, self.version);
            Ok(definition)
        };
        let definitions = known.into_iter().map(bind).collect::<culprit_model::Result<_>>()?;
        Ok(ShownStatements { scope: MeasurementScope::Database, definitions })
    }
}

pub enum PageRow {
    StatementCounters(Box<StatementCounterBlock>),
    /// All statements of a server, if the read lists only some of them.
    StatementPopulation(Box<StatementPopulation>),
    /// The SQL of the statements that lead the read, as far as sessions have shown it.
    ShownStatements(Vec<KnownStatement>),
    StatementDefinition(CapturedStatement),
    Catalog(CatalogDefinitionKind, culprit_model::catalog::CatalogEvidence),
    Index(Box<NativeCatalogCounters>),
    Sequence(Box<NativeCatalogCounters>),
    Replication(Box<ReplicationPoint>),
    Table(NativeCounterSet),
    Counters(String, NativeCounterSet),
    Setting(SettingObservation),
    /// A row that only PostgreSQL has.
    Own(OwnPageRow),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::catalog::CatalogRow;

    #[test]
    fn catalog_rows_from_the_same_native_view_are_not_interchangeable() {
        let kind = CatalogDefinitionKind::ForeignKeys;
        let row = CatalogRow {
            native_id: "17233".into(),
            properties: Default::default(),
            definition: None,
            has_definition: false,
            digests: Default::default(),
        }
        .bind(kind, "443")
        .unwrap();
        let value = PageRow::Catalog(kind, culprit_model::catalog::CatalogEvidence::Definition(Box::new(row)));
        let source_of = |read: PageRead| (read.page().source_of)(&value).map(str::to_owned);
        assert_eq!(source_of(PageRead::ForeignKeys).as_deref(), Some(kind.source()));
        // The check constraints are in the same view.
        assert_eq!(CatalogDefinitionKind::Checks.source(), kind.source());
        for other in PageRead::ALL.iter().copied().filter(|read| *read != PageRead::ForeignKeys) {
            assert_eq!(source_of(other), None, "{other:?}");
        }
    }
}

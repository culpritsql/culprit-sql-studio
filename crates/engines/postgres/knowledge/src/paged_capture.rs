//! Source-selected PostgreSQL page declarations and their original observations.
use crate::{
    family::{catalog::DefinitionIdentity, statement_texts::KnownStatement, statements::CapturedStatement},
    replication::ReplicationPoint,
    retention::{RetentionCoverage, RetentionObservation},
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
pub const POSTGRES_SEQUENCES_SOURCE: &str = "postgres-sequences";
pub const POSTGRES_OPERATIONAL_STATE_SOURCE: &str = "postgres-operational-state";
pub const POSTGRES_INSTANCE_STATE_SOURCE: &str = "postgres-instance-state";
pub use crate::replication::SOURCE as POSTGRES_REPLICATION_SOURCE;
pub const POSTGRES_STATEMENT_COUNTERS_SOURCE: &str = "postgres-statement-counters";
pub const POSTGRES_STATEMENT_DEFINITIONS_SOURCE: &str = "postgres-statement-definitions";
pub const POSTGRES_SETTINGS_SOURCE: &str = "postgres-settings";
pub const POSTGRES_TABLES_SOURCE: &str = "postgres-tables";
pub const POSTGRES_INDEXES_SOURCE: &str = "postgres-indexes";
pub(crate) const STATEMENTS: &str = "pg_stat_statements";
pub(crate) const TABLES: &str = "pg_stat_user_tables";
pub(crate) const INDEXES: &str = "pg_index";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PageRead {
    Statements,
    Definitions,
    Operational,
    InstanceOperational,
    Settings,
    Tables,
    Indexes,
    Replication,
    Sequences,
    Cleanup,
    Catalog(CatalogDefinitionKind),
}
impl PageRead {
    pub fn dataset<D>(self) -> DatasetFields<D> {
        match self {
            Self::Statements => DatasetFields::StatementCounters,
            Self::Definitions => DatasetFields::StatementDefinitions,
            Self::Operational | Self::InstanceOperational => DatasetFields::Operational,
            Self::Settings => DatasetFields::Settings,
            Self::Tables => DatasetFields::Tables,
            Self::Indexes => DatasetFields::Indexes,
            Self::Replication => DatasetFields::Replication,
            Self::Sequences => DatasetFields::Sequences,
            Self::Cleanup => DatasetFields::Cleanup,
            Self::Catalog(kind) => kind.into(),
        }
    }

    fn source_for(self, row: &PageRow) -> culprit_model::Result<&str> {
        Ok(match (self, row) {
            (
                Self::Statements,
                PageRow::StatementCounters(_) | PageRow::StatementPopulation(_) | PageRow::ShownStatements(_),
            )
            | (Self::Definitions, PageRow::StatementDefinition(_)) => STATEMENTS,
            (Self::Catalog(kind), PageRow::Catalog(actual, _)) if kind == *actual => kind.source(),
            (Self::Settings, PageRow::Setting(_)) => crate::family::settings::SOURCE,
            (Self::Tables, PageRow::Table(_)) => TABLES,
            (Self::Indexes, PageRow::Index(_)) => INDEXES,
            (Self::Sequences, PageRow::Sequence(_)) => crate::catalog_scan::SEQUENCES_SOURCE,
            (Self::Operational | Self::InstanceOperational, PageRow::Counters(source, _)) => source,
            (Self::Replication, PageRow::Replication(point)) => &point.source,
            (Self::Cleanup, PageRow::Retention(holder)) => &holder.source,
            (Self::Cleanup, PageRow::RetentionCoverage(_)) => RetentionCoverage::SOURCE,
            _ => return Err(CollectionStop::InvalidPage.error()),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Statements => POSTGRES_STATEMENT_COUNTERS_SOURCE,
            Self::Definitions => POSTGRES_STATEMENT_DEFINITIONS_SOURCE,
            Self::Operational => POSTGRES_OPERATIONAL_STATE_SOURCE,
            Self::InstanceOperational => POSTGRES_INSTANCE_STATE_SOURCE,
            Self::Settings => POSTGRES_SETTINGS_SOURCE,
            Self::Tables => POSTGRES_TABLES_SOURCE,
            Self::Indexes => POSTGRES_INDEXES_SOURCE,
            Self::Replication => POSTGRES_REPLICATION_SOURCE,
            Self::Sequences => POSTGRES_SEQUENCES_SOURCE,
            Self::Cleanup => POSTGRES_CLEANUP_SOURCE,
            Self::Catalog(kind) => kind.object_type(),
        }
    }
}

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
    pub fn snapshot<D>(&self) -> PagedSnapshotDescription<DatasetFields<D>> {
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
        let source = self.read.source_for(&row)?;
        if !self.sources.iter().any(|declared| declared == source) || !self.belongs_to_capture(&row) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = source.to_owned();
        let complete_scope =
            self.read != PageRead::Cleanup || crate::retention::read::scope_complete(&source, self.standby);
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
            PageRow::Setting(_) | PageRow::Retention(_) | PageRow::RetentionCoverage(_) | PageRow::Replication(_) => {
                true
            }
        }
    }

    pub fn statement(
        &self,
        original: CapturedStatement,
        source: &impl culprit_protocol::query_definitions::DefinitionSource,
    ) -> culprit_model::Result<culprit_protocol::query_definitions::QueryDefinition> {
        if self.read != PageRead::Definitions || !self.owns_statement(original.identity()) {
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
        if self.read != PageRead::Statements || !known.iter().all(|known| self.owns_statement(known.identity())) {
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
    Retention(Box<RetentionObservation>),
    RetentionCoverage(RetentionCoverage),
    Index(Box<NativeCatalogCounters>),
    Sequence(Box<NativeCatalogCounters>),
    Replication(Box<ReplicationPoint>),
    Table(NativeCounterSet),
    Counters(String, NativeCounterSet),
    Setting(SettingObservation),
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
        let selected = PageRead::Catalog(kind);
        assert_eq!(selected.source_for(&value).unwrap(), kind.source());
        for other in [CatalogDefinitionKind::Checks, CatalogDefinitionKind::UnvalidatedConstraints] {
            assert_eq!(other.source(), kind.source());
            assert!(PageRead::Catalog(other).source_for(&value).is_err());
        }
    }
}

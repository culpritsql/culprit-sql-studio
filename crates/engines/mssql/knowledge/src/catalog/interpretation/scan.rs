//! Qualify current metadata against its own scan source before presenting any selection.
use crate::catalog::{
    capture::CatalogRead,
    indexes::{
        MssqlIndexConfiguration,
        configuration_report::{self as configuration, IndexConfigurationReport, invalid},
    },
    projection::{MssqlIndexExt, MssqlTableExt},
    tables::{TableFullTextReport, TableTemporalReport, full_text_report, temporal_report},
};
use culprit_model::{
    EngineId, Result, SourceOutcome,
    catalog::{IndexStat, TableStat},
    coverage::consistent_source,
    locate_error,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::DatasetFields;

#[derive(Clone, Copy)]
pub struct CatalogScan<'a> {
    pub engine: &'a EngineId,
    pub sources: &'a [SourceOutcome],
}

pub struct Table<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub is_heap: Option<bool>,
    pub native: &'a MssqlTableExt,
}

pub struct Index<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub native: &'a MssqlIndexExt,
}

impl<'a> From<(&'a TableStat, &'a MssqlTableExt)> for Table<'a> {
    fn from((table, native): (&'a TableStat, &'a MssqlTableExt)) -> Self {
        Self { schema: &table.schema, name: &table.name, is_heap: table.is_heap, native }
    }
}

impl<'a> From<(&'a IndexStat, &'a MssqlIndexExt)> for Index<'a> {
    fn from((index, native): (&'a IndexStat, &'a MssqlIndexExt)) -> Self {
        Self { schema: &index.schema, table: &index.table, name: &index.name, native }
    }
}

impl CatalogScan<'_> {
    fn source(&self, family: CatalogRead) -> Result<Option<&SourceOutcome>> {
        let expected = family.source();
        let source = self.sources.iter().find(|source| source.source == expected);
        if self.engine != &crate::ID || !consistent_source(source, [expected]) {
            return Err(locate_error!(invalid()));
        }
        Ok(source)
    }

    pub fn full_text<'a>(&self, tables: impl Iterator<Item = Table<'a>>) -> Result<Option<TableFullTextReport>> {
        self.table_report(tables, |native| native.full_text.as_ref(), full_text_report::entry, full_text_report::report)
    }

    pub fn temporal<'a>(&self, tables: impl Iterator<Item = Table<'a>>) -> Result<Option<TableTemporalReport>> {
        self.table_report(
            tables,
            |native| native.temporal_configuration.as_ref(),
            temporal_report::entry,
            temporal_report::report,
        )
    }

    fn table_report<'a, N: 'a, E, R>(
        &self,
        tables: impl Iterator<Item = Table<'a>>,
        configuration: impl Fn(&'a MssqlTableExt) -> Option<&'a N>,
        entry: impl Fn(&str, &str, Option<String>, &N) -> Result<E>,
        report: impl FnOnce(Vec<E>, Option<&SourceOutcome>, Option<crate::catalog::tables::TableCatalogOriginal<'_>>) -> R,
    ) -> Result<Option<R>> {
        let entries = tables
            .filter_map(|table| configuration(table.native).map(|config| entry(table.schema, table.name, None, config)))
            .collect::<Result<Vec<_>>>()?;
        if entries.is_empty() {
            return Ok(None);
        }
        Ok(Some(report(entries, self.source(CatalogRead::Tables)?, None)))
    }

    pub fn indexes<'a>(&self, indexes: impl Iterator<Item = Index<'a>>) -> Result<Option<IndexConfigurationReport>> {
        let configurations = indexes
            .filter_map(|index| {
                let config = index.native.configuration.as_deref()?;
                Some(
                    config
                        .is_for_index(index.schema, index.table, index.name)
                        .then_some((config, None))
                        .ok_or_else(|| locate_error!(invalid())),
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.configurations(CatalogRead::Indexes, DatasetFields::Indexes, &configurations)
    }

    pub fn heaps<'a>(&self, tables: impl Iterator<Item = Table<'a>>) -> Result<Option<IndexConfigurationReport>> {
        let configurations = tables
            .filter_map(|table| {
                let config = table.native.heap_configuration.as_deref()?;
                Some(
                    config
                        .is_for_table(table.schema, table.name, table.is_heap)
                        .then_some((config, None))
                        .ok_or_else(|| locate_error!(invalid())),
                )
            })
            .collect::<Result<Vec<_>>>()?;
        self.configurations(CatalogRead::Tables, DatasetFields::Tables, &configurations)
    }

    fn configurations(
        &self,
        family: CatalogRead,
        dataset: DatasetFields<MssqlDataset>,
        configurations: &[(&MssqlIndexConfiguration, Option<&str>)],
    ) -> Result<Option<IndexConfigurationReport>> {
        if configurations.is_empty() {
            return Ok(None);
        }
        configuration::render(dataset, configurations, self.source(family)?, None).map(Some)
    }
}

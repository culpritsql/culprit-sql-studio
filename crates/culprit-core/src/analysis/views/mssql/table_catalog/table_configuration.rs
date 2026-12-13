//! Select the native table metadata from a scan or an authenticated original receipt.
use super::{MssqlCatalogEvidence, invalid};
use crate::{
    ObservationBody, SnapshotDraft as Snapshot, TableStat,
    facts::{EngineFact, MssqlFact},
    telemetry::SnapshotDataset,
};
use culprit_model::{EngineId, Result, SourceOutcome, locate_error};
use culprit_mssql::catalog::tables::{
    MssqlTableSnapshot, TableCatalogOriginal, TableFullTextReport, TableTemporalReport, full_text_report,
    temporal_report,
};

pub fn full_text_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableFullTextReport>> {
    let source = table_source(snapshot);
    let entries = snapshot_entries(
        &snapshot.server.engine,
        source,
        tables,
        |table| table.mssql.as_ref()?.full_text.as_ref(),
        full_text_report::entry,
    )?;
    Ok((!entries.is_empty()).then(|| full_text_report::report(entries, source, None)))
}

pub fn temporal_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableTemporalReport>> {
    let source = table_source(snapshot);
    let entries = snapshot_entries(
        &snapshot.server.engine,
        source,
        tables,
        |table| table.mssql.as_ref()?.temporal_configuration.as_ref(),
        temporal_report::entry,
    )?;
    Ok((!entries.is_empty()).then(|| temporal_report::report(entries, source, None)))
}

fn table_source(snapshot: &Snapshot) -> Option<&SourceOutcome> {
    snapshot.sources.iter().find(|source| source.source == culprit_model::coverage::sources::TABLES)
}

fn snapshot_entries<'a, N: 'a, E>(
    engine: &EngineId,
    source: Option<&SourceOutcome>,
    tables: &'a [TableStat],
    configuration: impl Fn(&'a TableStat) -> Option<&'a N>,
    entry: impl Fn(&str, &str, Option<String>, &N) -> Result<E>,
) -> Result<Vec<E>> {
    tables
        .iter()
        .filter_map(|table| {
            let native = configuration(table)?;
            Some(
                if engine != &culprit_mssql::ID
                    || !super::super::source_coverage::consistent_source(
                        source,
                        [culprit_model::coverage::sources::TABLES],
                    )
                {
                    Err(locate_error!(invalid()))
                } else {
                    entry(&table.schema, &table.name, None, native)
                },
            )
        })
        .collect()
}

pub fn full_text_from_original(evidence: MssqlCatalogEvidence<'_>) -> Result<TableFullTextReport> {
    original_report(
        evidence,
        |table, key| full_text_report::entry(&table.schema, &table.name, Some(key), &table.full_text),
        full_text_report::report,
    )
}

pub fn temporal_from_original(evidence: MssqlCatalogEvidence<'_>) -> Result<TableTemporalReport> {
    original_report(
        evidence,
        |table, key| temporal_report::entry(&table.schema, &table.name, Some(key), &table.temporal_configuration),
        temporal_report::report,
    )
}

fn original_report<E, R>(
    evidence: MssqlCatalogEvidence<'_>,
    entry: impl Fn(&MssqlTableSnapshot, String) -> Result<E>,
    report: impl FnOnce(Vec<E>, Option<&SourceOutcome>, Option<TableCatalogOriginal<'_>>) -> R,
) -> Result<R> {
    let context = evidence.validate(SnapshotDataset::Tables)?;
    let native = evidence.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let entries = evidence
        .observations
        .iter()
        .map(|row| match &row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(table))) => entry(table, row.key.clone()),
            _ => Err(locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    let original = TableCatalogOriginal {
        context: &context,
        native_rows: coverage.records,
        read_complete: evidence.read_complete,
    };
    Ok(report(entries, Some(evidence.source), Some(original)))
}

#[cfg(test)]
mod full_text_tests;
#[cfg(test)]
mod temporal_tests;

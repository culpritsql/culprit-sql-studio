//! Bind catalog configuration observations to the owner's pure configuration interpreter.
use super::table_catalog::MssqlCatalogEvidence;
use crate::{IndexConfigurationReport, SnapshotDraft as Snapshot, SourceOutcome, SourceState, source_id, telemetry::*};
use culprit_model::{Result, locate_error, t};
use culprit_mssql::catalog::indexes::configuration_report::{
    self as owner, IndexConfigurationPresentation, invalid, unavailable_presentation,
};

pub fn explain_snapshot(snapshot: &Snapshot, dataset: SnapshotDataset) -> Result<Option<IndexConfigurationReport>> {
    let expected_source = source_name(dataset)?;
    let source = snapshot.sources.iter().find(|source| source.source == expected_source);
    let mut configurations = Vec::new();
    match dataset {
        SnapshotDataset::Indexes => {
            for index in &snapshot.indexes {
                if let Some(configuration) = index.mssql.as_ref().and_then(|m| m.configuration.as_deref()) {
                    if !configuration.is_for_index(&index.schema, &index.table, &index.name) {
                        return Err(locate_error!(invalid()));
                    }
                    configurations.push((configuration, None));
                }
            }
        }
        SnapshotDataset::Tables => {
            for table in &snapshot.tables {
                if let Some(configuration) = table.mssql.as_ref().and_then(|m| m.heap_configuration.as_deref()) {
                    if !configuration.is_for_table(&table.schema, &table.name, table.is_heap) {
                        return Err(locate_error!(invalid()));
                    }
                    configurations.push((configuration, None));
                }
            }
        }
        _ => unreachable!(),
    }
    if configurations.is_empty() {
        return Ok(None);
    }
    if snapshot.server.engine != crate::engine_ids::MSSQL
        || !super::source_coverage::consistent_source(source, configurations.iter().map(|_| expected_source))
    {
        return Err(locate_error!(invalid()));
    }
    let mut report = render(dataset, &configurations, source, None)?;
    report.observed_rows = configurations.len() as u32;
    Ok(Some(report))
}

pub fn explain_index(snapshot: &Snapshot, index: &crate::IndexStat) -> Result<Option<IndexConfigurationReport>> {
    let Some(configuration) = index.mssql.as_ref().and_then(|m| m.configuration.as_deref()) else { return Ok(None) };
    if !configuration.is_for_index(&index.schema, &index.table, &index.name) {
        return Err(locate_error!(invalid()));
    }
    selected(snapshot, SnapshotDataset::Indexes, configuration).map(Some)
}

pub fn explain_heap(snapshot: &Snapshot, table: &crate::TableStat) -> Result<Option<IndexConfigurationReport>> {
    let Some(configuration) = table.mssql.as_ref().and_then(|m| m.heap_configuration.as_deref()) else {
        return Ok(None);
    };
    if !configuration.is_for_table(&table.schema, &table.name, table.is_heap) {
        return Err(locate_error!(invalid()));
    }
    selected(snapshot, SnapshotDataset::Tables, configuration).map(Some)
}

fn selected(
    snapshot: &Snapshot,
    dataset: SnapshotDataset,
    configuration: &MssqlIndexConfiguration,
) -> Result<IndexConfigurationReport> {
    let source_id = source_name(dataset)?;
    let source = snapshot.sources.iter().find(|source| source.source == source_id);
    if snapshot.server.engine != crate::engine_ids::MSSQL
        || !super::source_coverage::consistent_source(source, [source_id])
    {
        return Err(locate_error!(invalid()));
    }
    render(dataset, &[(configuration, None)], source, None)
}

pub fn explain(evidence: MssqlCatalogEvidence<'_>) -> Result<IndexConfigurationReport> {
    let native = evidence.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let dataset = native.dataset;
    let context = evidence.validate(dataset)?;
    let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let mut configurations = Vec::new();
    let mut missing = 0;
    for row in evidence.observations {
        let configuration = match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlIndex(
                index,
            ))) => index.configuration.as_deref(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTable(
                table,
            ))) if table.is_heap != Some(false) => table.heap_configuration.as_deref(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTable(_))) => {
                continue;
            }
            _ => return Err(locate_error!(invalid())),
        };
        if let Some(configuration) = configuration {
            configurations.push((configuration, Some(row.key.as_str())));
        } else {
            missing += 1;
        }
    }
    let mut source = evidence.source.clone();
    if missing > 0 {
        source.state = if configurations.is_empty() { SourceState::Unavailable } else { SourceState::Partial };
        source.reason = Some(t!("view.index_configuration.not_retained").into());
    }
    let mut report = render(dataset, &configurations, Some(&source), Some(evidence.read_complete))?;
    report.context = Some(context);
    report.native_rows = Some(coverage.records);
    report.observed_rows = evidence.observations.len() as u32;
    Ok(report)
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<IndexConfigurationReport> {
    let source =
        super::table_catalog::original_outcome(read, crate::message!("view.index_configuration.partial"), |code| {
            crate::message!(
                "view.index_configuration.source_error",
                reason = match code {
                    crate::ErrorCode::PermissionDenied => "permission",
                    crate::ErrorCode::Unsupported => "unsupported",
                    _ => "read",
                }
            )
        })?;
    explain(MssqlCatalogEvidence {
        description: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        source: &source,
        read_complete: read.read_complete,
    })
}

pub fn explain_recorded(original: &RecordedOperationalRead) -> Result<IndexConfigurationReport> {
    match original {
        RecordedOperationalRead::Captured { read } => explain_captured(read),
        RecordedOperationalRead::Unavailable { reason } => Ok(unavailable(reason)),
    }
}

pub fn unavailable(reason: &crate::i18n::Message) -> IndexConfigurationReport {
    into_report(None, unavailable_presentation(reason))
}

fn render(
    dataset: SnapshotDataset,
    configurations: &[(&MssqlIndexConfiguration, Option<&str>)],
    source: Option<&SourceOutcome>,
    read_complete: Option<bool>,
) -> Result<IndexConfigurationReport> {
    Ok(into_report(Some(dataset), owner::render(configurations, source, read_complete)?))
}

fn into_report(
    dataset: Option<SnapshotDataset>,
    presentation: IndexConfigurationPresentation,
) -> IndexConfigurationReport {
    IndexConfigurationReport {
        dataset,
        context: None,
        title: presentation.title,
        summary: presentation.summary,
        qualification: presentation.qualification,
        source_state: presentation.source_state,
        source_reason: presentation.source_reason,
        read_complete: presentation.read_complete,
        native_rows: None,
        observed_rows: presentation.observed_rows,
        presented_rows: presentation.presented_rows,
        entries_limited: presentation.entries_limited,
        entries: presentation.entries,
        limitations: presentation.limitations,
    }
}

fn source_name(dataset: SnapshotDataset) -> Result<&'static str> {
    match dataset {
        SnapshotDataset::Tables => Ok(source_id::TABLES),
        SnapshotDataset::Indexes => Ok(source_id::INDEXES),
        _ => Err(locate_error!(invalid())),
    }
}

#[cfg(test)]
mod tests;

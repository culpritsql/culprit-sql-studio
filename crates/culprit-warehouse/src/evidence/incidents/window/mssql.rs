use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::{
    WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowTelemetry,
    telemetry::{MssqlDataset, SnapshotDataset},
};
use culprit_core::{
    WindowSchemaCatalog, WindowSpillPoint,
    facts::MssqlFact,
    telemetry::{CatalogExpression, DefinitionPayload, MssqlIndexParentKind, MssqlIndexPresentation},
};
pub(super) fn project_schema(catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, fact: &MssqlFact) {
    match (dataset, fact) {
        (SnapshotDataset::Tables, MssqlFact::MssqlTable(table)) => {
            if let Some(stat) = table.as_ref().clone().into_table_stat() {
                catalog.tables.push(stat);
            }
        }
        (SnapshotDataset::Indexes, MssqlFact::MssqlIndex(index))
            if index.parent_kind != MssqlIndexParentKind::IndexedView =>
        {
            let presentation = MssqlIndexPresentation {
                filter: expression_text(index.filter.as_ref()),
                filter_facts: None,
                last_read: None,
            };
            if let Some(stat) = index.as_ref().clone().into_index_stat(presentation) {
                catalog.indexes.push(stat);
            }
        }
        (SnapshotDataset::Columns, MssqlFact::MssqlColumn(column)) => {
            catalog.columns.push(column.as_ref().clone().into_column_info(expression_text(column.default.as_ref())))
        }
        (SnapshotDataset::ForeignKeys, MssqlFact::MssqlForeignKey(foreign_key)) => {
            catalog.foreign_keys.push(foreign_key.as_ref().clone().into_foreign_key())
        }
        _ => {}
    }
}
fn expression_text(expression: Option<&CatalogExpression>) -> Option<String> {
    match &expression?.payload {
        DefinitionPayload::Available { text, .. } => Some(text.clone()),
        _ => None,
    }
}
pub(super) fn append_operational(
    dataset: MssqlDataset,
    capture: &EvidenceCapture,
    captures: &[&EvidenceCapture],
    native_clock: &WindowNativeClock,
    roster: &culprit_core::Roster,
    telemetry: &mut WindowTelemetry,
) -> Result<()> {
    match dataset {
        MssqlDataset::CurrentRequestMemory => {
            if let Ok(analysis) = culprit_synthesis::collected_resources::request_memory_in(capture, roster) {
                telemetry.memory_grants.push(WindowMemoryGrantPoint {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    kind: WindowMemoryGrantKind::RequestGrants,
                    report: analysis.report,
                });
            }
        }
        MssqlDataset::CachedRuntime => {
            let def_capture = captures.iter().copied().find(|candidate| {
                candidate.range_id() != capture.range_id()
                    && candidate.families().contains(&EvidenceFamily::ObjectDefinitions)
                    && candidate.source().observation.snapshot().is_some_and(|s| {
                        matches!(
                            s.dataset,
                            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions) | SnapshotDataset::RetainedPlans
                        )
                    })
            });
            let spill_analysis = def_capture
                .and_then(|defs| culprit_synthesis::collected_resources::completed_spills(capture, Some(defs)).ok())
                .or_else(|| culprit_synthesis::collected_resources::completed_spills(capture, None).ok());
            if let Some(analysis) = spill_analysis {
                telemetry.spills.push(WindowSpillPoint {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    report: analysis.report,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

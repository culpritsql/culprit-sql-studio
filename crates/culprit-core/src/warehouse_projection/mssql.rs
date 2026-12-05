use crate::{
    WindowSchemaCatalog,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CatalogExpression, DefinitionPayload, MssqlDataset, MssqlIndexParentKind, MssqlIndexPresentation,
        ObjectDefinitionFact, SnapshotDataset, TelemetryRecord,
    },
};
use culprit_protocol::OperationalWindowRead;

impl MssqlDataset {
    fn warehouse_dataset(self) -> Option<culprit_mssql::warehouse_replay::Dataset> {
        use culprit_mssql::warehouse_replay::Dataset;
        match self {
            Self::CurrentRequestMemory => Some(Dataset::RequestMemory),
            Self::CachedRuntime => Some(Dataset::CachedRuntime),
            Self::CachedDefinitions => Some(Dataset::CachedDefinitions),
            _ => None,
        }
    }

    pub(super) fn warehouse_operational_read(self) -> Option<OperationalWindowRead> {
        self.warehouse_dataset()?.operational_read()
    }

    pub(super) fn warehouse_spill_definitions(self) -> bool {
        self.warehouse_dataset().is_some_and(culprit_mssql::warehouse_replay::Dataset::supplies_spill_definitions)
    }
}

impl TelemetryRecord {
    pub(in crate::warehouse_projection) fn append_warehouse_schema(
        &self,
        catalog: &mut WindowSchemaCatalog,
        dataset: SnapshotDataset,
    ) {
        let fact = match self {
            Self::Operational(row) => row.body.engine_fact(),
            Self::ObjectDefinition(row) => match &row.fact {
                ObjectDefinitionFact::Engine(fact) => Some(fact),
                _ => None,
            },
            _ => None,
        };
        if let Some(EngineFact::Mssql(fact)) = fact {
            project_schema(catalog, dataset, fact);
        }
    }
}

fn project_schema(catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, fact: &MssqlFact) {
    match (dataset, fact) {
        (SnapshotDataset::Tables, MssqlFact::MssqlTable(table)) => {
            if let Some(stat) = table.as_ref().clone().into_table_stat() {
                catalog.tables.push(stat);
            }
        }
        (SnapshotDataset::Indexes, MssqlFact::MssqlIndex(index))
            if culprit_mssql::warehouse_replay::table_catalog_includes_index(
                index.parent_kind == MssqlIndexParentKind::IndexedView,
            ) =>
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

impl super::replay::incidents::window::operational::WindowCapture<'_> {
    pub(in crate::warehouse_projection) fn append_request_grants(
        &self,
        roster: &culprit_model::Roster,
        telemetry: &mut crate::WindowTelemetry,
    ) -> culprit_model::Result<()> {
        use crate::retained_synthesis::collected_resources::request_memory_in;
        let capture = self.capture;
        if let Ok(analysis) = request_memory_in(capture, roster) {
            telemetry.memory_grants.push(crate::WindowMemoryGrantPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: capture.is_read_complete(),
                kind: crate::WindowMemoryGrantKind::RequestGrants,
                report: analysis.report,
            });
        }
        Ok(())
    }

    pub(in crate::warehouse_projection) fn append_completed_spills(
        &self,
        captures: &[&crate::evidence::EvidenceCapture],
        projection: &super::BuiltinWarehouseProjection,
        telemetry: &mut crate::WindowTelemetry,
    ) -> culprit_model::Result<()> {
        use crate::retained_synthesis::collected_resources::completed_spills;
        use culprit_evidence::analytical::evidence::EvidenceFamily;
        use culprit_protocol::WarehouseProjection;
        let capture = self.capture;
        let definitions = captures.iter().copied().find(|candidate| {
            culprit_mssql::warehouse_replay::spill_definition_candidate(
                candidate.range_id() != capture.range_id(),
                candidate.families().contains(&EvidenceFamily::ObjectDefinitions),
                || {
                    candidate
                        .source()
                        .observation
                        .snapshot()
                        .is_some_and(|snapshot| projection.spill_definitions(snapshot.dataset))
                },
            )
        });
        let spill = definitions
            .into_iter()
            .map(Some)
            .chain([None])
            .find_map(|definitions| completed_spills(capture, definitions).ok());
        if let Some(analysis) = spill {
            telemetry.spills.push(crate::WindowSpillPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: capture.is_read_complete(),
                report: analysis.report,
            });
        }
        Ok(())
    }
}

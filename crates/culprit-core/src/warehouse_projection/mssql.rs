use crate::telemetry::NativeDataset;
use crate::{
    WindowSchemaCatalog,
    facts::{EngineFact, MssqlFact},
    telemetry::{CollectionDescription, ObjectDefinitionFact, SnapshotDataset, SourceObservation, TelemetryRecord},
};
use culprit_mssql::warehouse_replay::PrimaryObservation;
use culprit_mssql_portable::capture::LabelledSection;

pub(super) const MEMORY: super::operational::MemoryProjection = super::operational::MemoryProjection {
    kind: culprit_protocol::WindowMemoryGrantKind::RequestGrants,
    analyze: crate::retained_synthesis::collected_resources::request_memory_in,
};

impl CollectionDescription {
    pub(super) fn mssql_companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary> {
        let activity = crate::PageWaitActivityEvidence::declared_parent(self);
        let observation = match &self.observation {
            SourceObservation::QueryHistory(history) => PrimaryObservation::History(history),
            SourceObservation::Snapshot { snapshot, header, scope } => {
                let SnapshotDataset::Native(NativeDataset::Mssql(dataset)) = snapshot.dataset else { return None };
                let cache_focus = match (header, scope) {
                    (None, Some(EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus }))) => Some(focus.as_ref()),
                    _ => None,
                };
                PrimaryObservation::Snapshot { dataset, cache_focus, activity: activity.as_ref() }
            }
            _ => return None,
        };
        observation.companion_primary(&self.target, &self.partition)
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
            if let Some(stat) = crate::TableStat::from_mssql_catalog(table.as_ref().clone()) {
                catalog.tables.push(stat);
            }
        }
        (SnapshotDataset::Indexes, MssqlFact::MssqlIndex(index)) => {
            if let Some(stat) = index.warehouse_index() {
                catalog.indexes.push(stat.into());
            }
        }
        (SnapshotDataset::Columns, MssqlFact::MssqlColumn(column)) => catalog.columns.push(column.warehouse_column()),
        (SnapshotDataset::ForeignKeys, MssqlFact::MssqlForeignKey(foreign_key)) => {
            catalog.foreign_keys.push(foreign_key.as_ref().clone().into_foreign_key())
        }
        _ => {}
    }
}

impl super::operational::WindowCapture<'_> {
    pub(in crate::warehouse_projection) fn append_memory_clerks(
        &self,
        telemetry: &mut crate::WindowTelemetry,
    ) -> culprit_model::Result<()> {
        use crate::retained_synthesis::collected_resources::labelled_section_in;
        if let Ok(analysis) = labelled_section_in(self.capture, self.roster, LabelledSection::MemoryClerks) {
            telemetry.memory_clerks.push(crate::WindowMemoryClerkPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: self.capture.is_read_complete(),
                report: *analysis.report,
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
        use crate::retained_synthesis::collected_resources::completed_spills_in;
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
            .find_map(|definitions| completed_spills_in(capture, definitions, self.roster).ok());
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

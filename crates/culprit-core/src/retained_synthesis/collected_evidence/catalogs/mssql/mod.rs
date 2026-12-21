//! Bind the authenticated row envelope once. SQL Server owns catalog
//! membership, subject coherence and native to portable projection.
use super::{
    CatalogContext, CatalogProjection, CatalogSelection, ObjectDefinitionFact, ObjectDefinitionRecord, Result,
    SnapshotDataset, StateSnapshotDescription, TelemetryRecord,
};
use crate::{
    ObservationBody,
    evidence::NativeProjection,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_mssql::synthesis::catalog_projection::RetainedCatalog;

fn facts<'a>(original: &'a NativeProjection<'a>) -> impl Iterator<Item = Option<&'a MssqlFact>> + Clone {
    original.records().iter().map(|row| {
        let record = &row.row().record;
        let fact = match record {
            TelemetryRecord::Operational(crate::Observation {
                body: ObservationBody::Engine(EngineFact::Mssql(fact)),
                ..
            }) => fact,
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                fact: ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
                ..
            }) => fact,
            _ => return None,
        };
        let dataset: SnapshotDataset = fact.retained_catalog_dataset()?;
        (dataset.stream() == record.stream()).then_some(fact)
    })
}

impl CatalogProjection for RetainedCatalog {
    fn scope(&self) -> culprit_evidence::original_projection::catalog::CatalogPolicy {
        culprit_evidence::original_projection::catalog::CatalogPolicy {
            requires_local_owner_without_incarnation: true,
            shares_cluster_catalog: false,
        }
    }

    fn qualify(&self, selection: &mut CatalogSelection<'_, TelemetryRecord>) {
        selection.require_complete_partitions(|original| MssqlFact::complete_partitions(facts(original)));
        let originals = selection.originals();
        let datasets = originals
            .iter()
            .filter_map(|(_, original)| original.source().observation.snapshot().map(|header| header.dataset));
        let rows = originals.iter().flat_map(|(_, original)| facts(original).flatten());
        if !MssqlFact::coherent_catalog(datasets, rows) {
            selection.withhold_changed_relations();
        }
    }

    fn project(
        &mut self,
        catalog: &mut CatalogContext,
        native: &StateSnapshotDescription,
        input: u16,
        original: &NativeProjection<'_>,
    ) -> Result<()> {
        let projected = RetainedCatalog::project(self, native.dataset, facts(original));
        let complete = catalog.provenance.append(input, projected, &mut catalog.rows)?;
        catalog.coverage.record_native(native, input, complete)
    }

    fn finish(self: Box<Self>, catalog: &mut CatalogContext) {
        for option in self.table_options() {
            if let Some((table, value)) =
                option.and_then(|(position, value)| catalog.rows.tables.get_mut(position).map(|table| (table, value)))
            {
                table.storage.get_or_insert_with(Default::default).options.push(value);
            } else {
                catalog.coverage.issue(Issue::PartialCatalog);
            }
        }
        let assessed = catalog.coverage.has_constraint_inputs();
        RetainedCatalog::record_constraint_coverage(
            &mut catalog.coverage,
            assessed,
            catalog.rows.constraints.is_empty(),
        );
    }
}

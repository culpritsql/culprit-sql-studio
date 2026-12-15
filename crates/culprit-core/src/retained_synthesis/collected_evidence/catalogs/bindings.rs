//! Bind admitted native records to the registered catalog interpreter. Only this
//! layer sees both the concrete record union and the original receipt positions.
use super::{CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, Result, SnapshotDataset, TelemetryRecord};
use crate::evidence::NativeProjection;
use culprit_model::catalog::{NativeCatalogCounters, NativeCatalogDefinition};
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::ProjectedCatalog;

pub(crate) fn counter_sets<'a>(
    original: &'a NativeProjection<'a>,
) -> impl Iterator<Item = Option<&'a NativeCounterSet>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::CounterSet(native), ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

pub(crate) fn catalog_points<'a>(
    original: &'a NativeProjection<'a>,
) -> impl Iterator<Item = Option<&'a NativeCatalogCounters>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::CatalogCounters(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

pub(crate) fn catalog_definitions<'a>(
    original: &'a NativeProjection<'a>,
) -> impl Iterator<Item = Option<&'a NativeCatalogDefinition>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact: ObjectDefinitionFact::NativeCatalog(native),
            ..
        }) => Some(native.as_ref()),
        _ => None,
    })
}

impl CatalogContext {
    pub(crate) fn bind_projection(
        &mut self,
        ds: SnapshotDataset,
        index: u16,
        projected: ProjectedCatalog,
    ) -> Result<()> {
        self.coverage.record_declared(ds, index, &projected);
        self.provenance.append(index, projected, &mut self.rows)?;
        Ok(())
    }

    pub(crate) fn record_partial_catalog_issue(&mut self) {
        self.coverage.issue(Issue::PartialCatalog);
    }

    pub(crate) fn finish_constraint_issues(&mut self) {
        self.coverage.record_constraint_issues(self.rows.constraints.is_empty());
    }
}

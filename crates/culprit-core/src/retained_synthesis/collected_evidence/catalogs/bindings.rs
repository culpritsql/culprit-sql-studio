//! Bind admitted native records to the registered catalog interpreter. Only this
//! layer sees both the concrete record union and the original receipt positions.
use super::{CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, Result, SnapshotDataset, TelemetryRecord};
use crate::evidence::NativeProjection;
use culprit_evidence::original_projection::catalog::CatalogRow;
use culprit_model::catalog::{NativeCatalogCounters, NativeCatalogDefinition};
use culprit_model::derived_diagnosis::DerivedContextIssue as Issue;
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::{ProjectedCatalog, synthesis_catalog::SavedObject};

impl CatalogRow for TelemetryRecord {
    fn saved_object(&self) -> Option<SavedObject<'_>> {
        use crate::ObservationBody as Body;
        let (identity, properties) = match self {
            Self::Operational(row) => match &row.body {
                Body::CounterSet(set) => (&set.identity, &set.properties),
                Body::CatalogCounters(point) => (&point.catalog.identity, &point.catalog.properties),
                Body::StatementCounters(sample) => return Some(counted(sample)),
                Body::StatementCounterBlock(block) => return block.samples.first().map(counted),
                _ => return None,
            },
            Self::ObjectDefinition(ObjectDefinitionRecord {
                fact: ObjectDefinitionFact::NativeCatalog(row), ..
            }) => (&row.identity, &row.properties),
            _ => return None,
        };
        Some(SavedObject { id: &identity.id, qualifiers: &identity.qualifiers, properties: Some(properties) })
    }
}

/// Every statement in a block is of the database that the read was about.
fn counted(sample: &culprit_protocol::StatementCounterSample) -> SavedObject<'_> {
    SavedObject { id: &sample.identity.query_id, qualifiers: &sample.identity.qualifiers, properties: None }
}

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
        mut projected: ProjectedCatalog,
    ) -> Result<()> {
        projected.complete |= self.provenance.refused_only_left_out(index, &projected);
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

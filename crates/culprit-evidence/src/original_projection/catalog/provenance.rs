//! A finding names typed catalog objects. Only their projected native positions can
//! supply receipts. A display subject, category or sibling object never supplies one.
use super::super::{ExportProjection, OriginalProjection, invalid, references::reference_at};
use culprit_model::{Result, error_detail::DeliveryProblem, finding::CatalogObjectRef, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, RetainedRecord, derived_diagnosis::MAX_DERIVED_REFERENCES,
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// Each admitted catalog has one stream. Positions index the projection input,
/// whereas ordinals order its original rows independently of delivery order.
struct Input {
    capture: DiagnosticCaptureRef,
    ordinals: Vec<u32>,
}

#[derive(Default)]
pub struct CatalogProvenance {
    inputs: BTreeMap<u16, Input>,
    objects: BTreeMap<CatalogObjectRef, Vec<(u16, usize)>>,
}

impl CatalogProvenance {
    pub fn bind<Row: RetainedRecord>(
        &mut self,
        input: u16,
        original: &dyn OriginalProjection<ExportProjection<Row>>,
    ) -> Result<()> {
        let Entry::Vacant(slot) = self.inputs.entry(input) else {
            return Err(locate_error!(invalid()));
        };
        slot.insert(Input {
            capture: original.original().clone(),
            ordinals: original.records().iter().map(|row| row.row_ordinal()).collect(),
        });
        Ok(())
    }

    /// Several native rows can establish one object, and one row can establish several objects.
    pub fn record(&mut self, object: CatalogObjectRef, input: u16, position: usize) {
        self.objects.entry(object).or_default().push((input, position));
    }

    fn positions(&self, objects: &[CatalogObjectRef]) -> Result<BTreeSet<(u16, u32, usize)>> {
        let mut positions = BTreeSet::new();
        for object in objects {
            let Some(rows) = self.objects.get(object) else { continue };
            for &(input, position) in rows {
                let ordinal = self
                    .inputs
                    .get(&input)
                    .and_then(|bound| bound.ordinals.get(position))
                    .ok_or_else(|| locate_error!(invalid()))?;
                positions.insert((input, *ordinal, position));
                if positions.len() > MAX_DERIVED_REFERENCES {
                    return Err(DeliveryProblem::Capacity.error());
                }
            }
        }
        Ok(positions)
    }

    /// Keep a query's measured inputs first, followed by the companion rows that
    /// establish the finding's explicitly named objects. The bound covers both.
    pub fn complete_inputs<Row: RetainedRecord>(
        &self,
        originals: &[&dyn OriginalProjection<ExportProjection<Row>>],
        objects: &[CatalogObjectRef],
        mut inputs: Vec<DiagnosticEvidenceRef>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let catalog = self.references(originals, objects)?;
        if inputs.len() > MAX_DERIVED_REFERENCES.saturating_sub(catalog.len()) {
            return Err(DeliveryProblem::Capacity.error());
        }
        inputs.extend(catalog);
        Ok(inputs)
    }

    pub fn references<Row: RetainedRecord>(
        &self,
        originals: &[&dyn OriginalProjection<ExportProjection<Row>>],
        objects: &[CatalogObjectRef],
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        self.positions(objects)?
            .into_iter()
            .map(|(input, ordinal, position)| {
                let original = originals.get(usize::from(input)).ok_or_else(|| locate_error!(invalid()))?;
                if self.inputs.get(&input).is_none_or(|bound| bound.capture != *original.original())
                    || original.records().get(position).is_none_or(|row| row.row_ordinal() != ordinal)
                {
                    return Err(locate_error!(invalid()));
                }
                reference_at(*original, position)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::original_projection::tests::receipt;

    fn admitted(ordinals: Vec<u32>) -> CatalogProvenance {
        let capture = receipt("catalog", "owner", "epoch", "1");
        CatalogProvenance { inputs: BTreeMap::from([(0, Input { capture, ordinals })]), ..Default::default() }
    }

    #[test]
    fn typed_catalog_links_respect_native_ordinals_and_delimited_names() {
        let mut provenance = admitted(vec![2, 0, 1]);
        let table = CatalogObjectRef::Table { schema: "a.b".into(), table: "c".into() };
        let other = CatalogObjectRef::Table { schema: "a".into(), table: "b.c".into() };
        provenance.record(table.clone(), 0, 0);
        provenance.record(other, 0, 1);
        provenance.record(table.clone(), 0, 2);
        let positions = provenance.positions(&[table.clone(), table]).unwrap();
        assert_eq!(positions.into_iter().collect::<Vec<_>>(), [(0, 1, 2), (0, 2, 0)]);
    }

    #[test]
    fn invalid_or_excess_catalog_positions_are_never_silently_truncated() {
        let object = CatalogObjectRef::Sequence { name: "orders".into() };
        let objects = std::slice::from_ref(&object);
        for (index, position) in [(0, 1), (1, 0)] {
            let mut provenance = admitted(vec![0]);
            provenance.record(object.clone(), index, position);
            assert_eq!(provenance.positions(objects).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
        }

        let mut provenance = admitted((0..=MAX_DERIVED_REFERENCES as u32).collect());
        for position in 0..MAX_DERIVED_REFERENCES {
            provenance.record(object.clone(), 0, position);
        }
        provenance.record(object.clone(), 0, 0);
        assert_eq!(provenance.positions(objects).unwrap().len(), MAX_DERIVED_REFERENCES);
        provenance.record(object.clone(), 0, MAX_DERIVED_REFERENCES);
        assert_eq!(provenance.positions(objects).unwrap_err().detail, DeliveryProblem::Capacity.error().detail);
    }
}

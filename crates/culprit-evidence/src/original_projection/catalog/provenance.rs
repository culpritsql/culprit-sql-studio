//! A finding names typed catalog objects. Only their projected native positions can
//! supply receipts. A display subject, category or sibling object never supplies one.
use super::super::{ExportProjection, OriginalProjection, invalid, references::reference_at};
use super::rows::CatalogRows;
use culprit_model::{Result, error_detail::DeliveryProblem, finding::CatalogObjectRef, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, ProjectedCatalog, RetainedRecord,
    derived_diagnosis::MAX_DERIVED_REFERENCES,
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

    /// Validate the entire projection before any object enters the check inputs.
    /// A native row may establish several objects, or several rows one object.
    pub fn append<Table, Index, T, I>(
        &mut self,
        input: u16,
        projected: ProjectedCatalog<T, I>,
        rows: &mut CatalogRows<Table, Index>,
    ) -> Result<bool>
    where
        T: Into<Table>,
        I: Into<Index>,
        for<'a> CatalogObjectRef: From<&'a T> + From<&'a I>,
    {
        let bound = self.inputs.get(&input).ok_or_else(|| locate_error!(invalid()))?;
        if projected.rows.iter().any(|(positions, _)| {
            positions.is_empty() || positions.iter().any(|&position| position >= bound.ordinals.len())
        }) {
            return Err(locate_error!(invalid()));
        }
        for (positions, row) in projected.rows {
            self.record(row.object_reference(), input, positions);
            rows.insert(row);
        }
        Ok(projected.complete)
    }

    fn record(&mut self, object: CatalogObjectRef, input: u16, positions: impl IntoIterator<Item = usize>) {
        self.objects.entry(object).or_default().extend(positions.into_iter().map(|position| (input, position)));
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
    use culprit_model::catalog::{ConstraintIssue, ConstraintKind, IndexStat, TableStat};
    use culprit_protocol::ProjectedCatalogRow as Row;

    fn constraint(kind: ConstraintKind, disabled: bool, inheritance_child: bool) -> Row {
        Row::Constraint(ConstraintIssue {
            schema: "sales".into(),
            table: "orders".into(),
            name: "order_key".into(),
            kind,
            disabled,
            inheritance_child,
        })
    }

    #[test]
    fn merged_constraint_issues_preserve_both_sources_and_do_not_promote_a_name_to_an_issue() {
        let mut provenance = admitted(vec![0]);
        provenance
            .inputs
            .insert(1, Input { capture: receipt("checks", "owner", "epoch", "2"), ordinals: vec![2, 0, 1] });
        let mut rows = CatalogRows::<TableStat, IndexStat>::default();
        let fk = constraint(ConstraintKind::ForeignKey, false, true);
        let object = fk.object_reference();
        let keys = ProjectedCatalog { complete: true, rows: vec![(vec![0], fk)] };
        assert!(provenance.append(0, keys, &mut rows).unwrap());
        let trusted =
            Row::ConstraintName { schema: "sales".into(), table: "orders".into(), name: "trusted_key".into() };
        let name_only = trusted.object_reference();
        let checks = ProjectedCatalog {
            complete: false,
            rows: vec![
                (vec![0], constraint(ConstraintKind::ForeignKey, true, false)),
                (vec![1], trusted),
                (vec![2], constraint(ConstraintKind::Check, false, false)),
            ],
        };
        assert!(!provenance.append(1, checks, &mut rows).unwrap());
        assert_eq!(rows.constraints.len(), 2);
        let fk = &rows.constraints[0];
        assert_eq!(fk.kind, ConstraintKind::ForeignKey);
        assert!(fk.disabled && fk.inheritance_child);
        let check = &rows.constraints[1];
        assert_eq!(check.kind, ConstraintKind::Check);
        assert!(!check.disabled && !check.inheritance_child);
        assert_eq!(provenance.positions(&[object]).unwrap(), BTreeSet::from([(0, 0, 0), (1, 1, 2), (1, 2, 0)]));
        assert_eq!(provenance.positions(&[name_only]).unwrap(), BTreeSet::from([(1, 0, 1)]));
    }

    #[test]
    fn a_missing_or_foreign_catalog_position_refuses_the_whole_projection_before_installation() {
        for (input, invalid) in [(0, vec![]), (0, vec![0, 1]), (1, vec![0])] {
            let mut provenance = admitted(vec![0]);
            let mut rows = CatalogRows::<TableStat, IndexStat>::default();
            let projected = ProjectedCatalog {
                complete: true,
                rows: vec![
                    (vec![0], constraint(ConstraintKind::Check, false, false)),
                    (invalid, constraint(ConstraintKind::ForeignKey, false, true)),
                ],
            };
            let error = provenance.append(input, projected, &mut rows).unwrap_err();
            assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
            assert!(rows.constraints.is_empty());
            assert!(provenance.objects.is_empty());
        }
    }

    fn admitted(ordinals: Vec<u32>) -> CatalogProvenance {
        let capture = receipt("catalog", "owner", "epoch", "1");
        CatalogProvenance { inputs: BTreeMap::from([(0, Input { capture, ordinals })]), ..Default::default() }
    }

    #[test]
    fn typed_catalog_links_respect_native_ordinals_and_delimited_names() {
        let mut provenance = admitted(vec![2, 0, 1]);
        let table = CatalogObjectRef::Table { schema: "a.b".into(), table: "c".into() };
        let other = CatalogObjectRef::Table { schema: "a".into(), table: "b.c".into() };
        provenance.record(table.clone(), 0, [0]);
        provenance.record(other, 0, [1]);
        provenance.record(table.clone(), 0, [2]);
        let positions = provenance.positions(&[table.clone(), table]).unwrap();
        assert_eq!(positions.into_iter().collect::<Vec<_>>(), [(0, 1, 2), (0, 2, 0)]);
    }

    #[test]
    fn invalid_or_excess_catalog_positions_are_never_silently_truncated() {
        let object = CatalogObjectRef::Sequence { name: "orders".into() };
        let objects = std::slice::from_ref(&object);
        for (index, position) in [(0, 1), (1, 0)] {
            let mut provenance = admitted(vec![0]);
            provenance.record(object.clone(), index, [position]);
            assert_eq!(provenance.positions(objects).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
        }

        let mut provenance = admitted((0..=MAX_DERIVED_REFERENCES as u32).collect());
        for position in 0..MAX_DERIVED_REFERENCES {
            provenance.record(object.clone(), 0, [position]);
        }
        provenance.record(object.clone(), 0, [0]);
        assert_eq!(provenance.positions(objects).unwrap().len(), MAX_DERIVED_REFERENCES);
        provenance.record(object.clone(), 0, [MAX_DERIVED_REFERENCES]);
        assert_eq!(provenance.positions(objects).unwrap_err().detail, DeliveryProblem::Capacity.error().detail);
    }
}

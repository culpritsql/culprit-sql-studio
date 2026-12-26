//! A finding names typed catalog objects. Only their projected native positions can
//! supply receipts. A display subject, category or sibling object never supplies one.
use super::super::{OriginalProjection, finding::FindingLinks, invalid};
use super::rows::CatalogRows;
use culprit_model::{Result, finding::CatalogObjectRef, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, ProjectedCatalog, RetainedRecord};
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
    /// In each input, the rows about tables that are not the same ones in all captures. Nothing is said about them.
    left_out: BTreeMap<u16, BTreeSet<usize>>,
}

impl CatalogProvenance {
    pub fn without(left_out: BTreeMap<u16, BTreeSet<usize>>) -> Self {
        Self { left_out, ..Self::default() }
    }

    fn is_left_out(&self, input: u16, position: usize) -> bool {
        self.left_out.get(&input).is_some_and(|rows| rows.contains(&position))
    }

    /// Whether the projection only refused rows that are left out anyway. An index of a table that was created again has
    /// keys that nobody can name, and that says nothing about the other tables.
    pub fn refused_only_left_out<T, I>(&self, input: u16, projected: &ProjectedCatalog<T, I>) -> bool {
        let read: BTreeSet<_> = projected.rows.iter().flat_map(|(positions, _)| positions).collect();
        let Some(bound) = self.inputs.get(&input) else { return false };
        let mut refused = (0..bound.ordinals.len()).filter(|position| !read.contains(position)).peekable();
        refused.peek().is_some() && refused.all(|position| self.is_left_out(input, position))
    }

    pub fn bind<Row: RetainedRecord>(&mut self, input: u16, original: &OriginalProjection<'_, Row>) -> Result<()> {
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
            if positions.iter().any(|position| self.is_left_out(input, *position)) {
                continue;
            }
            self.record(row.object_reference(), input, positions);
            rows.insert(row);
        }
        Ok(projected.complete)
    }

    fn record(&mut self, object: CatalogObjectRef, input: u16, positions: impl IntoIterator<Item = usize>) {
        self.objects.entry(object).or_default().extend(positions.into_iter().map(|position| (input, position)));
    }

    /// The positions of the rows in this input that say something about the object.
    pub fn rows_of(&self, input: u16, object: &CatalogObjectRef) -> impl Iterator<Item = usize> {
        let rows = self.objects.get(object).into_iter().flatten();
        rows.filter(move |(of, _)| *of == input).map(|&(_, position)| position)
    }

    /// Each row with the number of rows that its object has before it. So one row of every object comes before the
    /// second row of any of them, and an object with many rows doesn't take the links of the others.
    fn positions(&self, objects: &[CatalogObjectRef]) -> Result<BTreeMap<(u16, u32, usize), usize>> {
        let mut positions = BTreeMap::new();
        for rows in objects.iter().filter_map(|object| self.objects.get(object)) {
            let located = rows.iter().map(|&(input, position)| {
                let ordinal = self
                    .inputs
                    .get(&input)
                    .and_then(|bound| bound.ordinals.get(position))
                    .ok_or_else(|| locate_error!(invalid()))?;
                Ok((input, *ordinal, position))
            });
            for (before, row) in located.collect::<Result<BTreeSet<_>>>()?.into_iter().enumerate() {
                positions.entry(row).and_modify(|rank: &mut usize| *rank = before.min(*rank)).or_insert(before);
            }
        }
        Ok(positions)
    }

    /// Keep a query's measured inputs first, followed by the companion rows that
    /// establish the finding's explicitly named objects. The bound covers both.
    pub fn complete_links<Row: RetainedRecord>(
        &self,
        originals: &[&OriginalProjection<'_, Row>],
        objects: &[CatalogObjectRef],
        measured: FindingLinks,
    ) -> Result<FindingLinks> {
        Ok(measured.with_objects(self.references(originals, objects)?))
    }

    pub fn references<Row: RetainedRecord>(
        &self,
        originals: &[&OriginalProjection<'_, Row>],
        objects: &[CatalogObjectRef],
    ) -> Result<FindingLinks> {
        FindingLinks::choose(self.positions(objects)?, |(input, ordinal, position)| {
            let original = originals.get(usize::from(input)).ok_or_else(|| locate_error!(invalid()))?;
            if self.inputs.get(&input).is_none_or(|bound| bound.capture != *original.original())
                || original.records().get(position).is_none_or(|row| row.row_ordinal() != ordinal)
            {
                return Err(locate_error!(invalid()));
            }
            original.reference(position)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::original_projection::tests::{captured, fixture, receipt};
    use culprit_model::catalog::{ConstraintIssue, ConstraintKind, IndexStat, TableStat};
    use culprit_model::error_detail::DeliveryProblem;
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
        let positions = |object| provenance.positions(&[object]).unwrap().into_keys().collect::<Vec<_>>();
        assert_eq!(positions(object), [(0, 0, 0), (1, 1, 2), (1, 2, 0)]);
        assert_eq!(positions(name_only), [(1, 0, 1)]);
    }

    #[test]
    fn rows_that_are_left_out_say_nothing_and_make_no_projection_incomplete() {
        let mut provenance = admitted(vec![0, 1, 2]);
        provenance.left_out = BTreeMap::from([(0, BTreeSet::from([0, 1]))]);
        let of_rows = |positions: &[usize]| ProjectedCatalog {
            complete: false,
            rows: positions.iter().map(|at| (vec![*at], constraint(ConstraintKind::Check, false, false))).collect(),
        };
        for (read, expected) in [(&[2][..], true), (&[1, 2], true), (&[0, 1], false), (&[], false)] {
            assert_eq!(provenance.refused_only_left_out(0, &of_rows(read)), expected, "{read:?}");
        }
        assert!(
            !provenance.refused_only_left_out(0, &of_rows(&[0, 1, 2])),
            "no row was refused, so something else was"
        );
        let mut rows = CatalogRows::<TableStat, IndexStat>::default();
        provenance.append(0, of_rows(&[1]), &mut rows).unwrap();
        assert!(rows.constraints.is_empty() && provenance.objects.is_empty());
        provenance.append(0, of_rows(&[2]), &mut rows).unwrap();
        assert_eq!(rows.constraints.len(), 1);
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
    fn an_object_links_only_to_the_row_of_the_capture_that_named_it() {
        let (first, second) = (fixture(1), fixture(2));
        let table = CatalogObjectRef::Table { schema: "sales".into(), table: "orders".into() };
        let mut provenance = CatalogProvenance::default();
        provenance.bind(0, &captured(&first, 4)).unwrap();
        provenance.record(table.clone(), 0, [0]);
        let links = |original| provenance.references(&[&original], std::slice::from_ref(&table));
        let (named, unlinked) = links(captured(&first, 4)).unwrap().finish();
        assert_eq!(named.iter().map(|row| row.row_ordinal).collect::<Vec<_>>(), [4]);
        assert_eq!(unlinked, None);
        assert!(links(captured(&second, 4)).is_err(), "another capture");
        assert!(links(captured(&first, 5)).is_err(), "another row of the same capture");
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
        assert_eq!(positions.into_iter().collect::<Vec<_>>(), [((0, 1, 2), 0), ((0, 2, 0), 1)]);
    }

    #[test]
    fn a_position_that_the_original_does_not_have_is_refused() {
        let object = CatalogObjectRef::Sequence { name: "orders".into() };
        let objects = std::slice::from_ref(&object);
        for (index, position) in [(0, 1), (1, 0)] {
            let mut provenance = admitted(vec![0]);
            provenance.record(object.clone(), index, [position]);
            assert_eq!(provenance.positions(objects).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
        }
    }

    #[test]
    fn each_object_ranks_its_first_row_before_the_second_row_of_any_other() {
        let sequence = |name: &str| CatalogObjectRef::Sequence { name: name.into() };
        let mut provenance = admitted((0..5).collect());
        provenance.record(sequence("partitioned"), 0, [3, 0, 1, 2, 0]);
        provenance.record(sequence("small"), 0, [4]);
        provenance.record(sequence("shares a row"), 0, [2]);
        let ranks = |names: [&str; 3]| provenance.positions(&names.map(sequence)).unwrap().into_values();
        assert!(ranks(["partitioned", "small", "shares a row"]).eq([0, 1, 0, 3, 0]));
        assert!(
            ranks(["shares a row", "small", "partitioned"]).eq([0, 1, 0, 3, 0]),
            "the order of the names adds nothing"
        );
    }
}

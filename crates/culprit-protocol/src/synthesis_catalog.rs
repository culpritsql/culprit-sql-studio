//! Choose catalog heads only from already qualified originals.
use chrono::{DateTime, FixedOffset};
use culprit_model::{
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, StatisticsInfo, TableStat},
    finding::CatalogObjectRef,
    resources::SequenceCapacity,
};

pub struct CatalogCandidate<'a, Original: ?Sized, Dataset> {
    pub dataset: Dataset,
    pub original: &'a Original,
    pub input: u16,
    pub until: DateTime<FixedOffset>,
}

pub struct CatalogHeads<'a, Original: ?Sized, Dataset> {
    entries: Vec<(CatalogCandidate<'a, Original, Dataset>, bool)>,
}

impl<Original: ?Sized, Dataset> Default for CatalogHeads<'_, Original, Dataset> {
    fn default() -> Self {
        Self { entries: Vec::new() }
    }
}

impl<'a, Original: ?Sized, Dataset: Eq> CatalogHeads<'a, Original, Dataset> {
    pub fn offer(&mut self, candidate: CatalogCandidate<'a, Original, Dataset>) {
        use std::cmp::Ordering;

        if let Some((head, ambiguous)) = self.entries.iter_mut().find(|(head, _)| head.dataset == candidate.dataset) {
            match candidate.until.cmp(&head.until) {
                Ordering::Less => {}
                Ordering::Equal => *ambiguous = true,
                Ordering::Greater => {
                    *head = candidate;
                    *ambiguous = false;
                }
            }
        } else {
            self.entries.push((candidate, false));
        }
    }

    pub fn finish(self) -> impl Iterator<Item = (CatalogCandidate<'a, Original, Dataset>, bool)> {
        self.entries.into_iter()
    }
}

pub enum ProjectedCatalogRow {
    Table(Box<TableStat>),
    Index(Box<IndexStat>),
    Column(ColumnInfo),
    ForeignKey(ForeignKey),
    Constraint(ConstraintIssue),
    ConstraintName { schema: String, table: String, name: String },
    Statistics(StatisticsInfo),
    Sequence(SequenceCapacity),
}

impl ProjectedCatalogRow {
    /// The projected name is authoritative for provenance, including reconstructed multi-row keys.
    pub fn object_reference(&self) -> CatalogObjectRef {
        match self {
            Self::Table(table) => CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
            Self::Index(index) => CatalogObjectRef::Index {
                schema: index.schema.clone(),
                table: index.table.clone(),
                index: index.name.clone(),
            },
            Self::Column(column) => CatalogObjectRef::Column {
                schema: column.schema.clone(),
                table: column.table.clone(),
                column: column.name.clone(),
            },
            Self::ForeignKey(key) => CatalogObjectRef::ForeignKey {
                schema: key.schema.clone(),
                table: key.table.clone(),
                name: key.name.clone(),
            },
            Self::Constraint(issue) => CatalogObjectRef::Constraint {
                schema: issue.schema.clone(),
                table: issue.table.clone(),
                name: issue.name.clone(),
            },
            Self::ConstraintName { schema, table, name } => {
                CatalogObjectRef::Constraint { schema: schema.clone(), table: table.clone(), name: name.clone() }
            }
            Self::Statistics(stat) => CatalogObjectRef::Statistics {
                schema: stat.schema.clone(),
                table: stat.table.clone(),
                name: stat.name.clone(),
            },
            Self::Sequence(sequence) => CatalogObjectRef::Sequence { name: sequence.name.clone() },
        }
    }
}

/// Positions refer to the unchanged record order in one authenticated input. A foreign key or
/// index can have several originals. A table and its statistics can share the same one.
pub struct ProjectedCatalog {
    pub rows: Vec<(Vec<usize>, ProjectedCatalogRow)>,
    pub complete: bool,
}

impl ProjectedCatalog {
    /// Keep a missing or uninterpretable row visible as incomplete coverage, including its
    /// position when assigning any later row to its original receipt.
    pub fn from_rows<T>(
        rows: impl IntoIterator<Item = Option<T>>,
        mut project: impl FnMut(T) -> Option<ProjectedCatalogRow>,
    ) -> Self {
        Self::from_records(rows, |row| project(row).map(|value| [value]))
    }

    /// A valid source record may support more than one object, or no issue at all.
    /// Only a refused record makes the dataset incomplete.
    pub fn from_records<T, R: IntoIterator<Item = ProjectedCatalogRow>>(
        rows: impl IntoIterator<Item = Option<T>>,
        mut project: impl FnMut(T) -> Option<R>,
    ) -> Self {
        let mut output = Self { rows: Vec::new(), complete: true };
        for (position, row) in rows.into_iter().enumerate() {
            if let Some(values) = row.and_then(&mut project) {
                output.rows.extend(values.into_iter().map(|value| (vec![position], value)));
            } else {
                output.complete = false;
            }
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_catalog_rows_do_not_shift_later_receipts() {
        let projected = ProjectedCatalog::from_rows([None, Some(""), Some("fk_orders")], |name| {
            (!name.is_empty()).then(|| ProjectedCatalogRow::ConstraintName {
                schema: "sales".into(),
                table: "orders".into(),
                name: name.into(),
            })
        });
        assert!(!projected.complete);
        let [(positions, row)] = projected.rows.as_slice() else { panic!("one proven name") };
        assert_eq!(positions, &[2]);
        assert_eq!(
            row.object_reference(),
            CatalogObjectRef::Constraint { schema: "sales".into(), table: "orders".into(), name: "fk_orders".into() }
        );
    }

    #[test]
    fn only_a_newer_head_clears_an_ambiguous_clock() {
        let clock = |second| DateTime::parse_from_rfc3339(&format!("2026-01-01T00:00:0{second}Z")).unwrap();
        let candidate =
            |input, second| CatalogCandidate { dataset: "tables", original: &(), input, until: clock(second) };
        let mut heads = CatalogHeads::default();
        for row in [candidate(0, 3), candidate(1, 3), candidate(2, 2)] {
            heads.offer(row);
        }
        let (head, ambiguous) = heads.finish().next().unwrap();
        assert_eq!(head.input, 0);
        assert!(ambiguous);

        let mut heads = CatalogHeads::default();
        for row in [candidate(0, 3), candidate(1, 3), candidate(2, 4)] {
            heads.offer(row);
        }
        let (head, ambiguous) = heads.finish().next().unwrap();
        assert_eq!(head.input, 2);
        assert!(!ambiguous);
    }
}

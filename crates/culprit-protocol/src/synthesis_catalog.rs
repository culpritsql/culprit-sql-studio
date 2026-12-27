//! Select native catalog observations at the acquisition cutoff. Native scope
//! qualification comes from the source owner and never follows from the clock alone.
pub mod coverage;
mod policy;

pub use policy::{CatalogPolicy, ListedTable, SavedNumbers, SavedObject, TableNumber};

use crate::derived_diagnosis::JUDGED_INPUT;
use chrono::{DateTime, Utc};
use culprit_model::{
    Result,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, StatisticsInfo, TableStat},
    derived_diagnosis::DerivedContextIssue as Issue,
    error_detail::DeliveryProblem,
    finding::CatalogObjectRef,
    locate_error, parse_utc_instant,
    resources::SequenceCapacity,
};

/// Supplemental observations must finish by the start of the primary observation.
/// A primary catalog can also supply its own last measured endpoint.
#[derive(Clone, Copy)]
pub struct CatalogCutoff {
    at: DateTime<Utc>,
}

#[derive(Clone, Copy)]
pub enum CatalogRole {
    Primary,
    Companion,
}

impl CatalogCutoff {
    pub fn at(clock: &str) -> Result<Self> {
        parse_utc_instant(clock).map(|at| Self { at }).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn admit(self, until: &str, role: CatalogRole) -> std::result::Result<DateTime<Utc>, Issue> {
        let until = parse_utc_instant(until).map_err(|_| Issue::UnknownCatalogClock)?;
        if matches!(role, CatalogRole::Companion) && until > self.at {
            return Err(Issue::CatalogNotRetainedAsOf);
        }
        Ok(until)
    }
}

pub struct CatalogCandidate<'a, Original: ?Sized, Dataset> {
    pub dataset: Dataset,
    pub original: &'a Original,
    pub input: u16,
    pub until: DateTime<Utc>,
}

pub struct CatalogHeads<'a, Original: ?Sized, Dataset> {
    as_of: CatalogCutoff,
    primary: Option<Dataset>,
    entries: Vec<(CatalogCandidate<'a, Original, Dataset>, bool)>,
    issues: Vec<Issue>,
}

impl<'a, Original: ?Sized, Dataset: Eq + Copy> CatalogHeads<'a, Original, Dataset> {
    /// A supplemental catalog must have finished by the beginning of the primary observation.
    pub fn as_of(clock: &str) -> Result<Self> {
        let as_of = CatalogCutoff::at(clock)?;
        Ok(Self { as_of, primary: None, entries: Vec::new(), issues: Vec::new() })
    }

    /// A standalone catalog is itself the requested head. Its companions may include
    /// simultaneous observations, but they cannot substitute for or displace it.
    pub fn with_primary(original: &'a Original, dataset: Dataset, until: &str) -> Result<Self> {
        let mut heads = Self::as_of(until)?;
        heads.primary = Some(dataset);
        heads.offer(CatalogCandidate { original, dataset, input: JUDGED_INPUT, until: heads.as_of.at });
        Ok(heads)
    }

    /// Return whether the input qualified for this ranking, including tied or superseded candidates.
    pub fn consider(
        &mut self,
        original: &'a Original,
        dataset: Dataset,
        input: usize,
        until: &str,
        same_scope: bool,
    ) -> Result<bool> {
        if !same_scope {
            self.issue(Issue::UnqualifiedCatalogScope);
            return Ok(false);
        }
        let until = match self.as_of.admit(until, CatalogRole::Companion) {
            Ok(until) => until,
            Err(issue) => {
                self.issue(issue);
                return Ok(false);
            }
        };
        if self.primary != Some(dataset) {
            let input = input.try_into().map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
            self.offer(CatalogCandidate { original, dataset, input, until });
        }
        Ok(true)
    }

    fn issue(&mut self, issue: Issue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }

    fn offer(&mut self, candidate: CatalogCandidate<'a, Original, Dataset>) {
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

    pub fn finish(mut self) -> (Vec<CatalogCandidate<'a, Original, Dataset>>, Vec<Issue>) {
        if self.entries.iter().any(|(_, ambiguous)| *ambiguous) {
            self.issue(Issue::AmbiguousCatalog);
        }
        let selected = self.entries.into_iter().filter_map(|(head, ambiguous)| (!ambiguous).then_some(head)).collect();
        (selected, self.issues)
    }
}

/// A table or an index as every engine shows it, with what only its own engine knows about it.
#[derive(Clone, Debug)]
pub struct WithOwn<Row, Own> {
    pub row: Row,
    pub native: Own,
}

impl<Own> From<&WithOwn<TableStat, Own>> for CatalogObjectRef {
    fn from(table: &WithOwn<TableStat, Own>) -> Self {
        Self::from(&table.row)
    }
}

impl<Own> From<&WithOwn<IndexStat, Own>> for CatalogObjectRef {
    fn from(index: &WithOwn<IndexStat, Own>) -> Self {
        Self::from(&index.row)
    }
}

/// Engines with native table or index facts keep those facts attached to the
/// portable row. Both forms carry the positions of their original evidence.
pub enum ProjectedCatalogRow<Table = TableStat, Index = IndexStat> {
    Table(Box<Table>),
    Index(Box<Index>),
    /// `?` stands for each column whose name nobody read. Only [`CatalogUse::Shown`](crate::saved_catalog::CatalogUse)
    /// brings one, because no check can compare such an index.
    IndexWithoutNames(Box<Index>),
    Column(ColumnInfo),
    ForeignKey(ForeignKey),
    Constraint(ConstraintIssue),
    ConstraintName {
        schema: String,
        table: String,
        name: String,
    },
    Statistics(StatisticsInfo),
    Sequence(SequenceCapacity),
}

impl<Table, Index> ProjectedCatalogRow<Table, Index>
where
    for<'a> CatalogObjectRef: From<&'a Table> + From<&'a Index>,
{
    /// The projected name is authoritative for provenance, including reconstructed multi-row keys.
    pub fn object_reference(&self) -> CatalogObjectRef {
        match self {
            Self::Table(table) => table.as_ref().into(),
            Self::Index(index) | Self::IndexWithoutNames(index) => index.as_ref().into(),
            Self::Column(column) => column.into(),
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
pub struct ProjectedCatalog<Table = TableStat, Index = IndexStat> {
    pub rows: Vec<(Vec<usize>, ProjectedCatalogRow<Table, Index>)>,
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
}

impl<Table, Index> ProjectedCatalog<Table, Index> {
    /// A valid source record may support more than one object, or no issue at all.
    /// Only a refused record makes the dataset incomplete.
    pub fn from_records<T, R: IntoIterator<Item = ProjectedCatalogRow<Table, Index>>>(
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

    pub fn indexes_without_names(&self) -> usize {
        self.rows.iter().filter(|(_, row)| matches!(row, ProjectedCatalogRow::IndexWithoutNames(_))).count()
    }

    /// The same rows, each index with what its engine reads in the original at that position.
    pub fn with_own_indexes<Own>(
        self,
        own: impl Fn(usize, &Index) -> Option<Own>,
    ) -> ProjectedCatalog<Table, WithOwn<Index, Option<Own>>> {
        use ProjectedCatalogRow as Row;
        let attach = |(positions, row): (Vec<usize>, Row<Table, Index>)| {
            let with_own = |index: Box<Index>| {
                let native = positions.first().and_then(|position| own(*position, &index));
                Box::new(WithOwn { row: *index, native })
            };
            let row = match row {
                Row::Index(index) => Row::Index(with_own(index)),
                Row::IndexWithoutNames(index) => Row::IndexWithoutNames(with_own(index)),
                Row::Table(table) => Row::Table(table),
                Row::Column(column) => Row::Column(column),
                Row::ForeignKey(key) => Row::ForeignKey(key),
                Row::Constraint(issue) => Row::Constraint(issue),
                Row::ConstraintName { schema, table, name } => Row::ConstraintName { schema, table, name },
                Row::Statistics(statistics) => Row::Statistics(statistics),
                Row::Sequence(sequence) => Row::Sequence(sequence),
            };
            (positions, row)
        };
        ProjectedCatalog { rows: self.rows.into_iter().map(attach).collect(), complete: self.complete }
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
        let select = |last| {
            let mut heads = CatalogHeads::as_of("2026-01-01T00:00:04Z").unwrap();
            for (input, second) in [3, 3, last].into_iter().enumerate() {
                let until = format!("2026-01-01T00:00:0{second}Z");
                heads.consider(&(), "tables", input, &until, true).unwrap();
            }
            heads
        };
        let ambiguous = select(2);
        assert_eq!(ambiguous.entries[0].0.input, 0);
        let (selected, issues) = ambiguous.finish();
        assert!(selected.is_empty());
        assert_eq!(issues, [Issue::AmbiguousCatalog]);

        let (selected, issues) = select(4).finish();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].input, 2);
        assert!(issues.is_empty());
    }

    #[test]
    fn catalog_primary_is_pinned_and_companion_clocks_keep_input_positions_and_reasons() {
        let cutoff = "2026-01-01T00:00:04Z";
        let mut heads = CatalogHeads::with_primary("chosen", "tables", cutoff).unwrap();
        heads.consider("same time", "tables", 1, cutoff, true).unwrap();
        heads.consider("foreign", "columns", 2, cutoff, false).unwrap();
        heads.consider("unknown", "columns", 3, "invalid", true).unwrap();
        heads.consider("future", "columns", 4, "2026-01-01T00:00:04.000000001Z", true).unwrap();
        heads.consider("foreign", "columns", 5, "invalid", false).unwrap();
        heads.consider("companion", "columns", 6, "2026-01-01T03:00:04+03:00", true).unwrap();
        let (selected, issues) = heads.finish();
        let identities = selected.iter().map(|head| (head.input, head.original)).collect::<Vec<_>>();
        assert_eq!(identities, [(0, "chosen"), (6, "companion")]);
        assert_eq!(issues, [Issue::UnqualifiedCatalogScope, Issue::UnknownCatalogClock, Issue::CatalogNotRetainedAsOf]);
    }
}

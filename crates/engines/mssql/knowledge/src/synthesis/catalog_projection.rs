//! Project typed SQL Server retained catalog records and relational options into portable catalog rows.
use crate::{
    catalog::{
        columns::MssqlColumnDefinition,
        indexes::MssqlIndexSnapshot,
        partitions::MssqlPartitionBoundary,
        projection::{MssqlIndexPresentation, ProjectedIndex, ProjectedTable},
    },
    facts::MssqlFact,
    native_time::latest_utc,
    read_sources::catalog as sources,
};
use culprit_model::{
    LocalizedText, SourceId, SourceOutcome, SourceState,
    catalog::{CatalogExpression, ColumnInfo, IndexFilterFacts},
    message,
    plan::DefinitionPayload,
};
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage};
use culprit_protocol::{
    DatasetFields, ProjectedCatalog, ProjectedCatalogRow, saved_catalog::CatalogUse,
    synthesis_catalog::coverage::CatalogCoverage,
};
use std::collections::BTreeMap;

type ObjectId = (u32, u32);
type ProjectedRow = ProjectedCatalogRow<ProjectedTable, ProjectedIndex>;

/// Parent references are numeric and generation-checked before projection. Their
/// table row can arrive after the trigger or partition that supplies an option.
#[derive(Default)]
pub struct RetainedCatalog {
    tables: BTreeMap<ObjectId, usize>,
    /// A boundary has its number, because the server gives the boundaries of a table in no order.
    options: Vec<(ObjectId, Option<u32>, String)>,
}

impl RetainedCatalog {
    pub fn project<'a, D: PartialEq, Request: 'a, Source: 'a, Row: 'a>(
        &mut self,
        dataset: DatasetFields<D>,
        used: CatalogUse,
        rows: impl IntoIterator<Item = Option<&'a MssqlFact<Request, Source, Row>>>,
    ) -> ProjectedCatalog<ProjectedTable, ProjectedIndex> {
        ProjectedCatalog::from_records(rows, |fact| {
            if fact.retained_catalog_dataset().as_ref() != Some(&dataset) {
                return None;
            }
            self.record(fact, used).map(|rows| rows.into_iter().flatten())
        })
    }

    /// A foreign key can establish both a relationship and a separate constraint issue.
    /// No projected row is needed for metadata used solely to verify generation.
    fn record<Request, Source, Row>(
        &mut self,
        fact: &MssqlFact<Request, Source, Row>,
        used: CatalogUse,
    ) -> Option<[Option<ProjectedRow>; 2]> {
        let mut constraint = None;
        let row = match fact {
            MssqlFact::MssqlTable(table) => {
                let projected = table.as_ref().clone().into_table_stat()?;
                let key = (table.identity.database_id, table.identity.object_id);
                let position = self.tables.len();
                let std::collections::btree_map::Entry::Vacant(slot) = self.tables.entry(key) else { return None };
                slot.insert(position);
                Some(ProjectedRow::Table(Box::new(projected)))
            }
            MssqlFact::MssqlIndex(index) if index.parent_kind == MssqlIndexParentKind::IndexedView => None,
            MssqlFact::MssqlIndex(index) => {
                let presentation = project_index_presentation(index, used)?;
                Some(ProjectedRow::Index(Box::new(index.as_ref().clone().into_index_stat(presentation)?)))
            }
            MssqlFact::MssqlColumn(column) => Some(ProjectedRow::Column(project_column_info(column, used)?)),
            MssqlFact::MssqlStatistics(statistic) => {
                Some(ProjectedRow::Statistics(statistic.as_ref().clone().into_statistics_info(None)))
            }
            MssqlFact::MssqlForeignKey(key) => {
                constraint = key.constraint_issue().map(ProjectedRow::Constraint);
                Some(ProjectedRow::ForeignKey(key.as_ref().clone().into_foreign_key()))
            }
            MssqlFact::MssqlCheckConstraint(check) => check.constraint_issue().map(ProjectedRow::Constraint),
            MssqlFact::MssqlDmlTrigger(trigger) => {
                if !trigger.event_metadata_complete() {
                    return None;
                }
                if let Some(option) = trigger.table_storage_option() {
                    self.options.push(((trigger.parent.database_id, trigger.parent.object_id), None, option));
                }
                None
            }
            MssqlFact::MssqlPartitionBoundary(boundary) => {
                self.record_boundary(boundary)?;
                None
            }
            MssqlFact::MssqlObject(_) => None,
            _ => return None,
        };
        Some([constraint, row])
    }

    fn record_boundary(&mut self, boundary: &MssqlPartitionBoundary) -> Option<()> {
        if boundary.index_id > 1 || boundary.boundary_id.is_none() {
            return Some(());
        }
        let Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) =
            &boundary.display_value
        else {
            return None;
        };
        let option = boundary.display_storage_option(Some(text))?;
        self.options.push(((boundary.table.database_id, boundary.table.object_id), boundary.boundary_id, option));
        Some(())
    }

    pub fn table_options(mut self) -> impl Iterator<Item = Option<(usize, String)>> {
        self.options.sort_by_key(|(_, boundary, _)| *boundary);
        self.options
            .into_iter()
            .map(move |(parent, _, option)| self.tables.get(&parent).map(|&position| (position, option)))
    }

    pub fn record_constraint_coverage<D>(coverage: &mut CatalogCoverage<D>, assessed: bool, constraints_empty: bool) {
        if coverage.has_native(sources::FOREIGN_KEYS.id) || coverage.has_native(sources::CHECK_CONSTRAINTS.id) {
            coverage.record_combined_native(constraints_source_outcome(assessed, constraints_empty));
        }
    }
}

/// Build the retained [`MssqlIndexPresentation`] for `index`, returning `None` if a filtered index
/// lacks its native SHA-256 fingerprint or available filter text, and a check has to compare them.
fn project_index_presentation(index: &MssqlIndexSnapshot, used: CatalogUse) -> Option<MssqlIndexPresentation> {
    let (filter, filter_facts) = match &index.filter {
        None => (None, None),
        Some(CatalogExpression {
            native_sha256: Some(fingerprint),
            payload: DefinitionPayload::Available { text, .. },
        }) => (
            Some(text.clone()),
            Some(IndexFilterFacts { fingerprint: fingerprint.clone(), matching_queries: vec![], equalities: None }),
        ),
        Some(filter) if used == CatalogUse::Shown => (used.text(filter), None),
        Some(_) => return None,
    };
    let counters_since = match &index.usage {
        MssqlIndexUsage::Observed(usage) => usage.reset.at().map(str::to_owned),
        MssqlIndexUsage::NotCollected | MssqlIndexUsage::NotApplicable => None,
    };
    // Its table changes whenever one of its indexes is created.
    let created_at_latest = latest_utc(&index.parent_modified_without_offset);
    Some(MssqlIndexPresentation { filter, filter_facts, last_read: None, counters_since, created_at_latest })
}

/// A check gets no column whose default is withheld.
fn project_column_info(column: &MssqlColumnDefinition, used: CatalogUse) -> Option<ColumnInfo> {
    let default = match &column.default {
        None => None,
        Some(expression) => Some(used.text(expression)?),
    };
    Some(column.clone().into_column_info(default))
}

/// Assemble the combined `constraints` source outcome from SQL Server's retained foreign-key and
/// check-constraint coverage.
fn constraints_source_outcome(assessed: bool, constraints_empty: bool) -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse(sources::CONSTRAINTS.id).expect("a valid source identifier"),
        state: if !assessed {
            SourceState::Partial
        } else if constraints_empty {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        reason: (!assessed).then(|| LocalizedText::new(message!("view.synthesis.context.constraint_scope"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dataset::MssqlDataset, test_support::indexed_views::view};

    #[test]
    fn constraints_outcome_reflects_partial_empty_and_collected_states() {
        let partial = constraints_source_outcome(false, true);
        assert_eq!(partial.state, SourceState::Partial);
        assert!(partial.reason.is_some());

        let empty = constraints_source_outcome(true, true);
        assert_eq!(empty.state, SourceState::Empty);
        assert!(empty.reason.is_none());

        let collected = constraints_source_outcome(true, false);
        assert_eq!(collected.state, SourceState::Collected);
        assert!(collected.reason.is_none());
    }

    type Fact = MssqlFact<(), (), ()>;

    fn project(parent_kind: MssqlIndexParentKind) -> Option<[Option<ProjectedRow>; 2]> {
        let index = MssqlIndexSnapshot { parent_kind, ..view() };
        RetainedCatalog::default().record(&Fact::MssqlIndex(Box::new(index)), CatalogUse::Judged)
    }

    /// The report lists indexes under their tables, and a view has none there.
    #[test]
    fn an_index_is_listed_under_its_table_and_never_for_a_view() {
        assert!(matches!(project(MssqlIndexParentKind::IndexedView), Some([None, None])));
        assert!(matches!(project(MssqlIndexParentKind::Table), Some([None, Some(ProjectedRow::Index(_))])));
    }

    /// A check that compared a filter which nobody can read would take the index for another one.
    #[test]
    fn a_withheld_filter_is_shown_to_a_person_and_keeps_the_index_from_a_check() {
        let filter = CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: culprit_model::plan::PayloadUnavailable::Oversized },
        };
        let index = MssqlIndexSnapshot { parent_kind: MssqlIndexParentKind::Table, filter: Some(filter), ..view() };
        let filter = |used| {
            let rows = RetainedCatalog::default().record(&Fact::MssqlIndex(Box::new(index.clone())), used)?;
            let [None, Some(ProjectedRow::Index(index))] = rows else { panic!("one index") };
            Some(index.row.filter.clone())
        };
        assert_eq!(filter(CatalogUse::Shown), Some(Some("?".into())));
        assert_eq!(filter(CatalogUse::Judged), None);
    }

    #[test]
    fn the_boundaries_of_a_saved_table_are_shown_in_their_order() {
        use crate::{
            catalog::reads::partitions::fixture,
            row::{Val, replace},
        };
        let mut reading = RetainedCatalog::default();
        for id in [2, 3, 1] {
            let row = replace(&fixture::row(), &[("fanout", Val::Int(4)), ("boundary_id", Val::Int(id))]);
            let boundary = fixture::decode(&row, 1024).unwrap().definition;
            reading.tables.insert((boundary.table.database_id, boundary.table.object_id), 0);
            reading.record(&Fact::MssqlPartitionBoundary(Box::new(boundary)), CatalogUse::Judged).unwrap();
        }
        let shown = reading.table_options().map(|option| option.unwrap().1).collect::<Vec<_>>();
        assert!(shown.iter().zip(["p1", "p2", "p3"]).all(|(option, last)| option.ends_with(last)), "{shown:?}");
    }

    /// Keys and checks are two reads. Either of them says something about the constraints of the database.
    #[test]
    fn constraints_are_covered_as_soon_as_one_of_their_two_reads_is() {
        let covered = |read: &[&str]| {
            let mut coverage = CatalogCoverage::<DatasetFields<MssqlDataset>>::default();
            for source in read {
                coverage.record_combined_native(SourceOutcome {
                    source: SourceId::parse(source).unwrap(),
                    state: SourceState::Empty,
                    reason: None,
                });
            }
            RetainedCatalog::record_constraint_coverage(&mut coverage, true, true);
            coverage.has_native(sources::CONSTRAINTS.id)
        };
        assert!(covered(&[sources::FOREIGN_KEYS.id]));
        assert!(covered(&[sources::CHECK_CONSTRAINTS.id]));
        assert!(!covered(&[]) && !covered(&[sources::COLUMNS.id]));
    }
}

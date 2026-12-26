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
    finding::CatalogObjectRef,
    message,
    plan::DefinitionPayload,
};
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage};
use culprit_protocol::{
    DatasetFields, ProjectedCatalog, ProjectedCatalogRow,
    synthesis_catalog::{CatalogPolicy, coverage::CatalogCoverage},
};
use std::collections::BTreeMap;

/// The epoch of a local capture holds the GUID of the database and of its recovery fork, so a database that was dropped and
/// created again never matches. Each row brings its own numbers, and `MssqlFact::coherent_catalog` compares them.
pub const POLICY: CatalogPolicy =
    CatalogPolicy { requires_local_owner_without_incarnation: true, shares_cluster_catalog: false, numbers: None };

impl From<&ProjectedTable> for CatalogObjectRef {
    fn from(table: &ProjectedTable) -> Self {
        Self::from(&table.row)
    }
}

impl From<&ProjectedIndex> for CatalogObjectRef {
    fn from(index: &ProjectedIndex) -> Self {
        Self::from(&index.row)
    }
}

type ObjectId = (u32, u32);
type ProjectedRow = ProjectedCatalogRow<ProjectedTable, ProjectedIndex>;

/// Parent references are numeric and generation-checked before projection. Their
/// table row can arrive after the trigger or partition that supplies an option.
#[derive(Default)]
pub struct RetainedCatalog {
    tables: BTreeMap<ObjectId, usize>,
    options: Vec<(ObjectId, String)>,
}

impl RetainedCatalog {
    pub fn project<'a, D: PartialEq, Request: 'a, Source: 'a, Row: 'a>(
        &mut self,
        dataset: DatasetFields<D>,
        rows: impl IntoIterator<Item = Option<&'a MssqlFact<Request, Source, Row>>>,
    ) -> ProjectedCatalog<ProjectedTable, ProjectedIndex> {
        ProjectedCatalog::from_records(rows, |fact| {
            if fact.retained_catalog_dataset().as_ref() != Some(&dataset) {
                return None;
            }
            self.record(fact).map(|rows| rows.into_iter().flatten())
        })
    }

    /// A foreign key can establish both a relationship and a separate constraint issue.
    /// No projected row is needed for metadata used solely to verify generation.
    fn record<Request, Source, Row>(
        &mut self,
        fact: &MssqlFact<Request, Source, Row>,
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
                let presentation = project_index_presentation(index)?;
                Some(ProjectedRow::Index(Box::new(index.as_ref().clone().into_index_stat(presentation)?)))
            }
            MssqlFact::MssqlColumn(column) => Some(ProjectedRow::Column(project_column_info(column)?)),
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
                    self.options.push(((trigger.parent.database_id, trigger.parent.object_id), option));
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
        self.options.push(((boundary.table.database_id, boundary.table.object_id), option));
        Some(())
    }

    pub fn table_options(self) -> impl Iterator<Item = Option<(usize, String)>> {
        self.options
            .into_iter()
            .map(move |(parent, option)| self.tables.get(&parent).map(|&position| (position, option)))
    }

    pub fn record_constraint_coverage<D>(coverage: &mut CatalogCoverage<D>, assessed: bool, constraints_empty: bool) {
        if coverage.has_native(sources::FOREIGN_KEYS.id) || coverage.has_native(sources::CHECK_CONSTRAINTS.id) {
            coverage.record_combined_native(constraints_source_outcome(assessed, constraints_empty));
        }
    }
}

/// Build the retained [`MssqlIndexPresentation`] for `index`, returning `None` if a filtered index
/// lacks its native SHA-256 fingerprint or available filter text.
fn project_index_presentation(index: &MssqlIndexSnapshot) -> Option<MssqlIndexPresentation> {
    let (filter, filter_facts) = match &index.filter {
        None => (None, None),
        Some(CatalogExpression {
            native_sha256: Some(fingerprint),
            payload: DefinitionPayload::Available { text, .. },
        }) => (
            Some(text.clone()),
            Some(IndexFilterFacts { fingerprint: fingerprint.clone(), matching_queries: vec![], equalities: None }),
        ),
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

/// Project a retained SQL Server column definition, refusing unavailable default expressions.
fn project_column_info(column: &MssqlColumnDefinition) -> Option<ColumnInfo> {
    let default = match &column.default {
        None => None,
        Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) => Some(text.clone()),
        Some(_) => return None,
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
        RetainedCatalog::default().record(&Fact::MssqlIndex(Box::new(index)))
    }

    /// The report lists indexes under their tables, and a view has none there.
    #[test]
    fn an_index_is_listed_under_its_table_and_never_for_a_view() {
        assert!(matches!(project(MssqlIndexParentKind::IndexedView), Some([None, None])));
        assert!(matches!(project(MssqlIndexParentKind::Table), Some([None, Some(ProjectedRow::Index(_))])));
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

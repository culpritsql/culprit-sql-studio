//! Retained catalog coverage records measured datasets separately from their supplied inputs.
//! Only a registered canonical projection can add a source to a check snapshot.
use crate::{DatasetFields, StateSnapshotDescription};
use culprit_model::{
    Capability, LocalizedText, Result, SourceId,
    coverage::{Coverage, SourceOutcome, SourceState, read_outcome, sources},
    derived_diagnosis::DerivedContextIssue as Issue,
    message,
};

pub struct CatalogCoverage<D> {
    inputs: Vec<u16>,
    complete: Vec<D>,
    issues: Vec<Issue>,
    native: Vec<SourceOutcome>,
    canonical: Vec<SourceOutcome>,
    left_out: Vec<(D, LocalizedText)>,
}

impl<D> Default for CatalogCoverage<D> {
    fn default() -> Self {
        Self::with_issues(Vec::new())
    }
}

impl<D> CatalogCoverage<D> {
    pub fn with_issues(issues: Vec<Issue>) -> Self {
        let (inputs, complete, left_out) = (Vec::new(), Vec::new(), Vec::new());
        Self { inputs, complete, issues, native: Vec::new(), canonical: Vec::new(), left_out }
    }

    pub fn inputs(&self) -> &[u16] {
        &self.inputs
    }

    pub fn datasets(&self) -> &[D] {
        &self.complete
    }

    pub fn issues(&self) -> &[Issue] {
        &self.issues
    }

    /// The catalogs that no check gets because their capture has only a part, each with the reason.
    pub fn left_out(&self) -> &[(D, LocalizedText)] {
        &self.left_out
    }

    pub fn issue(&mut self, issue: Issue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }

    fn record(&mut self, dataset: D, input: u16, complete: bool) {
        // Related tables must be projected before indexes. Preserve caller order in the evidence inventory.
        self.inputs.insert(self.inputs.partition_point(|index| *index < input), input);
        if complete {
            self.complete.push(dataset);
        } else {
            self.issue(Issue::PartialCatalog);
        }
    }

    /// The original declared each native source. A refused projection limits even a successful read.
    pub fn record_native(&mut self, native: &StateSnapshotDescription<D>, input: u16, projected: bool) -> Result<()>
    where
        D: Copy,
    {
        let outcomes = native
            .sources
            .iter()
            .map(|source| {
                let mut outcome = read_outcome(source, source.records as usize, true)?;
                if !projected && matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
                    outcome.state = SourceState::Partial;
                    outcome.reason = Some(projection_limit());
                }
                Ok(outcome)
            })
            .collect::<Result<Vec<_>>>()?;
        self.record(native.dataset, input, projected);
        self.native.extend(outcomes);
        Ok(())
    }

    fn set_canonical(&mut self, source: SourceId, empty: bool, complete: bool) {
        let state = if !complete {
            SourceState::Partial
        } else if empty {
            SourceState::Empty
        } else {
            SourceState::Collected
        };
        let reason = (!complete).then(projection_limit);
        replace_or_insert(&mut self.canonical, SourceOutcome { source, state, reason });
    }

    pub fn has_native(&self, source: &str) -> bool {
        self.native.iter().any(|outcome| outcome.source == source)
    }

    pub fn record_combined_native(&mut self, outcome: SourceOutcome) {
        self.native.push(outcome);
    }

    /// Every source that a catalog said something about.
    pub fn recorded(&self) -> impl Iterator<Item = &SourceId> {
        self.native.iter().chain(&self.canonical).map(|outcome| &outcome.source)
    }

    pub fn apply_to(&self, sources: &mut Vec<SourceOutcome>) {
        for outcome in &self.native {
            if let Some(existing) = sources.iter_mut().find(|row| row.source == outcome.source) {
                *existing = outcome.clone();
            }
        }
        for outcome in &self.canonical {
            replace_or_insert(sources, outcome.clone());
        }
    }
}

impl<D> CatalogCoverage<DatasetFields<D>> {
    /// The checks know a catalog by its canonical source. If its capture has only a part, each check that needs it says why.
    pub fn record_incomplete(
        &mut self,
        native: &StateSnapshotDescription<DatasetFields<D>>,
        read_complete: bool,
    ) -> Result<()>
    where
        D: Copy,
    {
        let outcomes = native.sources.iter().map(|source| read_outcome(source, source.records as usize, read_complete));
        let outcomes = outcomes.collect::<Result<Vec<_>>>()?;
        let gap =
            outcomes.into_iter().find(|outcome| !matches!(outcome.state, SourceState::Collected | SourceState::Empty));
        let (state, reason) = gap.map_or((SourceState::Partial, None), |gap| (gap.state, gap.reason));
        let reason = reason.unwrap_or_else(projection_limit);
        for source in canonical_sources(&native.dataset) {
            let outcome = SourceOutcome { source: SourceId::from_static(source), state, reason: Some(reason.clone()) };
            replace_or_insert(&mut self.canonical, outcome);
        }
        self.left_out.push((native.dataset, reason));
        Ok(())
    }

    /// A registered interpreter can supply these canonical sources. Native-only
    /// observations retain the outcomes from their own snapshot instead.
    pub fn record_declared(&mut self, dataset: DatasetFields<D>, input: u16, complete: bool, empty: bool) {
        let source = match dataset {
            DatasetFields::Tables
            | DatasetFields::Indexes
            | DatasetFields::Columns
            | DatasetFields::ForeignKeys
            | DatasetFields::CheckConstraints
            | DatasetFields::Sequences => canonical_sources(&dataset)[0],
            _ => return self.record(dataset, input, false),
        };
        self.set_canonical(SourceId::from_static(source), empty, complete);
        self.record(dataset, input, complete);
    }

    /// All rows of this capture are about something that changed before another capture was taken. They were read, but none
    /// is left, and "read, and nothing there" would be a wrong answer.
    pub fn record_all_changed(&mut self, native: &StateSnapshotDescription<DatasetFields<D>>, rows: usize) {
        let count = culprit_model::i18n::MessageValue::Count(rows as f64);
        let reason = message!("view.synthesis.context.all_changed", n = rows, count = count);
        let own = |source: &SourceId| {
            native.sources.iter().any(|read| source.as_str() == read.source)
                || canonical_sources(&native.dataset).contains(&source.as_str())
        };
        for outcome in self.native.iter_mut().chain(&mut self.canonical).filter(|outcome| own(&outcome.source)) {
            outcome.state = SourceState::Partial;
            outcome.reason = Some(LocalizedText::new(reason.clone()));
        }
    }
}

impl<D: PartialEq> CatalogCoverage<DatasetFields<D>> {
    /// Only owners that inspect constraints across both sources opt into this outcome.
    pub fn record_constraint_issues(&mut self, empty: bool) {
        if self.has_constraint_inputs() {
            self.set_canonical(SourceId::from_static(sources::CONSTRAINTS), empty, true);
        }
    }

    pub fn has_constraint_inputs(&self) -> bool {
        self.complete.contains(&DatasetFields::ForeignKeys) && self.complete.contains(&DatasetFields::CheckConstraints)
    }

    /// Point catalogs establish structural capabilities alone. In particular,
    /// an index snapshot cannot establish a full interval of index usage.
    pub fn standalone_capabilities(&self, tables_prove_statistics: bool) -> Coverage {
        let mut granted = Coverage::default();
        for capability in self.complete.iter().flat_map(|dataset| delivers(dataset, tables_prove_statistics)) {
            granted.delivered(*capability);
        }
        granted
    }
}

/// What a complete catalog supplies to the checks. Empty for a dataset that isn't a catalog.
pub fn delivers<D>(dataset: &DatasetFields<D>, tables_prove_statistics: bool) -> &'static [Capability] {
    match dataset {
        DatasetFields::Tables if tables_prove_statistics => &[Capability::TableStats, Capability::Statistics],
        DatasetFields::Tables | DatasetFields::Indexes => &[Capability::TableStats],
        DatasetFields::Statistics => &[Capability::Statistics],
        _ => &[],
    }
}

/// The sources that a check knows a catalog by, its own one first. Empty for a dataset that isn't a catalog.
pub fn canonical_sources<D>(dataset: &DatasetFields<D>) -> &'static [&'static str] {
    match dataset {
        DatasetFields::Tables => &[sources::TABLES],
        DatasetFields::Indexes => &[sources::INDEXES],
        DatasetFields::Columns => &[sources::COLUMNS],
        DatasetFields::ForeignKeys => &[sources::FOREIGN_KEYS, sources::CONSTRAINTS],
        DatasetFields::CheckConstraints => &[sources::CHECK_CONSTRAINTS, sources::CONSTRAINTS],
        DatasetFields::Sequences => &[sources::SEQUENCE_CAPACITY],
        DatasetFields::Statistics => &[sources::STATISTICS],
        DatasetFields::Partitions => &[sources::PARTITIONS],
        DatasetFields::Triggers => &[sources::TRIGGERS],
        DatasetFields::Settings => &[sources::SETTINGS],
        DatasetFields::StatementCounters
        | DatasetFields::StatementDefinitions
        | DatasetFields::Cleanup
        | DatasetFields::Operational
        | DatasetFields::Replication
        | DatasetFields::CurrentRequestWork
        | DatasetFields::ReadableSecondaryRecovery
        | DatasetFields::NativeFailures
        | DatasetFields::Jobs
        | DatasetFields::MaintenanceProgress
        | DatasetFields::Objects
        | DatasetFields::RetainedPlans
        | DatasetFields::Native(_) => &[],
    }
}

fn projection_limit() -> LocalizedText {
    LocalizedText::new(message!("view.synthesis.context.catalog_projection"))
}

fn replace_or_insert(sources: &mut Vec<SourceOutcome>, outcome: SourceOutcome) {
    if let Some(existing) = sources.iter_mut().find(|row| row.source == outcome.source) {
        *existing = outcome;
    } else {
        sources.push(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::coverage::StateSourceCoverage;

    #[test]
    fn native_projection_only_replaces_known_sources_and_never_promotes_a_refusal() {
        let snapshot = StateSnapshotDescription {
            dataset: 41,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: 1,
            sources: vec![
                StateSourceCoverage::collected("tables".into(), 1),
                StateSourceCoverage::collected("internal".into(), 0),
            ],
        };
        let mut coverage = CatalogCoverage::default();
        coverage.record_native(&snapshot, 4, false).unwrap();
        let mut sources = vec![read_outcome(&snapshot.sources[0], 1, true).unwrap()];
        coverage.apply_to(&mut sources);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].state, SourceState::Partial);
        assert_eq!(sources[0].reason.as_ref().unwrap().source(), projection_limit().source());
        assert_eq!(coverage.issues(), [Issue::PartialCatalog]);
        assert!(coverage.datasets().is_empty());
        assert_eq!(coverage.inputs(), [4]);
    }

    /// The number of rows, the limit and the source are in the words. A right that the login lacks is too.
    #[test]
    fn a_catalog_that_was_left_out_says_why_under_the_name_that_the_checks_know() {
        use culprit_model::coverage::{SourceFailure, SourcePart};
        let first = SourcePart::FirstRows { of: Some(23_456) };
        let cut = StateSourceCoverage::observed("pg_stat_user_tables".into(), 10_000, true).with_part(Some(first));
        let denied = SourceFailure::missing(&["SEE STATE"]);
        let denied = StateSourceCoverage::unavailable("pg_stat_user_tables".into(), denied, None);
        let whole = StateSourceCoverage::collected("pg_stat_user_tables".into(), 7);
        for (source, read_complete, state, word) in [
            (cut, true, SourceState::Partial, "first 10,000 of the 23,456 rows of pg_stat_user_tables"),
            (denied, true, SourceState::Unavailable, "SEE STATE"),
            (whole, false, SourceState::Partial, "incomplete"),
        ] {
            let native = StateSnapshotDescription {
                dataset: DatasetFields::<()>::Tables,
                observed_from: "2020-01-01T10:00:00Z".into(),
                observed_until: "2020-01-01T10:00:01Z".into(),
                records: source.records,
                sources: vec![source],
            };
            let mut coverage = CatalogCoverage::default();
            coverage.record_incomplete(&native, read_complete).unwrap();
            let mut sources = Vec::new();
            coverage.apply_to(&mut sources);
            let [outcome] = &sources[..] else { panic!("{sources:?}") };
            assert_eq!((outcome.source.as_str(), outcome.state), (sources::TABLES, state));
            let said = outcome.reason_text().unwrap();
            assert!(said.contains(word), "{said}");
            let [(DatasetFields::Tables, why)] = coverage.left_out() else { panic!("{:?}", coverage.left_out()) };
            assert_eq!(why.text(), said, "a check that asks for what the list would have shown says the same");
            assert!(coverage.datasets().is_empty() && coverage.inputs().is_empty(), "no check gets its rows");
        }
    }

    #[test]
    fn standalone_capabilities_distinguish_measured_structure_from_index_usage() {
        type Dataset = DatasetFields<()>;
        for (dataset, complete, table_statistics, structure, statistics) in [
            (Dataset::Tables, true, true, true, true),
            (Dataset::Tables, true, false, true, false),
            (Dataset::Tables, false, true, false, false),
            (Dataset::Indexes, true, true, true, false),
            (Dataset::Indexes, false, true, false, false),
            (Dataset::Columns, true, true, false, false),
            (Dataset::Statistics, true, false, false, true),
        ] {
            let mut coverage = CatalogCoverage::default();
            coverage.record(dataset, 0, complete);
            let capabilities = coverage.standalone_capabilities(table_statistics);
            assert_eq!(capabilities.has(Capability::TableStats), structure, "{dataset:?}");
            assert_eq!(capabilities.has(Capability::Statistics), statistics, "{dataset:?}");
            assert!(!capabilities.has(Capability::IndexUsage));
        }
    }

    #[test]
    fn native_statistics_cannot_gain_coverage_through_an_undeclared_canonical_projection() {
        let mut coverage = CatalogCoverage::default();
        coverage.record_declared(DatasetFields::<()>::Statistics, 2, true, true);
        let mut outcomes = Vec::new();
        coverage.apply_to(&mut outcomes);
        assert!(outcomes.is_empty());
        assert_eq!(coverage.inputs(), [2]);
        assert_eq!(coverage.issues(), [Issue::PartialCatalog]);
        assert!(!coverage.standalone_capabilities(true).has(Capability::Statistics));
    }

    #[test]
    fn declared_constraints_require_both_complete_sources_and_keep_the_original_source_ids() {
        type Dataset = DatasetFields<()>;
        for (foreign_keys, checks) in [(true, true), (true, false), (false, true)] {
            let mut coverage = CatalogCoverage::default();
            for (input, dataset, complete) in
                [(0, Dataset::ForeignKeys, foreign_keys), (1, Dataset::CheckConstraints, checks)]
            {
                coverage.record_declared(dataset, input, complete, true);
            }
            coverage.record_constraint_issues(true);
            let mut outcomes = Vec::new();
            coverage.apply_to(&mut outcomes);
            assert_eq!(outcomes[0].source, "foreign_keys");
            assert_eq!(outcomes[1].source, "check_constraints");
            assert_eq!(
                outcomes.get(2).map(|row| row.source.as_str()),
                (foreign_keys && checks).then_some("constraints")
            );
        }
    }

    #[test]
    fn a_capture_whose_rows_all_changed_says_so_and_costs_the_other_captures_nothing() {
        type Dataset = DatasetFields<()>;
        let capture = |dataset, source: &str, rows| StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records: rows,
            sources: vec![StateSourceCoverage::collected(source.into(), rows)],
        };
        let (tables, settings) = (capture(Dataset::Tables, "tables", 1200), capture(Dataset::Settings, "settings", 3));
        let mut read = CatalogCoverage::default();
        read.record_native(&tables, 0, true).unwrap();
        read.record_native(&settings, 1, true).unwrap();
        let mut declared = CatalogCoverage::default();
        declared.record_declared(Dataset::Tables, 0, true, false);
        for mut coverage in [read, declared] {
            coverage.record_all_changed(&tables, 1200);
            let mut sources = vec![
                read_outcome(&tables.sources[0], 1200, true).unwrap(),
                read_outcome(&settings.sources[0], 3, true).unwrap(),
            ];
            coverage.apply_to(&mut sources);
            assert_eq!(
                sources.iter().map(|read| read.state).collect::<Vec<_>>(),
                [SourceState::Partial, SourceState::Collected]
            );
            let reason = sources[0].reason.as_ref().unwrap().to_string();
            assert!(reason.contains("All 1.2K rows") && reason.contains("changed between two reads"), "{reason}");
        }
    }

    #[test]
    fn a_partial_declared_source_keeps_its_input_without_claiming_an_empty_population() {
        let mut coverage = CatalogCoverage::default();
        type Dataset = DatasetFields<()>;
        for (dataset, index, complete) in
            [(Dataset::Tables, 7, true), (Dataset::Indexes, 2, false), (Dataset::Columns, 5, false)]
        {
            coverage.record_declared(dataset, index, complete, true);
        }
        let mut sources = Vec::new();
        coverage.apply_to(&mut sources);
        coverage.apply_to(&mut sources);
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].state, SourceState::Empty);
        assert_eq!(sources[1].state, SourceState::Partial);
        assert_eq!(coverage.inputs(), [2, 5, 7]);
        assert_eq!(coverage.datasets(), [Dataset::Tables]);
        assert_eq!(coverage.issues(), [Issue::PartialCatalog]);
    }
}

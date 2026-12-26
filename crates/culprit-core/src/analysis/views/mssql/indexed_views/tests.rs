use crate::SnapshotDraft as Snapshot;
use crate::telemetry::RecordedOperationalRead;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::test_support::own_report;
use culprit_check_kit::own_reports::ReportBody;
use culprit_model::Counter;
use culprit_model::DatabaseIdentity;
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    t,
};
use culprit_mssql::catalog::indexes::indexed_views_report::{self, IndexedViewsReport};
use culprit_mssql::catalog::indexes::{MssqlIndexSnapshot, MssqlIndexedViewCatalog};
use culprit_mssql::catalog::interpretation::{CatalogOriginal, CatalogSource};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage, MssqlIndexUsageCounters};
use culprit_protocol::{CollectionTarget, SourcePartition};

const INDEXED_VIEWS: crate::EngineReportKind =
    crate::EngineReportKind::Mssql(culprit_mssql::own_reports::MssqlReportKind::IndexedViews);

fn explain(
    description: &CollectionDescription,
    rows: &[&crate::Observation],
    source: &SourceOutcome,
    read_complete: bool,
) -> culprit_model::Result<IndexedViewsReport> {
    CatalogOriginal::from_rows(description, rows.iter().copied(), CatalogSource::Archive(source), read_complete)?
        .indexed_views()
}

fn explain_snapshot(snapshot: &Snapshot) -> culprit_model::Result<Option<IndexedViewsReport>> {
    culprit_mssql::facts::scan::indexed_views(snapshot)
        .map(|catalog| indexed_views_report::current(&snapshot.server.engine, &snapshot.sources, catalog))
        .transpose()
}

fn view() -> MssqlIndexSnapshot {
    MssqlIndexSnapshot {
        parent_kind: MssqlIndexParentKind::IndexedView,
        parent_object: MssqlObjectIdentity {
            database_id: 7,
            object_id: 101,
            created_without_offset: "2026-11-10T07:00:00.123".into(),
        },
        parent_schema: "reporting".into(),
        parent_name: "Revenue".into(),
        parent_modified_without_offset: "2026-11-10T07:01:00.123".into(),
        index_id: 1,
        name: "cx_revenue".into(),
        type_code: 1,
        native_type: "CLUSTERED".into(),
        parent_memory_optimized: None,
        unique: true,
        primary_key: false,
        disabled: false,
        columns: vec![],
        columnstore: None,
        configuration: None,
        filter: None,
        reserved_bytes: Some(Counter::new(9_007_199_254_740_993)),
        usage: MssqlIndexUsage::Observed(Box::new(MssqlIndexUsageCounters {
            row_present: true,
            user_seeks: Some(Counter::new(9_007_199_254_740_993)),
            user_scans: Some(Counter::new(0)),
            user_lookups: Some(Counter::new(0)),
            user_updates: Some(Counter::new(3)),
            last_user_seek_without_offset: Some("2026-11-10T07:00:10.123".into()),
            last_user_scan_without_offset: None,
            last_user_lookup_without_offset: None,
            last_user_update_without_offset: None,
            reset: culprit_model::time::ResetMarker::Unknown,
        })),
    }
}
fn outcome(state: SourceState) -> SourceOutcome {
    SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_model::coverage::sources::INDEXES)
            .expect("a valid source identifier"),
        state,
        reason: None,
    }
}
fn original() -> (CollectionDescription, crate::Observation) {
    let index = view();
    let row = crate::Observation::sample(
        culprit_model::coverage::sources::INDEXES,
        index.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlIndex(Box::new(
            index,
        )))),
    );
    let description = CollectionDescription {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "original-db",
            "original.invalid",
            1433,
            None,
        )
        .into(),
        source: "index-state".into(),
        partition: SourcePartition::Target,
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Indexes,
            observed_from: "2026-11-11T12:00:00Z".into(),
            observed_until: "2026-11-11T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(culprit_model::coverage::sources::INDEXES.into(), 1)],
        }),
    };
    (description, row)
}
fn current() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.sources.retain(|source| source.source != culprit_model::coverage::sources::INDEXES);
    snapshot.sources.push(outcome(SourceState::Collected));
    culprit_mssql::facts::scan::set_indexed_views(
        &mut snapshot,
        Some(Box::new(MssqlIndexedViewCatalog {
            source: outcome(SourceState::Collected),
            retained_index_rows: Some(3),
            parent_prefix_complete: true,
            indexes: vec![view()],
        })),
    )
    .unwrap();
    snapshot
}
#[test]
fn a_shared_scan_hides_the_servers_words_about_the_indexed_views() {
    let mut snapshot = current();
    let catalog = culprit_mssql::facts::scan::indexed_views_mut(&mut snapshot).unwrap();
    catalog.source.state = SourceState::Partial;
    catalog.source.reason = Some(culprit_model::LocalizedText::engine("Conversion failed for 'customer-804512'"));
    let roster = culprit_portable_roster::builtin_roster();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let catalog = culprit_mssql::facts::scan::indexed_views(&shared).unwrap();
    assert_eq!(catalog.indexes, [view()]);
    assert!(catalog.source.reason.is_some());
    assert!(!serde_json::to_string(catalog).unwrap().contains("804512"));
}
#[test]
fn foreign_indexed_views_leave_the_root_coverage_unchanged() {
    use std::sync::Arc;

    fn assert_refused(snapshot: &mut Snapshot, catalog: MssqlIndexedViewCatalog) {
        let expected = culprit_model::Error::from(culprit_model::EngineRefusal::InvalidSource);
        let error = culprit_mssql::facts::scan::set_indexed_views(snapshot, Some(Box::new(catalog))).unwrap_err();
        assert_eq!(error.code, expected.code);
        assert_eq!(error.message, expected.message);
        assert!(culprit_mssql::facts::scan::indexed_views(snapshot).is_none());
    }

    struct AttachCatalog(MssqlIndexedViewCatalog);
    impl crate::analysis::pipeline::Prepare for AttachCatalog {
        fn name(&self) -> &str {
            "fixture-indexed-views"
        }

        fn prepare_in_roster(
            &self,
            snapshot: &mut Snapshot,
            _: crate::analysis::PrepareContext<'_>,
        ) -> culprit_model::error::Result<()> {
            assert_refused(snapshot, self.0.clone());
            Ok(())
        }
    }

    let roster = culprit_portable_roster::builtin_roster();
    let native = current();
    let catalog = culprit_mssql::facts::scan::indexed_views(&native).unwrap().clone();
    let pipeline = crate::analysis::pipeline::Pipeline::builtin();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let report = pipeline.run_admitted(native, &roster, owner).unwrap();
    let own = own_report(&report.sections, INDEXED_VIEWS).unwrap();
    assert_eq!(serde_json::to_value(ReportBody(own)).unwrap()[0]["observed_view_indexes"], 1);

    let mut foreign = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    foreign.sources.retain(|source| source.source != culprit_model::coverage::sources::INDEXES);
    foreign.sources.push(outcome(SourceState::Collected));
    let owner = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let expected = pipeline.run_admitted(foreign.clone(), &roster, owner).unwrap();
    let callback = pipeline.clone().with_prepare(Arc::new(AttachCatalog(catalog.clone())));
    let from_prepare = callback.run_admitted(foreign.clone(), &roster, owner).unwrap();
    assert_refused(&mut foreign, catalog);
    let from_input = pipeline.run_admitted(foreign, &roster, owner).unwrap();
    for report in [from_input, from_prepare] {
        assert!(own_report(&report.sections, INDEXED_VIEWS).is_none());
        assert_eq!(
            serde_json::to_value(&report.snapshot.sources).unwrap(),
            serde_json::to_value(&expected.snapshot.sources).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&report.snapshot.notes).unwrap(),
            serde_json::to_value(&expected.snapshot.notes).unwrap()
        );
    }
}

#[test]
fn current_and_original_keep_view_identity_usage_unknown_reset_and_local_clock_without_table_advice() {
    let snapshot = current();
    let current = explain_snapshot(&snapshot).unwrap().unwrap();
    assert_eq!(current.native_index_rows, Some(3));
    assert_eq!(current.observed_view_indexes, 1);
    assert!(current.context.is_none());
    let (source, row) = original();
    let report = explain(&source, &[&row], &outcome(SourceState::Collected), true).unwrap();
    assert_eq!(report.context.unwrap().target, source.target);
    assert_eq!(report.native_index_rows, Some(1));
    let entry = &report.entries[0];
    assert_eq!(entry.parent_object.object_id, 101);
    assert_eq!(entry.reserved_bytes, Some(Counter::new(9_007_199_254_740_993)));
    let MssqlIndexUsage::Observed(usage) = &entry.usage else { panic!() };
    assert_eq!(usage.user_seeks, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(usage.reset, culprit_model::time::ResetMarker::Unknown);
    assert_eq!(usage.last_user_seek_without_offset.as_deref(), Some("2026-11-10T07:00:10.123"));
    assert!(report.limitations.contains(&t!("view.indexed_views.limit.usage")));
}
#[test]
fn current_table_candidate_admission_is_exact_schema_and_never_uses_saved_originals_or_an_unknown_subject() {
    let permits = crate::analysis::checks::own::permits_index_on;
    let mut snapshot = current();
    let table = snapshot.tables[0].clone();
    snapshot.tables = vec![table];
    snapshot.tables[0].schema = "dbo".into();
    snapshot.tables[0].name = "Revenue".into();
    assert!(permits(&snapshot, "dbo", "Revenue"));
    assert!(!permits(&snapshot, "reporting", "Revenue"));
    assert!(!permits(&snapshot, "missing", "Revenue"));
    snapshot.tables[0].schema = "reporting".into();
    assert!(
        !permits(&snapshot, "reporting", "Revenue"),
        "a contradictory current table label cannot override the native view"
    );
    snapshot.tables[0].schema = "dbo".into();
    culprit_mssql::facts::scan::set_indexed_views(&mut snapshot, None).unwrap();
    culprit_mssql::facts::scan::SavedOriginals::IndexedViews.replace_for_test(
        &mut snapshot,
        vec![RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.indexed_views.invalid") }],
    );
    assert!(permits(&snapshot, "dbo", "Revenue"));
    let duplicate = snapshot.tables[0].clone();
    snapshot.tables.push(duplicate);
    assert!(!permits(&snapshot, "dbo", "Revenue"));
    snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(permits(&snapshot, "missing", "Revenue"), "other-provider policy is unchanged");
}
#[test]
fn partial_hidden_empty_and_unavailable_do_not_imply_a_healthy_global_view_inventory() {
    let mut snapshot = current();
    for state in [SourceState::Partial, SourceState::Unavailable] {
        snapshot.sources.last_mut().unwrap().state = state;
        let catalog = culprit_mssql::facts::scan::indexed_views_mut(&mut snapshot).unwrap();
        catalog.source.state = state;
        catalog.parent_prefix_complete = false;
        let report = explain_snapshot(&snapshot).unwrap().unwrap();
        assert_eq!(report.source.state, state);
        if state == SourceState::Unavailable {
            assert!(report.entries.is_empty());
            assert_eq!(report.summary, t!("view.indexed_views.unavailable"));
        } else {
            assert_eq!(report.entries.len(), 1);
            assert!(report.limitations.contains(&t!("view.indexed_views.partial")));
        }
        assert!(report.limitations.contains(&t!("view.indexed_views.limit.visibility")));
    }
    let catalog = culprit_mssql::facts::scan::indexed_views_mut(&mut snapshot).unwrap();
    catalog.indexes.clear();
    catalog.retained_index_rows = Some(0);
    catalog.parent_prefix_complete = true;
    catalog.source = outcome(SourceState::Empty);
    *snapshot.sources.last_mut().unwrap() = outcome(SourceState::Empty);
    let empty = explain_snapshot(&snapshot).unwrap().unwrap();
    assert!(empty.entries.is_empty());
    assert_eq!(empty.native_index_rows, Some(0));
    snapshot.sources.last_mut().unwrap().state = SourceState::Unavailable;
    assert!(
        explain_snapshot(&snapshot).is_err(),
        "derived/current source cannot promote an unavailable original catalog"
    );
}
#[test]
fn original_mixed_population_refuses_duplicate_foreign_generation_key_and_wrong_dataset_before_rendering() {
    let (source, row) = original();
    for cause in ["duplicate", "generation", "kind", "engine", "dataset", "source"] {
        let mut changed_source = source.clone();
        let mut changed = row.clone();
        match cause {
            "duplicate" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed_source.observation
                else {
                    panic!()
                };
                header.records = 2;
                header.sources[0].records = 2;
            }
            "generation" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlIndex(index),
                )) = &mut changed.body
                else {
                    panic!()
                };
                index.parent_object.created_without_offset = "2026-11-10T07:00:00.124".into();
            }
            "kind" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlIndex(index),
                )) = &mut changed.body
                else {
                    panic!()
                };
                index.parent_kind = MssqlIndexParentKind::Table;
            }
            "engine" => {
                let CollectionTarget::Database(db) = &mut changed_source.target else { panic!() };
                db.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed_source.observation
                else {
                    panic!()
                };
                header.dataset = SnapshotDataset::Tables;
            }
            _ => changed.source = culprit_model::coverage::sources::TABLES.into(),
        }
        let rows = if cause == "duplicate" { vec![&changed, &changed] } else { vec![&changed] };
        assert!(explain(&changed_source, &rows, &outcome(SourceState::Collected), true).is_err(), "{cause}");
    }
}

#[test]
fn missing_index_candidates_share_current_parent_admission_with_the_advisor() {
    use crate::analysis::checks::own::{permits_index_on, requested_indexes};
    /// Whether the request gets past the catalog. The advisor never goes further than that.
    fn permitted(snapshot: &Snapshot) -> bool {
        let request = &snapshot.missing_indexes[0];
        let permitted = permits_index_on(snapshot, &request.schema, &request.table);
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let links = culprit_check_kit::index_findings::links::CatalogLinks::new([]);
        let advised = requested_indexes(source, source.plans(), &links).unwrap();
        assert!(permitted || advised.is_empty());
        permitted
    }
    let mut snapshot = current();
    let mut request = snapshot.missing_indexes.first().expect("native fixture request").clone();
    request.schema = "reporting".into();
    request.table = "Revenue".into();
    request.seeks = 100.0;
    request.avg_impact_pct = 90.0;
    snapshot.missing_indexes = vec![request];
    assert!(!permitted(&snapshot));
    let mut table = snapshot.tables[0].clone();
    table.schema = "dbo".into();
    table.name = "Revenue".into();
    snapshot.tables = vec![table];
    snapshot.missing_indexes[0].schema = "dbo".into();
    assert!(permitted(&snapshot));
    snapshot.missing_indexes[0].schema = "missing".into();
    assert!(!permitted(&snapshot));
    // A retained original is not current catalog admission, even if its names match a removed subject.
    culprit_mssql::facts::scan::SavedOriginals::IndexedViews.replace_for_test(
        &mut snapshot,
        vec![RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.indexed_views.invalid") }],
    );
    assert!(!permitted(&snapshot));
}

#[test]
fn filtered_scan_and_advisor_groups_refuse_current_views_unknown_subjects_and_same_leaf_schema_borrowing() {
    let mut snapshot = current();
    let mut plan = snapshot.queries().iter().find_map(|query| query.plan.clone()).expect("plan fixture");
    crate::analysis::plan_fixture::edit(&mut plan, |plan| {
        plan.root.children.clear();
        plan.root.facts = Default::default();
        plan.root.props.clear();
        plan.root.kind = culprit_model::plan::NodeKind::Scan;
        plan.root.op = "Clustered Index Scan".into();
        plan.root.object = Some("reporting.Revenue".into());
        plan.root.predicate = Some("customer_id = 42".into());
        plan.root.rows_read = Some(100_000.0);
        plan.root.table_rows = Some(100_000.0);
        plan.root.act_rows = Some(10.0);
        plan.root.est_rows = 10.0;
        plan.root.act_executions = Some(1.0);
        plan.root.est_executions = 1.0;
        plan.kind = culprit_model::plan::PlanKind::Actual;
        plan.index_hints.clear();
        plan.raw = None;
        plan.insights = None;
    });
    let mut query = snapshot.queries().first().unwrap().clone();
    query.text = "SELECT id FROM reporting.Revenue WHERE customer_id = 42".into();
    query.plan = Some(plan);
    query.total_time_ms = 1000.0;
    query.executions = 100.0;
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries = vec![query];
    workload.total_time_ms = 1000.0;
    let mut table = snapshot.tables[0].clone();
    table.schema = "dbo".into();
    table.name = "Revenue".into();
    snapshot.tables = vec![table];
    assert!(crate::analysis::indexes::scan_groups(&snapshot).is_empty());
    crate::analysis::plan_fixture::edit(
        snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(),
        |plan| plan.root.object = Some("dbo.Revenue".into()),
    );
    assert_eq!(
        crate::analysis::indexes::scan_groups(&snapshot).len(),
        1,
        "known table control is independently meaningful"
    );
    {
        let original = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(original, |original| {
            original.root.object = Some("Revenue".into());
            original.root.facts_mut().relation_kind = Some(culprit_model::PlanRelationKind::IndexedView);
        });
    }
    assert!(
        crate::analysis::indexes::scan_groups(&snapshot).is_empty(),
        "original native view kind cannot borrow the dbo table through the legacy leaf fallback"
    );
    snapshot.tables.clear();
    assert!(
        crate::analysis::indexes::scan_groups(&snapshot).is_empty(),
        "a saved/historical plan cannot establish a current table subject"
    );
}

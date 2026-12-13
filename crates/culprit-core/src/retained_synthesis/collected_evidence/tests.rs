use super::{
    AnalysisOrigin, AnalysisPolicy, DeliveryProblem, EvidenceGap, OriginalProjection, Result, RetainedAccess, Roster,
    SourceState, analyze_catalog_originals, analyze_catalog_originals_in, analyze_in, analyze_operational_original_in,
    analyze_original_for_findings, analyze_original_with_catalogs_in, catalogs, operational, settings, snapshot,
    source_id, statement_counters,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::evidence::test_support;
use crate::evidence::test_support::window as window_fixture;
use crate::{EngineId, telemetry::*};
use culprit_evidence::analytical::evidence::*;
use std::sync::Arc;

use crate::evidence::test_support::ReadOnlyFixture;

#[tokio::test]
async fn registering_native_ids_does_not_add_unavailable_sources_to_unrelated_archives() {
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let mssql_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let postgres_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let full_roster = culprit_portable_roster::builtin_roster();
    let (source, rows) = test_support::backup_history_evidence(test_support::BackupHistoryCase::MsdbNative);
    let mssql = ReadOnlyFixture::capture_selected(
        source,
        rows,
        1,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let backup = analyze_operational_original_in(
        &mssql.verified_original().unwrap(),
        &catalogs::CatalogContext::default(),
        &pipeline,
        &mssql_roster,
        mssql_roster.require(&crate::engine_ids::MSSQL).unwrap(),
    )
    .unwrap();
    let (source, rows) = test_support::settings_finding_evidence(test_support::SettingsFindingCase::Enabled);
    let postgres = ReadOnlyFixture::capture_selected(
        source,
        rows,
        2,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::SettingObservations],
    )
    .await;
    let settings = settings::analyze_settings_original_impl(
        &postgres.verified_original().unwrap(),
        &pipeline,
        RetainedAccess::resolve(&postgres_roster, crate::engine_ids::POSTGRES).unwrap(),
    )
    .unwrap();
    let settings_full = settings::analyze_settings_original_impl(
        &postgres.verified_original().unwrap(),
        &pipeline,
        RetainedAccess::resolve(&full_roster, crate::engine_ids::POSTGRES).unwrap(),
    )
    .unwrap();

    let backup_posture = [(crate::POSTURE_SOURCE, SourceState::Collected)];
    for (report, roster, engine, native, state, expected_extra) in [
        (
            backup.report,
            &mssql_roster,
            crate::engine_ids::MSSQL,
            MSSQL_BACKUP_HISTORY_SOURCE,
            SourceState::Partial,
            backup_posture.as_slice(),
        ),
        (
            settings.report,
            &postgres_roster,
            crate::engine_ids::POSTGRES,
            source_id::SETTINGS,
            SourceState::Collected,
            &[],
        ),
        (
            settings_full.report,
            &full_roster,
            crate::engine_ids::POSTGRES,
            source_id::SETTINGS,
            SourceState::Collected,
            &[],
        ),
    ] {
        crate::ResolvedReport::resolve(&report, roster).unwrap();
        let snapshot = &report.snapshot;
        assert_eq!(snapshot.server.engine, engine);
        assert_eq!(snapshot.source_outcome(native).unwrap().state, state);
        let owns_sections = engine == crate::engine_ids::MSSQL;
        for id in [
            DATABASE_PROPERTIES_SOURCE,
            INSTANCE_RESOURCES_SOURCE,
            source_id::MEMORY_CLERKS,
            source_id::PERFORMANCE_COUNTERS,
            source_id::SUSPECT_PAGES,
        ] {
            let expected = owns_sections.then_some(SourceState::Unavailable);
            assert_eq!(snapshot.source_outcome(id).map(|row| row.state), expected, "{id}");
        }
        let declared = crate::native_spec(roster.require(&engine).unwrap()).archive_placeholder_sources();
        let expected: Vec<_> = declared.iter().copied().chain(expected_extra.iter().map(|(id, _)| *id)).collect();
        let actual: Vec<_> = snapshot.sources.iter().map(|outcome| outcome.source.as_str()).collect();
        assert_eq!(actual, expected, "{engine:?} archive sources");
        for (id, state) in expected_extra {
            assert_eq!(snapshot.source_outcome(id).unwrap().state, *state);
        }
        let sections = &report.sections;
        assert_eq!(sections.database_properties().is_some(), owns_sections);
        assert_eq!(sections.memory_clerks().is_some(), owns_sections);
        assert_eq!(sections.instance_resources().is_some(), owns_sections);
        assert_eq!(sections.performance_counters().is_some_and(|reports| !reports.is_empty()), owns_sections);
        assert_eq!(sections.section(source_id::SUSPECT_PAGES).is_some(), owns_sections);
    }
}

#[tokio::test]
async fn sql_server_suspect_pages_archive_keeps_selected_evidence_distinct_from_scan_coverage() {
    use test_support::SuspectPageHistoryCase;
    for (index, case) in std::iter::once(None).chain(SuspectPageHistoryCase::ALL.into_iter().map(Some)).enumerate() {
        let (source, rows) =
            test_support::suspect_page_history_evidence(case.unwrap_or(SuspectPageHistoryCase::Denied));
        let archive = ReadOnlyFixture::capture_selected(
            source.clone(),
            rows.clone(),
            411 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        test_support::assert_suspect_page_history_capture(&archive, &source, &rows);
        assert!(matches!(&source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
        if let Some(case) = case {
            let selected = crate::retained_synthesis::collected_resources::suspect_pages(&archive).unwrap();
            let kind = crate::LocalCaptureAnalysisKind::Mssql(
                crate::local_capture_analysis::MssqlCaptureAnalysis::SuspectPages,
            );
            let roster = culprit_portable_roster::builtin_roster();
            let meaning = super::native_operations::NativeMeaning::default();
            let (context, report) = crate::retained_synthesis::collected_resources::explain_operational_in(
                &archive, kind, &roster, &meaning,
            )
            .unwrap();
            let crate::LocalSnapshotReport::Mssql(crate::local_capture_analysis::MssqlSnapshotReport::SuspectPages(
                section,
            )) = report
            else {
                panic!("unexpected selected report");
            };
            assert_eq!(serde_json::to_value(&*section).unwrap(), serde_json::to_value(&*selected.report).unwrap());
            assert_eq!(context.capture_manifest_sha256, selected.context.capture_manifest_sha256);
            assert_eq!(context.read_gaps, selected.context.read_gaps);
            assert_eq!(context.metrics, selected.context.metrics);
            assert!(meaning.for_original(&source).unwrap().is_none());
            assert_eq!(selected.context.source, source);
            assert_eq!(&selected.context.capture, archive.capture());
            assert_eq!(selected.context.records.len(), rows.len());
            let provenance = &selected.report.header.provenance;
            assert_eq!(provenance.engine, crate::engine_ids::MSSQL);
            assert!(provenance.scan_id.is_none());
            let native = source.observation.snapshot().unwrap();
            assert_eq!(provenance.taken_at, culprit_model::UtcInstant::parse(&native.observed_until).unwrap());
            case.assert_public_section(&serde_json::to_value(&*selected.report).unwrap(), archive.is_read_complete());
            continue;
        }

        let original = archive.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&crate::engine_ids::MSSQL).unwrap();
        let pipeline = culprit_core::analysis::Pipeline::builtin();
        let catalogs = catalogs::CatalogContext::default();
        let policy = AnalysisPolicy {
            analysis_key: "orders-retained-suspect-pages",
            pipeline: &pipeline,
            origin: AnalysisOrigin::RetainedInput,
            catalogs: &catalogs,
        };
        let database = original.source().target.database().unwrap().clone();
        let engine = RetainedAccess::bind(&roster, owner, database.engine.clone()).unwrap();
        let snapshot = snapshot(&original, database, None, false, &policy, engine).unwrap();
        assert!(snapshot.mssql_suspect_pages().is_none());
        let report = pipeline.run_admitted(snapshot, &roster, owner).unwrap();
        culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        let section = report.section(source_id::SUSPECT_PAGES).unwrap();
        assert_eq!(section.header.provenance.scan_id.as_deref(), Some(report.snapshot.id.as_str()));
        assert_eq!(section.header.status, culprit_core::SectionStatus::Unavailable);
        assert!(section.body.values.is_empty());
        assert!(section.header.observed_rows.is_none());
    }
}

struct NeverPrepare;
impl culprit_core::analysis::Prepare for NeverPrepare {
    fn name(&self) -> &str {
        "refused-original"
    }

    fn prepare_in_roster(&self, _: &mut Snapshot, _: crate::EngineAccess, _: &crate::Roster) -> crate::Result<()> {
        panic!("an excluded original reached the analysis pipeline");
    }
}

fn assert_owner_refusal(error: crate::Error, roster: &Roster, engine: EngineId) {
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn scoped_query_and_catalog_replay_refuse_before_running_the_pipeline() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let queries = ReadOnlyFixture::capture_selected(
        source,
        rows,
        301,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let (source, rows) = test_support::table_storage_evidence(test_support::TableStorageCase::Rowstore);
    let catalog = ReadOnlyFixture::capture_selected(
        source,
        rows,
        302,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let original = catalog.verified_original().unwrap();
    let engine = catalog.source().target.engine();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&engine).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let legacy = analyze_catalog_originals(&original, &[&original], &pipeline).unwrap();
    let admitted = analyze_catalog_originals_in(&original, &[&original], &pipeline, &full, owner).unwrap();
    assert_eq!(serde_json::to_vec(&legacy.report).unwrap(), serde_json::to_vec(&admitted.report).unwrap());
    assert_eq!(serde_json::to_vec(&legacy.limitations).unwrap(), serde_json::to_vec(&admitted.limitations).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let pipeline = pipeline.with_prepare(Arc::new(NeverPrepare));
    let error = analyze_in(&queries, None, &pipeline, &excluded).unwrap_err();
    assert_owner_refusal(error, &excluded, queries.source().target.engine());
    let Err(error) = analyze_catalog_originals_in(&original, &[&original], &pipeline, &excluded, owner) else {
        panic!("catalog owner must be admitted by the operation roster")
    };
    assert_owner_refusal(error, &excluded, engine);
}

fn snapshot_source(
    target: CollectionTarget,
    source: &str,
    dataset: SnapshotDataset,
    records: u32,
) -> CollectionDescription {
    CollectionDescription {
        target,
        partition: SourcePartition::Target,
        source: source.into(),
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T10:00:00Z".into(),
            observed_until: "2020-01-01T10:00:01Z".into(),
            records,
            sources: vec![StateSourceCoverage::observed(source.into(), records, true)],
        }),
        continuity: SourceContinuity::Unverified,
    }
}

#[tokio::test]
async fn standalone_catalog_keeps_tables_with_an_unqualified_partial_companion() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders-owner".into());
    let target: CollectionTarget = pg.into();
    let tables = snapshot_source(target.clone(), "native-tables", SnapshotDataset::Tables, 1);
    let table = crate::Observation::from_counters(
        tables.source.clone(),
        NativeCounterSet {
            identity: NativeIdentity::new("orders"),
            scope: crate::MeasurementScope::Database,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [("schema_name".into(), "public".into()), ("table_name".into(), "orders".into())].into(),
        },
    )
    .unwrap();
    let tables = ReadOnlyFixture::capture_selected(
        tables,
        vec![TelemetryRecord::Operational(table)],
        434,
        "2020-01-01T11:01:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let mut columns = snapshot_source(target.clone(), "native-columns", SnapshotDataset::Columns, 0);
    columns.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    let SourceObservation::Snapshot { snapshot, .. } = &mut columns.observation else { panic!("catalog") };
    snapshot.sources = vec![StateSourceCoverage::observed(columns.source.clone(), 0, false)];
    assert!(columns.partition_is_consistent());
    assert!(!columns.partition.is_qualified());
    let partial = ReadOnlyFixture::capture_selected(
        columns,
        vec![],
        435,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let qualified = column_catalog(target, "order_id", 436).await;
    let tables = tables.verified_original().unwrap();
    let partial = partial.verified_original().unwrap();
    let qualified = qualified.verified_original().unwrap();
    let mut inconsistent_source = partial.source().clone();
    inconsistent_source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: crate::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("other-instance"),
            native: NativeIdentity::new("other-process"),
        }),
        epoch: None,
    };
    assert!(!inconsistent_source.partition_is_consistent());
    // The writer cannot seal an inconsistent partition. Exercise the reader's structural gate
    // with an authenticated receipt whose decoded header has been substituted.
    let inconsistent = HeaderOnlyOriginal(&partial, Some(&inconsistent_source));
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let tables_only = analyze_catalog_originals(&tables, &[&tables], &pipeline).unwrap();
    assert_eq!(tables_only.report.snapshot.tables[0].name, "orders");
    let expected_report = digest(&serde_json::to_vec(&tables_only.report).unwrap());
    let full = culprit_portable_roster::builtin_roster();
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    for (roster, matches_saved_catalog) in [(&full, true), (&narrow, false)] {
        let owner = roster.require(&crate::engine_ids::POSTGRES).unwrap();
        let primary_only = analyze_catalog_originals_in(&tables, &[&tables], &pipeline, roster, owner).unwrap();
        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &partial];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.issues(), [crate::DerivedContextIssue::UnqualifiedCatalogScope]);
        assert_eq!(context.inputs(), [0]);
        assert_eq!(context.projected_datasets(), [SnapshotDataset::Tables]);
        let analysis = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).unwrap();
        assert_eq!(analysis.issues, context.issues());
        assert!(analysis.companion_inputs.is_empty());
        let report = digest(&serde_json::to_vec(&analysis.report).unwrap());
        assert_eq!(report, digest(&serde_json::to_vec(&primary_only.report).unwrap()));
        if matches_saved_catalog {
            assert_eq!(report, expected_report);
        }

        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &qualified];
        let context = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).unwrap();
        assert_eq!(context.inputs(), [0, 1]);
        assert!(context.issues().is_empty());
        let analysis = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).unwrap();
        assert_eq!(analysis.companion_inputs, [1]);
        assert_eq!(analysis.report.snapshot.columns[0].name, "order_id");

        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&tables, &inconsistent];
        let expected = Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity));
        let error = catalogs::CatalogContext::from_catalog_primary_in(&tables, &originals, roster).err().unwrap();
        assert_eq!(error.detail, expected);
        let error = analyze_catalog_originals_in(&tables, &originals, &pipeline, roster, owner).err().unwrap();
        assert_eq!(error.detail, expected);
    }
}

async fn column_catalog(target: CollectionTarget, column: &str, sequence: u64) -> EvidenceCapture {
    let source = snapshot_source(target, "native-columns", SnapshotDataset::Columns, 1);
    let definition = NativeCatalogDefinition {
        identity: NativeIdentity::new("orders-column"),
        object_type: "column".into(),
        properties: [
            ("ordinal".into(), "1".into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "orders".into()),
            ("column_name".into(), column.into()),
            ("data_type".into(), "integer".into()),
        ]
        .into(),
        definition: None,
        predicate: None,
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(source.source.clone(), ObjectDefinitionFact::NativeCatalog(Box::new(definition)))
            .unwrap(),
    );
    ReadOnlyFixture::capture_selected(
        source,
        vec![row],
        sequence,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await
}

async fn foreign_column_catalog() -> EvidenceCapture {
    use crate::facts::{EngineFact, MssqlFact};
    let mut target =
        crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "orders", "orders.example.test", 1433, None);
    target.incarnation = Some("orders-owner".into());
    let source = snapshot_source(target.into(), "native-columns", SnapshotDataset::Columns, 1);
    let definition = MssqlColumnDefinition {
        table: MssqlObjectIdentity {
            database_id: 7,
            object_id: 25,
            created_without_offset: "2020-01-01T10:00:00.003".into(),
        },
        schema: "dbo".into(),
        table_name: "orders".into(),
        column_id: 1,
        name: "foreign_only".into(),
        table_modified_without_offset: "2020-01-01T10:00:00.003".into(),
        user_type_id: 56,
        system_type_id: 56,
        type_schema: "sys".into(),
        type_name: "int".into(),
        max_length: 4,
        precision: 10,
        scale: 0,
        nullable: false,
        identity: false,
        computed: None,
        default: None,
        collation: None,
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            source.source.clone(),
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlColumn(Box::new(definition)))),
        )
        .unwrap(),
    );
    ReadOnlyFixture::capture_selected(
        source,
        vec![row],
        411,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await
}

#[tokio::test]
async fn catalog_context_is_bound_to_its_primary_receipt_before_roster_lookup() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let families = [
        EvidenceFamily::QueryDefinitions,
        EvidenceFamily::PlanDefinitions,
        EvidenceFamily::QueryRuntime,
        EvidenceFamily::QueryWaits,
    ];
    let columns = column_catalog(source.target.clone(), "observed_column", 433).await;
    let first =
        ReadOnlyFixture::capture_selected(source.clone(), rows.clone(), 434, "2020-01-01T12:00:00Z", &families).await;
    let later = ReadOnlyFixture::capture_selected(source, rows, 435, "2020-01-01T13:00:00Z", &families).await;
    let columns = columns.verified_original().unwrap();
    let first = first.verified_original().unwrap();
    let other = later.verified_original().unwrap();
    assert_eq!(first.source().target, other.source().target);
    assert_ne!(first.original(), other.original());
    let context = catalogs::CatalogContext::from_originals(&first, &[&columns]).unwrap();
    assert_eq!(context.inputs(), [0]);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [
        culprit_portable_roster::builtin_roster(),
        culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap(),
    ] {
        let error =
            analyze_original_with_catalogs_in(&other, later.range_id(), &pipeline, &context, &roster).unwrap_err();
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[tokio::test]
async fn scoped_query_and_operational_replay_require_the_catalogs_exact_target() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let target = source.target.clone();
    let foreign = foreign_column_catalog().await;
    let same = column_catalog(target.clone(), "observed_column", 412).await;
    let foreign = foreign.verified_original().unwrap();
    let same = same.verified_original().unwrap();
    let foreign = catalogs::CatalogContext::from_catalog_primary(&foreign, &[&foreign]).unwrap();
    assert_eq!(foreign.projected_datasets(), [SnapshotDataset::Columns]);
    let standalone = catalogs::CatalogContext::from_catalog_primary(&same, &[&same]).unwrap();
    let mut other_target = target.clone();
    let CollectionTarget::Database(database) = &mut other_target else { panic!("expected database target") };
    database.incarnation = Some("different-generation".into());
    let other_target = column_catalog(other_target, "different_generation", 418).await;
    let other_target = other_target.verified_original().unwrap();
    let other_target = catalogs::CatalogContext::from_catalog_primary(&other_target, &[&other_target]).unwrap();

    let primary = ReadOnlyFixture::capture_selected(
        source,
        rows,
        413,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let original = primary.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let owner = roster.require(&crate::engine_ids::POSTGRES).unwrap();
    let scope = RetainedAccess::resolve(&roster, owner.id()).unwrap();
    let query_catalogs = catalogs::CatalogContext::from_originals_with(&original, &[&same], scope).unwrap();
    let mut observed = false;
    analyze_original_for_findings(&original, primary.range_id(), &pipeline, &query_catalogs, &roster, &mut |report| {
        assert!(
            report.snapshot.columns.iter().any(|column| column.table == "orders" && column.name == "observed_column")
        );
        observed = true;
        Ok(())
    })
    .unwrap();
    assert!(observed);
    for roster in [&roster, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap()] {
        let result = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &standalone, roster);
        assert!(
            matches!(result, Err(error) if error.detail == Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
        );
    }
    let mut foreign_was_projected = false;
    let refused =
        analyze_original_for_findings(&original, primary.range_id(), &pipeline, &foreign, &roster, &mut |report| {
            foreign_was_projected |= report.snapshot.columns.iter().any(|column| column.name == "foreign_only");
            Ok(())
        });
    assert!(
        matches!(refused, Err(ref error) if error.detail == Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)))
    );
    assert!(!foreign_was_projected);
    let refused = analyze_original_with_catalogs_in(&original, primary.range_id(), &pipeline, &other_target, &roster);
    assert!(matches!(refused, Err(ref error) if error.detail ==
        Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity))));

    let (counter_source, counter_rows) = test_support::statement_work_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == crate::engine_ids::POSTGRES)
        .unwrap();
    let counters = ReadOnlyFixture::capture_selected(
        counter_source,
        counter_rows,
        417,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let counters = counters.verified_original().unwrap();
    let output = statement_counters::analyze_statement_counters_in(
        &counters,
        &[&counters],
        &pipeline,
        &catalogs::CatalogContext::default(),
        &roster,
    )
    .unwrap();
    assert!(matches!(output, statement_counters::StatementCounterOutcome::CounterOnly { .. }));
    let Err(error) =
        statement_counters::analyze_statement_counters_in(&counters, &[&counters], &pipeline, &foreign, &roster)
    else {
        panic!("counter-only replay accepted a foreign catalog");
    };
    assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));

    let operation = ReadOnlyFixture::capture_selected(
        snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0),
        vec![],
        414,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let operation = operation.verified_original().unwrap();
    let operation_catalogs = catalogs::CatalogContext::from_originals_with(&operation, &[&same], scope).unwrap();
    let admitted = analyze_operational_original_in(&operation, &operation_catalogs, &pipeline, &roster, owner).unwrap();
    assert!(admitted.report.snapshot.columns.iter().any(|column| column.name == "observed_column"));
    let other = culprit_portable_roster::builtin_roster().require(&crate::engine_ids::SQLITE).unwrap();
    for (catalog, owner) in [(&operation_catalogs, other), (&foreign, owner), (&query_catalogs, owner)] {
        let Err(error) = analyze_operational_original_in(&operation, catalog, &pipeline, &roster, owner) else {
            panic!("foreign catalog or handle reached retained operational projection");
        };
        assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    }
}

#[derive(Default)]
struct CheckScopeProbe(std::sync::Mutex<Vec<Vec<EngineId>>>);

impl crate::Check for CheckScopeProbe {
    fn info_in(&self, engines: crate::CheckEngines<'_>) -> crate::CheckInfo {
        self.0.lock().unwrap().push(engines.roster().engines().map(|owner| owner.id()).collect());
        crate::CheckInfo {
            id: crate::CheckId::parse("archive-check-scope").expect("declared check ID"),
            title: "Archive check scope".into(),
            category: crate::Category::Queries,
            engines: engines.where_supported(|_| true),
            requires: vec![crate::Capability::GenericPlans],
            description: "Records the scope of archive check metadata".into(),
        }
    }

    fn run_in(&self, _: &Snapshot, _: crate::EngineAccess, _: crate::CheckPlans<'_>) -> Vec<crate::Finding> {
        vec![]
    }
}

#[tokio::test]
async fn retained_snapshot_uses_only_the_supplied_check_catalog() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let capture = ReadOnlyFixture::capture_selected(
        source,
        rows,
        419,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let original = capture.verified_original().unwrap();
    let check = Arc::new(CheckScopeProbe::default());
    let pipeline = culprit_core::analysis::Pipeline::builtin()
        .with_check_in(check.clone(), crate::CheckEngines::Admitted(&culprit_portable_roster::builtin_roster()));
    let catalogs = catalogs::CatalogContext::default();
    let inspect_missing = |reports: &mut Vec<Vec<u8>>, report: &crate::Report| {
        reports.push(serde_json::to_vec(&report.snapshot.server.missing).unwrap());
        Ok(())
    };

    let full_roster = culprit_portable_roster::builtin_roster();
    let expected_owners = full_roster.engines().map(|engine| engine.id()).collect::<Vec<_>>();
    check.0.lock().unwrap().clear();
    let mut full = vec![];
    analyze_original_for_findings(
        &original,
        capture.range_id(),
        &pipeline,
        &catalogs,
        &full_roster,
        &mut |report| {
            let assessment = report.assessments.iter().find(|assessment| {
                assessment.check == "archive-check-scope"
            }).expect("the extension must be assessed");
            assert_eq!(
                serde_json::to_string(assessment).unwrap(),
                r#"{"check":"archive-check-scope","title":"Archive check scope","status":"unavailable","reason":"This query capture does not include the evidence needed for this assessment."}"#,
            );
            inspect_missing(&mut full, report)
        },
    )
    .unwrap();
    assert_eq!(full.len(), 1);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope == &expected_owners), "{calls:?}");

    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let mut scoped_missing = vec![];
    check.0.lock().unwrap().clear();
    analyze_original_for_findings(&original, capture.range_id(), &pipeline, &catalogs, &roster, &mut |report| {
        inspect_missing(&mut scoped_missing, report)
    })
    .unwrap();
    assert_eq!(scoped_missing, full);
    let calls = std::mem::take(&mut *check.0.lock().unwrap());
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|scope| scope.as_slice() == [crate::engine_ids::POSTGRES]), "{calls:?}");
}

struct HeaderOnlyOriginal<'a>(&'a dyn OriginalProjection<NativeProjection>, Option<&'a CollectionDescription>);

impl OriginalProjection<NativeProjection> for HeaderOnlyOriginal<'_> {
    fn source(&self) -> &CollectionDescription {
        self.1.unwrap_or_else(|| self.0.source())
    }

    fn original(&self) -> &DiagnosticCaptureRef {
        self.0.original()
    }

    fn records(&self) -> &[crate::evidence::OriginalProjectionRecord<'_>] {
        panic!("catalog projection read an unrelated activity body");
    }

    fn reference_coverage(&self) -> &ReferenceCoverage {
        self.0.reference_coverage()
    }

    fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.0.captured_rows(stream)
    }

    fn selected_streams(&self) -> Box<dyn Iterator<Item = TelemetryStream> + '_> {
        self.0.selected_streams()
    }

    fn collected_from(&self) -> &str {
        self.0.collected_from()
    }

    fn collected_until(&self) -> &str {
        self.0.collected_until()
    }

    fn gaps(&self) -> &[EvidenceGap] {
        self.0.gaps()
    }
}

#[tokio::test]
async fn standalone_catalog_checks_the_dataset_and_ignores_non_catalog_context_before_admission() {
    let (activity, rows) = test_support::activity_evidence_cases().remove(0);
    assert_eq!(activity.target.engine(), crate::engine_ids::MSSQL);
    let activity = ReadOnlyFixture::capture_selected(
        activity,
        rows,
        420,
        "2020-01-01T09:00:00Z",
        &[EvidenceFamily::ActivityObservations],
    )
    .await;
    let activity = activity.verified_original().unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let Err(saved) = catalogs::CatalogContext::from_catalog_primary(&activity, &[&activity]) else {
        panic!("activity is not a catalog");
    };
    let Err(scoped) = catalogs::CatalogContext::from_catalog_primary_in(&activity, &[&activity], &excluded) else {
        panic!("activity is not a catalog");
    };
    assert_eq!(serde_json::to_vec(&scoped).unwrap(), serde_json::to_vec(&saved).unwrap());

    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let columns = column_catalog(pg.into(), "name", 421).await;
    let columns = columns.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let context = catalogs::CatalogContext::from_catalog_primary_in(
        &columns,
        &[&columns, &HeaderOnlyOriginal(&activity, None)],
        &roster,
    )
    .unwrap();
    assert_eq!(context.inputs(), [0]);
    assert_eq!(context.projected_datasets(), [SnapshotDataset::Columns]);
}

#[tokio::test]
async fn scoped_catalog_admits_and_qualifies_its_authenticated_native_rows() {
    let (source, rows) = test_support::mssql_schema_catalog_evidence(test_support::MssqlSchemaCatalogCase::Exact)
        .into_iter()
        .find(|(source, _)| source.observation.snapshot().unwrap().dataset == SnapshotDataset::CheckConstraints)
        .unwrap();
    let mut pg = source.clone();
    pg.target =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None)
            .into();
    pg.partition = SourcePartition::Target;
    let foreign = ReadOnlyFixture::capture_selected_for_foreign_owner_refusal(
        pg,
        rows.clone(),
        431,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let mut wrong_dataset = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut wrong_dataset.observation else { panic!("catalog") };
    snapshot.dataset = SnapshotDataset::Triggers;
    let wrong_dataset = ReadOnlyFixture::capture_selected(
        wrong_dataset,
        rows.clone(),
        433,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let matching = ReadOnlyFixture::capture_selected(
        source,
        rows,
        432,
        "2020-01-01T11:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    let foreign = foreign.verified_original().unwrap();
    let matching = matching.verified_original().unwrap();
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &narrow) else {
        panic!("the header cannot admit a foreign constraint row");
    };
    let restricted_error = serde_json::to_value(error).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&foreign, &[&foreign], &full) else {
        panic!("an admitted engine's constraint still cannot belong to another engine's original");
    };
    assert_eq!(error.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    for roster in [&full, &narrow] {
        let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
        let error = analyze_catalog_originals_in(&foreign, &[&foreign], &pipeline, roster, owner)
            .err()
            .expect("catalog analysis must validate the original before running checks");
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let wrong_dataset = wrong_dataset.verified_original().unwrap();
    for roster in [&full, &narrow] {
        let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&wrong_dataset, &[&wrong_dataset], roster)
        else {
            panic!("a constraint row cannot qualify a trigger catalog");
        };
        assert_eq!(serde_json::to_value(error).unwrap(), restricted_error);
    }
    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &narrow) else {
        panic!("the valid SQL Server catalog must still be admitted");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);
    let context = catalogs::CatalogContext::from_catalog_primary_in(&matching, &[&matching], &full).unwrap();
    assert_eq!(context.projected_datasets(), [SnapshotDataset::CheckConstraints]);
}

#[tokio::test]
async fn standalone_catalog_rejects_a_mismatched_primary_slot_before_admission() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.clone().into(), "name", 437).await;
    let substituted = column_catalog(pg.into(), "name", 438).await;
    let primary = primary.verified_original().unwrap();
    let substituted = substituted.verified_original().unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_prepare(Arc::new(NeverPrepare));
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
    let expected = serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap();
    for roster in [&full, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap()] {
        let error = catalogs::CatalogContext::from_catalog_primary_in(&primary, &[&substituted], roster).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
        let error = analyze_catalog_originals_in(&primary, &[&substituted], &pipeline, roster, owner).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), expected);
    }
}

#[tokio::test]
async fn standalone_catalog_requires_companion_ownership_before_reporting_qualification() {
    let mut pg =
        crate::DatabaseIdentity::server(crate::engine_ids::POSTGRES, "orders", "orders.example.test", 5432, None);
    pg.incarnation = Some("orders".into());
    let primary = column_catalog(pg.into(), "name", 430).await;
    let companion = foreign_column_catalog().await;
    let primary = primary.verified_original().unwrap();
    let companion = companion.verified_original().unwrap();
    let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&primary, &companion];
    let narrow = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&crate::engine_ids::POSTGRES).unwrap();
    let pipeline = culprit_core::analysis::Pipeline::builtin();

    let Err(error) = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &narrow) else {
        panic!("the excluded companion affected qualification");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);
    let Err(error) = analyze_catalog_originals_in(&primary, &originals, &pipeline, &narrow, owner) else {
        panic!("the excluded companion affected the catalog report");
    };
    assert_owner_refusal(error, &narrow, crate::engine_ids::MSSQL);

    let context = catalogs::CatalogContext::from_catalog_primary_in(&primary, &originals, &full).unwrap();
    let analysis = analyze_catalog_originals_in(&primary, &originals, &pipeline, &full, owner).unwrap();
    assert_eq!(context.issues(), [crate::DerivedContextIssue::UnqualifiedCatalogScope]);
    assert_eq!(analysis.issues, context.issues());
    assert_eq!(context.inputs(), [0]);
}

#[tokio::test]
async fn registered_operational_meaning_is_exact_and_runs_after_owner_and_catalog_admission() {
    use crate::retained_synthesis::collected_evidence::native_operations::{
        MeaningKey, NativeMeaning, OperationalProjection,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Projection(Arc<AtomicUsize>);
    impl OperationalProjection for Projection {
        fn populate(&self, _: &CapturedOperationalRead, _: &mut Snapshot, _: &crate::Roster) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn includes(&self, _: &TelemetryRecord, _: &crate::Finding) -> bool {
            false
        }
        fn representative(
            &self,
            _: &dyn OriginalProjection<NativeProjection>,
            _: &crate::Finding,
        ) -> Result<Option<crate::DerivedQuery>> {
            Ok(None)
        }
    }

    let full = culprit_portable_roster::builtin_roster();
    let engine = crate::engine_ids::POSTGRES;
    let owner = full.require(&engine).unwrap();
    let target = CollectionTarget::Database(crate::DatabaseIdentity::server(
        engine.clone(),
        "orders",
        "fixture.invalid",
        5432,
        None,
    ));
    let source = snapshot_source(target, "native-operation", SnapshotDataset::Operational, 0);
    let at = "2020-01-01T12:00:00Z";
    let capture =
        ReadOnlyFixture::capture_selected(source, vec![], 500, at, &[EvidenceFamily::OperationalSamples]).await;
    let original = capture.verified_original().unwrap();
    let key = MeaningKey {
        owner: engine,
        stream: culprit_protocol::TelemetryStream::OperationalSamples,
        dataset: SnapshotDataset::Operational.qualified_name().unwrap(),
        source: culprit_model::SourceId::parse("native-operation").unwrap(),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let projection = Arc::new(Projection(calls.clone()));
    let mut registry = NativeMeaning::default();
    registry.register(key.clone(), projection.clone()).unwrap();
    assert_eq!(
        registry.register(key, projection).unwrap_err().detail,
        Some(crate::ErrorDetail::Delivery(DeliveryProblem::Conflict)),
    );
    let mut unrelated = original.source().clone();
    unrelated.source = "different-source".into();
    assert!(registry.for_original(&unrelated).unwrap().is_none());

    let projection = registry.for_original(original.source()).unwrap();
    assert!(projection.is_some());
    let pipeline = culprit_core::analysis::Pipeline::builtin();
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    assert!(
        operational::analyze_operational_original_registered(
            &original,
            &catalogs::CatalogContext::default(),
            &pipeline,
            &excluded,
            owner,
            projection,
        )
        .is_err()
    );
    let different =
        snapshot_source(original.source().target.clone(), "different-source", SnapshotDataset::Operational, 0);
    let unrelated =
        ReadOnlyFixture::capture_selected(different, vec![], 501, at, &[EvidenceFamily::OperationalSamples]).await;
    let unrelated = unrelated.verified_original().unwrap();
    let access = RetainedAccess::resolve(&full, owner.id()).unwrap();
    let other_catalog = catalogs::CatalogContext::from_originals_with(&unrelated, &[&unrelated], access).unwrap();
    assert!(
        operational::analyze_operational_original_registered(
            &original,
            &other_catalog,
            &pipeline,
            &full,
            owner,
            projection,
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let report = operational::analyze_operational_original_registered(
        &original,
        &catalogs::CatalogContext::default(),
        &pipeline,
        &full,
        owner,
        projection,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(report.report.snapshot.server.engine, owner.id());
    assert!(report.report.snapshot.workload.is_none());
}
